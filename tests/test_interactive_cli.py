from __future__ import annotations

from types import SimpleNamespace
from pathlib import Path

from rich.console import Console
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from cancer.cli_interactive.commands import CommandExecutor
from cancer.cli_interactive.render import InteractiveRenderer
from cancer.cli_interactive.router import Intent, IntentRouter
from cancer.cli_interactive.session import InteractiveSession
from cancer.core.analysis import run_analysis
from cancer.core.artifacts import ingest_artifact
from cancer.core.config import Settings
from cancer.core.harnesses import list_harnesses
from cancer.core.ghidra import GhidraHeadlessRunner
from cancer.core.workspace import initialize_workspace


def _fake_tool_runner(tool: str, args: list[str], timeout: int = 5) -> str | None:
    joined = " ".join(args)
    if tool == "file":
        return "ELF 64-bit LSB executable, x86-64, dynamically linked, PIE executable, not stripped"
    if tool == "readelf" and "-h" in joined:
        return "Machine: Advanced Micro Devices X86-64"
    if tool == "readelf" and "-S" in joined:
        return """There are 3 section headers:
  [ 1] .interp           PROGBITS         00000000 000000 000000 00   A  0   0  1
  [ 2] .text             PROGBITS         00000000 000000 000000 00  AX  0   0 16
  [ 3] .rodata           PROGBITS         00000000 000000 000000 00   A  0   0  4
"""
    if tool == "readelf" and "-Ws" in joined:
        return """Num:    Value          Size Type    Bind   Vis      Ndx Name
  1: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND strcpy@GLIBC_2.2.5
  2: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND socket@GLIBC_2.2.5
  3: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND __stack_chk_fail@GLIBC_2.4
"""
    if tool == "readelf" and "-l" in joined:
        return """Program Headers:
  GNU_RELRO      0x000000 0x000000 0x000000 0x000000 0x000000 R   0x1
  GNU_STACK      0x000000 0x000000 0x000000 0x000000 0x000000 RW  0x10
"""
    if tool == "checksec":
        return """[*] PIE enabled
[*] Canary found
[*] NX enabled
[*] Full RELRO
[*] Not stripped
"""
    if tool == "strings":
        return "http://example\n/api/secret\nstrcpy\nsocket\n"
    return None


def _make_workspace(tmp_path: Path) -> Path:
    initialize_workspace(tmp_path, "demo")
    return tmp_path


def _write_sample_binary(tmp_path: Path, name: str, payload: bytes) -> Path:
    sample = tmp_path / name
    sample.write_bytes(payload)
    return sample


def _prepare_workspace(tmp_path: Path, monkeypatch) -> tuple[Settings, str]:
    workspace_root = _make_workspace(tmp_path)
    settings = Settings(workspace_root=workspace_root)
    sample = _write_sample_binary(tmp_path, "sample.bin", b"\x7fELF cancer sample http://example /api/secret strcpy socket\n")
    monkeypatch.setattr("cancer.core.analysis._run_tool", _fake_tool_runner)
    artifact = ingest_artifact(settings, sample)
    run_analysis(settings, artifact.id)
    return settings, artifact.id


def test_chat_command_is_exposed(monkeypatch, tmp_path: Path) -> None:
    runner = CliRunner()
    called: list[bool] = []

    monkeypatch.setattr("apps.cli.main.InteractiveSession.start", lambda self: called.append(True))
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(cli_app, ["chat"])

    assert result.exit_code == 0
    assert called == [True]


def test_router_parses_slash_and_natural_language_commands() -> None:
    router = IntentRouter()

    analyze = router.parse("/analyze latest")
    functions = router.parse("show high risk functions")
    plan = router.parse("plan next steps for latest artifact")
    fuzz_status = router.parse("/fuzz status latest")
    harness = router.parse("generate afl harness")
    ghidra = router.parse("run ghidra on latest")
    explain_function = router.parse("explain this function with decompiled context")

    assert analyze.name == "analyze_artifact"
    assert analyze.target == "latest"
    assert functions.name == "functions"
    assert plan.name == "agent_plan"
    assert plan.target == "latest"
    assert fuzz_status.name == "fuzz_status"
    assert fuzz_status.target == "latest"
    assert harness.name == "generate_harness"
    assert harness.approval_required is True
    assert harness.args["type"] == "afl"
    assert ghidra.name == "ghidra_analyze"
    assert ghidra.approval_required is True
    assert explain_function.name == "explain_function"


def test_router_blocks_unsafe_requests() -> None:
    router = IntentRouter()
    blocked = router.parse("generate exploit payload for public target")

    assert blocked.blocked is True
    assert blocked.name == "blocked"
    assert blocked.blocked_reason is not None


def test_missing_llm_falls_back_to_deterministic_explanation(tmp_path: Path, monkeypatch) -> None:
    settings, artifact_id = _prepare_workspace(tmp_path, monkeypatch)
    executor = CommandExecutor(settings)

    result = executor.execute(Intent(name="explain_artifact", target=artifact_id))

    assert result.kind == "explanation"
    assert "Hypothesis:" in result.summary
    assert "Evidence:" in result.summary
    assert any("fallback" in log.lower() for log in result.logs)


def test_latest_artifact_resolution_and_status_rendering(tmp_path: Path, monkeypatch) -> None:
    workspace_root = _make_workspace(tmp_path)
    settings = Settings(workspace_root=workspace_root)
    first = _write_sample_binary(tmp_path, "first.bin", b"first\n")
    second = _write_sample_binary(tmp_path, "second.bin", b"second\n")

    ingest_artifact(settings, first)
    ingest_artifact(settings, second)

    executor = CommandExecutor(settings)
    snapshot = executor.snapshot()
    console = Console(record=True, force_terminal=False, width=120)
    renderer = InteractiveRenderer(console)

    renderer.print_renderables(renderer.render_status(snapshot))
    text = console.export_text()

    assert snapshot.latest_artifact is not None
    assert snapshot.latest_artifact.filename == "second.bin"
    assert "Artifacts" in text
    assert "Latest artifact" in text


def test_approval_gate_blocks_and_allows_harness_generation(tmp_path: Path, monkeypatch) -> None:
    settings, artifact_id = _prepare_workspace(tmp_path, monkeypatch)
    runner = CliRunner()

    denied_session = InteractiveSession(
        executor=CommandExecutor(settings),
        input_fn=lambda prompt: "n",
        console=Console(record=True, force_terminal=False, width=120),
    )
    denied_result = denied_session.handle_input("generate afl harness")
    assert denied_result is not None
    assert denied_result.kind == "approval_declined"
    assert not list_harnesses(settings, artifact_id).items

    approved_session = InteractiveSession(
        executor=CommandExecutor(settings),
        input_fn=lambda prompt: "y",
        console=Console(record=True, force_terminal=False, width=120),
    )
    approved_result = approved_session.handle_input("generate afl harness")

    assert approved_result is not None
    assert approved_result.kind == "harness"
    assert list_harnesses(settings, artifact_id).items


def test_ghidra_chat_approval_gate(tmp_path: Path, monkeypatch) -> None:
    settings, artifact_id = _prepare_workspace(tmp_path, monkeypatch)
    headless_path = tmp_path / "analyzeHeadless.bat"
    headless_path.write_text("echo ghidra", encoding="utf-8")
    settings = Settings(
        workspace_root=settings.workspace_root,
        ghidra_enabled=True,
        ghidra_headless_path=headless_path,
    )

    denied_session = InteractiveSession(
        executor=CommandExecutor(settings),
        input_fn=lambda prompt: "n",
        console=Console(record=True, force_terminal=False, width=120),
    )
    denied_result = denied_session.handle_input("run ghidra on latest")
    assert denied_result is not None
    assert denied_result.kind == "approval_declined"

    monkeypatch.setattr(
        GhidraHeadlessRunner,
        "analyze",
        lambda self, current_settings, current_artifact_id: SimpleNamespace(
            ok=True,
            warnings=[],
            exports={},
            command=[str(headless_path)],
            stdout="",
            stderr="",
            log_path=str(tmp_path / "ghidra.log"),
        ),
    )

    approved_session = InteractiveSession(
        executor=CommandExecutor(settings),
        input_fn=lambda prompt: "y",
        console=Console(record=True, force_terminal=False, width=120),
    )
    approved_result = approved_session.handle_input("run ghidra on latest")

    assert approved_result is not None
    assert approved_result.kind == "info"
    assert "Ghidra analysis" in approved_result.title