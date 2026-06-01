from __future__ import annotations

import importlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from cancer.core.artifacts import ingest_artifact
from cancer.core.config import Settings
from cancer.core.harnesses import generate_harness, list_harnesses
from cancer.core.analysis import run_analysis
from cancer.core.workspace import initialize_workspace


def _make_workspace(tmp_path: Path) -> Path:
    initialize_workspace(tmp_path, "demo")
    return tmp_path


def _write_dummy_binary(tmp_path: Path) -> Path:
    sample_file = tmp_path / "dummy.bin"
    sample_file.write_bytes(b"\x7fELF" + b"phase6 sample http://example /api/secret strcpy socket\n")
    return sample_file


def _fake_tool_runner(tool: str, args: list[str], timeout: int = 5) -> str | None:
    joined = " ".join(args)
    if tool == "file":
        return "ELF 64-bit LSB executable, x86-64, dynamically linked, pie executable, not stripped"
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


class FakeProvider:
    def __init__(self) -> None:
        self.calls = 0

    def complete(self, messages):
        self.calls += 1
        return """{
  "hypothesis": "The harness is a generic starting point for authorized local fuzzing.",
  "evidence": ["Template harness source", "Build script and README are generated", "Artifact metadata and analysis context are embedded"],
  "missing_evidence": ["Target-specific parser integration", "Seed corpus and protocol framing decisions"],
  "confidence": "medium",
  "safe_next_steps": ["Customize the parser entry point", "Use an isolated lab target", "Start with a small seed corpus"]
}"""


def _prepare_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    workspace_root = _make_workspace(tmp_path)
    sample_file = _write_dummy_binary(tmp_path)
    settings = Settings(workspace_root=workspace_root)
    artifact = ingest_artifact(settings, sample_file)

    import cancer.core.analysis as analysis_module

    monkeypatch.setattr(analysis_module, "_run_tool", _fake_tool_runner)
    run_analysis(settings, artifact.id)
    return settings, artifact


@pytest.mark.parametrize(
    ("harness_type", "expected_suffix", "expected_marker"),
    [
        ("file", ".c", "process_input"),
        ("stdin", ".c", "process_input"),
        ("afl", ".c", "__AFL_INIT"),
        ("libfuzzer", ".cc", "LLVMFuzzerTestOneInput"),
        ("boofuzz", ".py", "boofuzz"),
    ],
)
def test_harness_generation_templates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, harness_type: str, expected_suffix: str, expected_marker: str) -> None:
    settings, artifact = _prepare_workspace(tmp_path, monkeypatch)

    result = generate_harness(settings, artifact.id, harness_type)

    assert result.harness.harness_type == harness_type
    source_path = settings.workspace_root / result.harness.path
    readme_path = settings.workspace_root / result.harness.readme_path
    build_script_path = source_path.parent / "build.sh"

    assert source_path.exists()
    assert readme_path.exists()
    assert build_script_path.exists()
    assert source_path.suffix == expected_suffix
    assert expected_marker in source_path.read_text(encoding="utf-8")
    assert "authorized local" in readme_path.read_text(encoding="utf-8")
    assert "How to build" in readme_path.read_text(encoding="utf-8")
    assert "Safety notes" in readme_path.read_text(encoding="utf-8")

    listed = list_harnesses(settings, artifact.id)
    assert listed.items
    assert listed.items[0].id == result.harness.id


def test_harness_cli_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact = _prepare_workspace(tmp_path, monkeypatch)
    monkeypatch.chdir(settings.workspace_root)

    runner = CliRunner()
    generate_result = runner.invoke(cli_app, ["harness", "generate", "--artifact", artifact.id, "--type", "afl"])
    assert generate_result.exit_code == 0
    assert "Generated harness" in generate_result.stdout

    list_result = runner.invoke(cli_app, ["harness", "list", "--artifact", artifact.id])
    assert list_result.exit_code == 0
    assert "afl" in list_result.stdout

    harness_id = list_harnesses(settings, artifact.id).items[0].id
    show_result = runner.invoke(cli_app, ["harness", "show", harness_id])
    assert show_result.exit_code == 0
    assert "Source code:" in show_result.stdout
    assert "README:" in show_result.stdout

    fake_provider = FakeProvider()
    import cancer.llm.explain as explain_module

    monkeypatch.setattr(explain_module, "get_llm_provider", lambda _settings: fake_provider)

    explain_result = runner.invoke(cli_app, ["harness", "explain", harness_id])
    assert explain_result.exit_code == 0
    assert "Hypothesis:" in explain_result.stdout


def test_harness_api_and_explain(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact = _prepare_workspace(tmp_path, monkeypatch)
    fake_provider = FakeProvider()

    import cancer.llm.explain as explain_module

    monkeypatch.setattr(explain_module, "get_llm_provider", lambda _settings: fake_provider)
    monkeypatch.setenv("CANCER_WORKSPACE_ROOT", str(settings.workspace_root))

    import apps.api.deps as api_deps

    api_deps.get_settings.cache_clear()
    api_main = importlib.reload(importlib.import_module("apps.api.main"))

    client = TestClient(api_main.app)
    generate_response = client.post(f"/artifacts/{artifact.id}/harnesses", json={"type": "libfuzzer"})
    assert generate_response.status_code == 200
    generated = generate_response.json()
    assert generated["harness_type"] == "libfuzzer"

    list_response = client.get(f"/artifacts/{artifact.id}/harnesses")
    assert list_response.status_code == 200
    payload = list_response.json()
    assert payload["items"]

    harness_id = payload["items"][0]["id"]
    detail_response = client.get(f"/harnesses/{harness_id}")
    assert detail_response.status_code == 200
    assert "LLVMFuzzerTestOneInput" in detail_response.json()["source_text"]

    explain_response = client.post(f"/harnesses/{harness_id}/explain")
    assert explain_response.status_code == 200
    assert explain_response.json()["prompt_type"] == "harness"
    assert "Hypothesis:" in explain_response.json()["rendered_text"]

    notes_response = client.get(f"/explain/notes/harness/{harness_id}")
    assert notes_response.status_code == 200
    assert notes_response.json()[0]["rendered_text"].startswith("Hypothesis:")


def test_harness_missing_artifact_returns_clear_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    workspace_root = _make_workspace(tmp_path)
    settings = Settings(workspace_root=workspace_root)

    with pytest.raises(LookupError):
        generate_harness(settings, "missing-artifact", "file")

    monkeypatch.setenv("CANCER_WORKSPACE_ROOT", str(settings.workspace_root))
    import apps.api.deps as api_deps

    api_deps.get_settings.cache_clear()
    api_main = importlib.reload(importlib.import_module("apps.api.main"))
    client = TestClient(api_main.app)

    response = client.post("/artifacts/missing-artifact/harnesses", json={"type": "file"})
    assert response.status_code == 404
