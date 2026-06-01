from __future__ import annotations

import importlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from cancer.core.analysis import run_analysis
from cancer.core.artifacts import ingest_artifact
from cancer.core.config import Settings
from cancer.core.crashes import get_crash, import_crashes, list_crashes
from cancer.core.fuzzing import create_campaign
from cancer.core.harnesses import generate_harness
from cancer.core.workspace import initialize_workspace


def _make_workspace(tmp_path: Path) -> Path:
    initialize_workspace(tmp_path, "demo")
    return tmp_path


def _write_dummy_binary(tmp_path: Path) -> Path:
    sample_file = tmp_path / "dummy.bin"
    sample_file.write_bytes(b"\x7fELF" + b"phase8 sample http://example /api/secret strcpy socket\n")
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
  "hypothesis": "The crash appears consistent with a local memory safety failure.",
  "evidence": ["sanitizer trace", "signal classification", "deduplicated crash evidence"],
  "missing_evidence": ["No repro command confirmed"],
  "confidence": "medium",
  "safe_next_steps": ["Review the stack trace", "Compare the dedup group across inputs", "Keep testing inside the workspace only"]
}"""


def _prepare_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    workspace_root = _make_workspace(tmp_path)
    sample_file = _write_dummy_binary(tmp_path)
    settings = Settings(workspace_root=workspace_root)
    artifact = ingest_artifact(settings, sample_file)

    import cancer.core.analysis as analysis_module

    monkeypatch.setattr(analysis_module, "_run_tool", _fake_tool_runner)
    run_analysis(settings, artifact.id)

    harness = generate_harness(settings, artifact.id, "file")
    campaign = create_campaign(settings, artifact.id, harness.harness.id, engine="afl++", timeout_seconds=60)

    output_root = settings.workspace_root / Path(campaign.output_path)
    logs_root = settings.workspace_root / Path(campaign.log_path).parent
    (output_root / "default" / "crashes").mkdir(parents=True, exist_ok=True)
    (output_root / "default" / "hangs").mkdir(parents=True, exist_ok=True)
    logs_root.mkdir(parents=True, exist_ok=True)

    sanitizer_log = """
==1234==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x000000000000 at pc 0x401000 bp 0x7ffd0000 sp 0x7ffd0000
#0 0x401000 in parse_input /workspace/src/parser.c:123
#1 0x401100 in main /workspace/src/main.c:44
reproduce with: ./harness @@
"""
    (logs_root / "asan.log").write_text(sanitizer_log, encoding="utf-8")
    (output_root / "default" / "crashes" / "id_000001_src_000000_op_havoc_rep_2").write_text("crash-a", encoding="utf-8")
    (output_root / "default" / "crashes" / "id_000002_src_000001_op_havoc_rep_2").write_text("crash-b", encoding="utf-8")
    (output_root / "default" / "hangs" / "id_000003_src_000002_op_havoc_rep_2").write_text("hang", encoding="utf-8")

    return settings, artifact, harness.harness, campaign, sanitizer_log


def test_crash_service_import_dedups_and_parses_logs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact, harness, campaign, sanitizer_log = _prepare_workspace(tmp_path, monkeypatch)

    result = import_crashes(settings, campaign.id)

    assert result.imported_count == 2
    assert len(result.items) == 2
    assert not result.warnings

    crashes = list_crashes(settings, campaign_id=campaign.id)
    assert len(crashes.items) == 2

    crash = next(item for item in crashes.items if item.crash_kind == "crash")
    assert crash.crash_kind == "crash"
    assert crash.severity_hint == "high"
    assert crash.suspected_type == "oob_write_candidate"
    assert crash.signal == ""
    assert "heap-buffer-overflow" in crash.stack_trace.lower()
    assert crash.repro_command == "./harness @@"

    loaded = get_crash(settings, crash.id)
    assert loaded is not None
    assert loaded.dedup_group == crash.dedup_group


def test_crash_service_missing_campaign_and_empty_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact, harness, campaign, _ = _prepare_workspace(tmp_path, monkeypatch)

    with pytest.raises(LookupError):
        import_crashes(settings, "missing-campaign")

    empty_campaign = create_campaign(settings, artifact.id, harness.id, engine="afl++", timeout_seconds=60)
    empty_output_root = settings.workspace_root / Path(empty_campaign.output_path)
    empty_output_root.mkdir(parents=True, exist_ok=True)

    empty_result = import_crashes(settings, empty_campaign.id)
    assert empty_result.imported_count == 0
    assert empty_result.items == []
    assert empty_result.warnings


def test_crash_cli_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact, harness, campaign, _ = _prepare_workspace(tmp_path, monkeypatch)
    monkeypatch.chdir(settings.workspace_root)

    runner = CliRunner()
    import_result = runner.invoke(cli_app, ["crash", "import", "--campaign", campaign.id])
    assert import_result.exit_code == 0
    assert "Imported 2 crash record(s)" in import_result.stdout

    list_result = runner.invoke(cli_app, ["crash", "list", "--campaign", campaign.id])
    assert list_result.exit_code == 0
    assert "Severity" in list_result.stdout

    crash_id = list_crashes(settings, campaign_id=campaign.id).items[0].id
    show_result = runner.invoke(cli_app, ["crash", "show", crash_id])
    assert show_result.exit_code == 0
    assert "Dedup group:" in show_result.stdout

    fake_provider = FakeProvider()

    import cancer.llm.explain as explain_module

    monkeypatch.setattr(explain_module, "get_llm_provider", lambda _settings: fake_provider)
    explain_result = runner.invoke(cli_app, ["crash", "explain", crash_id])
    assert explain_result.exit_code == 0


def test_crash_missing_crash_returns_clear_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact, harness, campaign, _ = _prepare_workspace(tmp_path, monkeypatch)
    monkeypatch.setenv("CANCER_WORKSPACE_ROOT", str(settings.workspace_root))

    import apps.api.deps as api_deps

    api_deps.get_settings.cache_clear()
    api_main = importlib.reload(importlib.import_module("apps.api.main"))

    client = TestClient(api_main.app)
    response = client.get("/crashes/missing-crash")
    assert response.status_code == 404


def test_crash_api_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact, harness, campaign, _ = _prepare_workspace(tmp_path, monkeypatch)
    monkeypatch.setenv("CANCER_WORKSPACE_ROOT", str(settings.workspace_root))

    import apps.api.deps as api_deps

    api_deps.get_settings.cache_clear()
    api_main = importlib.reload(importlib.import_module("apps.api.main"))

    client = TestClient(api_main.app)

    import_response = client.post(f"/crashes/import?campaign_id={campaign.id}")
    assert import_response.status_code == 200
    import_payload = import_response.json()
    assert import_payload["imported_count"] == 2
    assert len(import_payload["items"]) == 2

    list_response = client.get(f"/crashes?campaign_id={campaign.id}")
    assert list_response.status_code == 200
    list_payload = list_response.json()
    assert len(list_payload["items"]) == 2

    crash_id = list_payload["items"][0]["id"]
    show_response = client.get(f"/crashes/{crash_id}")
    assert show_response.status_code == 200
    assert show_response.json()["campaign_id"] == campaign.id

    fake_provider = FakeProvider()

    import cancer.llm.explain as explain_module

    monkeypatch.setattr(explain_module, "get_llm_provider", lambda _settings: fake_provider)
    explain_response = client.post(f"/explain/crash/{crash_id}")
    assert explain_response.status_code == 200
    assert explain_response.json()["prompt_type"] == "crash"
    assert "Hypothesis:" in explain_response.json()["rendered_text"]