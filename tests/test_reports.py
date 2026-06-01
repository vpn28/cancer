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
from cancer.core.crashes import import_crashes
from cancer.core.findings import create_finding_from_crash, list_findings
from cancer.core.fuzzing import create_campaign
from cancer.core.harnesses import generate_harness
from cancer.core.reports import generate_report, get_report, list_reports
from cancer.core.workspace import initialize_workspace


def _make_workspace(tmp_path: Path) -> Path:
    initialize_workspace(tmp_path, "demo")
    return tmp_path


def _write_dummy_binary(tmp_path: Path) -> Path:
    sample_file = tmp_path / "dummy.bin"
    sample_file.write_bytes(b"\x7fELF" + b"phase9 sample http://example /api/secret strcpy socket\n")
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


class FakeReportProvider:
    def __init__(self) -> None:
        self.calls = 0

    def complete(self, messages):
        self.calls += 1
        return """{
  "title": "Custom Report Title",
  "summary": "Evidence suggests a root cause candidate that needs further validation.",
  "scope": "Artifact and crash triage scope.",
  "affected_artifact": "The affected artifact is the selected binary sample.",
  "evidence": ["Crash trace", "Analysis signals", "Workspace metadata"],
  "root_cause_hypothesis": "The evidence suggests a suspected parser defect.",
  "impact_hypothesis": "The issue may cause process failure or memory corruption symptoms.",
  "missing_evidence": ["No patched build validation yet"],
  "reproduction_notes": "Validate only in the authorized workspace.",
  "mitigation": "Harden the parser and re-test.",
  "timeline": ["Artifact ingested.", "Crash imported.", "Report generated."],
  "appendix": ["Mocked LLM draft"]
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
    source_path = settings.workspace_root / Path(harness.harness.path)
    source_path.with_name("harness").write_text("binary placeholder", encoding="utf-8")

    campaign = create_campaign(settings, artifact.id, harness.harness.id, engine="afl++", timeout_seconds=60)
    output_root = settings.workspace_root / Path(campaign.output_path)
    logs_root = settings.workspace_root / Path(campaign.log_path).parent
    (output_root / "default" / "crashes").mkdir(parents=True, exist_ok=True)
    (output_root / "default" / "hangs").mkdir(parents=True, exist_ok=True)
    logs_root.mkdir(parents=True, exist_ok=True)

    crash_log = """
==1234==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x000000000000 at pc 0x401000 bp 0x7ffd0000 sp 0x7ffd0000
#0 0x401000 in parse_input /workspace/src/parser.c:123
#1 0x401100 in main /workspace/src/main.c:44
reproduce with: ./harness @@
"""
    (logs_root / "asan.log").write_text(crash_log, encoding="utf-8")
    (output_root / "default" / "crashes" / "id_000001_src_000000_op_havoc_rep_2").write_text("crash-a", encoding="utf-8")
    (output_root / "default" / "hangs" / "id_000002_src_000001_op_havoc_rep_2").write_text("hang-a", encoding="utf-8")

    crash_result = import_crashes(settings, campaign.id)
    crash = crash_result.items[0]

    return settings, artifact, campaign, crash


def _required_sections(markdown_text: str) -> None:
    required_sections = [
        "## Summary",
        "## Scope",
        "## Affected Artifact",
        "## Evidence",
        "## Root Cause Hypothesis",
        "## Impact Hypothesis",
        "## Missing Evidence",
        "## Reproduction Notes",
        "## Mitigation",
        "## Timeline",
        "## Appendix",
    ]
    for section in required_sections:
        assert section in markdown_text


def test_report_service_generate_from_artifact_and_sections(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact, campaign, crash = _prepare_workspace(tmp_path, monkeypatch)

    report = generate_report(settings, artifact_id=artifact.id)

    assert report.path.endswith("report.md")
    report_path = settings.workspace_root / Path(report.path)
    assert report_path.exists()
    markdown_text = report_path.read_text(encoding="utf-8")
    _required_sections(markdown_text)
    assert report.title in markdown_text

    loaded = get_report(settings, report.id)
    assert loaded is not None
    assert loaded["markdown_text"].startswith("# ")

    findings = list_findings(settings)
    assert findings.items
    assert findings.items[0].artifact_id == artifact.id


def test_report_service_generate_from_crash_and_create_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact, campaign, crash = _prepare_workspace(tmp_path, monkeypatch)

    finding = create_finding_from_crash(settings, crash.id)
    assert finding.crash_id == crash.id
    assert finding.artifact_id == artifact.id
    assert finding.evidence
    assert finding.status in {"root_cause_candidate", "investigating"}

    report = generate_report(settings, crash_id=crash.id)
    report_markdown = (settings.workspace_root / Path(report.path)).read_text(encoding="utf-8")
    _required_sections(report_markdown)
    assert crash.id in report_markdown
    assert report.finding_id == finding.id


def test_report_cli_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact, campaign, crash = _prepare_workspace(tmp_path, monkeypatch)
    monkeypatch.chdir(settings.workspace_root)

    runner = CliRunner()
    generate_result = runner.invoke(cli_app, ["report", "generate", "--artifact", artifact.id])
    assert generate_result.exit_code == 0
    assert "Generated report" in generate_result.stdout

    report_id = generate_result.stdout.split()[2]
    list_result = runner.invoke(cli_app, ["report", "list"])
    assert list_result.exit_code == 0
    assert "Format" in list_result.stdout

    show_result = runner.invoke(cli_app, ["report", "show", report_id])
    assert show_result.exit_code == 0
    assert "Markdown preview:" in show_result.stdout
    assert "## Summary" in show_result.stdout


def test_report_api_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact, campaign, crash = _prepare_workspace(tmp_path, monkeypatch)
    monkeypatch.setenv("CANCER_WORKSPACE_ROOT", str(settings.workspace_root))

    import apps.api.deps as api_deps

    api_deps.get_settings.cache_clear()
    api_main = importlib.reload(importlib.import_module("apps.api.main"))
    client = TestClient(api_main.app)

    create_response = client.post("/reports/generate", json={"artifact_id": artifact.id, "format": "markdown"})
    assert create_response.status_code == 200
    report_payload = create_response.json()
    assert report_payload["path"].endswith("report.md")

    list_response = client.get("/reports")
    assert list_response.status_code == 200
    assert list_response.json()["items"]

    report_id = report_payload["id"]
    show_response = client.get(f"/reports/{report_id}")
    assert show_response.status_code == 200
    assert "markdown_text" in show_response.json()
    assert "## Summary" in show_response.json()["markdown_text"]

    findings_response = client.get("/findings")
    assert findings_response.status_code == 200
    finding_id = findings_response.json()["items"][0]["id"]

    finding_show_response = client.get(f"/findings/{finding_id}")
    assert finding_show_response.status_code == 200
    assert finding_show_response.json()["artifact_id"] == artifact.id


def test_llm_report_draft_with_mocked_llm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact, campaign, crash = _prepare_workspace(tmp_path, monkeypatch)
    fake_provider = FakeReportProvider()

    import cancer.llm.reports as report_llm_module

    monkeypatch.setattr(report_llm_module, "get_llm_provider", lambda _settings: fake_provider)

    report = generate_report(settings, artifact_id=artifact.id)
    report_text = (settings.workspace_root / Path(report.path)).read_text(encoding="utf-8")

    assert fake_provider.calls == 1
    assert "Custom Report Title" in report_text
    assert "Mocked LLM draft" in report_text


def test_missing_artifact_or_crash_handling(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact, campaign, crash = _prepare_workspace(tmp_path, monkeypatch)

    with pytest.raises(ValueError):
        generate_report(settings)

    with pytest.raises(LookupError):
        generate_report(settings, artifact_id="missing-artifact")

    with pytest.raises(LookupError):
        generate_report(settings, crash_id="missing-crash")


def test_report_missing_report_returns_clear_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact, campaign, crash = _prepare_workspace(tmp_path, monkeypatch)
    monkeypatch.setenv("CANCER_WORKSPACE_ROOT", str(settings.workspace_root))

    import apps.api.deps as api_deps

    api_deps.get_settings.cache_clear()
    api_main = importlib.reload(importlib.import_module("apps.api.main"))

    client = TestClient(api_main.app)
    response = client.get("/reports/missing-report")
    assert response.status_code == 404
