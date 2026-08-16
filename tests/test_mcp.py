from __future__ import annotations

import importlib
from pathlib import Path

import pytest
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from apps.mcp import server as mcp_server
from cancer.core.analysis import run_analysis
from cancer.core.artifacts import ingest_artifact
from cancer.core.config import Settings
from cancer.core.crashes import import_crashes
from cancer.core.fuzzing import create_campaign
from cancer.core.harnesses import generate_harness
from cancer.core.reports import generate_report
from cancer.core.workspace import initialize_workspace


def _make_workspace(tmp_path: Path) -> Path:
    initialize_workspace(tmp_path, "demo")
    return tmp_path


def _write_dummy_binary(tmp_path: Path) -> Path:
    sample_file = tmp_path / "dummy.bin"
    sample_file.write_bytes(b"\x7fELF" + b"phase10 sample http://example /api/secret strcpy socket\n")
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
    crash_result = import_crashes(settings, campaign.id)

    report = generate_report(settings, artifact_id=artifact.id)

    return settings, artifact, harness.harness, campaign, crash_result.items[0], report


class FakeMcpServer:
    def __init__(self) -> None:
        self.called = False

    def __call__(self) -> None:
        self.called = True


class FakeExplainProvider:
    def __init__(self) -> None:
        self.calls = 0

    def complete(self, messages):
        self.calls += 1
        return """{
  "hypothesis": "The evidence suggests a local memory-safety issue or parser defect.",
  "evidence": ["Static analysis evidence", "Crash trace evidence"],
  "missing_evidence": ["No patched-build validation"],
  "confidence": "medium",
  "safe_next_steps": ["Review the evidence", "Validate locally", "Document the remediation plan"]
}"""


class FakeReportProvider:
    def __init__(self) -> None:
        self.calls = 0

    def complete(self, messages):
        self.calls += 1
        return """{
  "title": "MCP Draft Report",
  "summary": "Evidence suggests a root cause candidate that remains under review.",
  "scope": "Local artifact and crash triage scope.",
  "affected_artifact": "The selected local artifact.",
  "evidence": ["Analysis output", "Crash evidence"],
  "root_cause_hypothesis": "The evidence suggests a parser defect.",
  "impact_hypothesis": "The issue may cause process failure.",
  "missing_evidence": ["No debugger-backed validation yet"],
  "reproduction_notes": "Validate only in the authorized workspace.",
  "mitigation": "Harden input handling and rerun tests.",
  "timeline": ["Artifact ingested", "Crash imported", "Report generated"],
  "appendix": ["Mocked draft"]
}"""


def test_mcp_tool_registry_and_metadata() -> None:
    tools = mcp_server.list_tools()
    names = [tool["name"] for tool in tools]

    assert len(tools) >= 16
    assert "cancer_project_list" in names
    assert "cancer_artifact_ingest" in names
    assert "cancer_generate_report" in names
    assert "cancer_ghidra_check" in names
    assert "cancer_ghidra_analyze" in names
    assert "cancer_get_decompiled_function" in names
    assert any(tool["annotations"]["approvalRequired"] for tool in tools if tool["name"] == "cancer_generate_report")
    assert any(tool["annotations"]["readOnlyHint"] for tool in tools if tool["name"] == "cancer_project_list")
    assert any(tool["annotations"]["readOnlyHint"] for tool in tools if tool["name"] == "cancer_ghidra_check")
    assert any(tool["annotations"]["approvalRequired"] for tool in tools if tool["name"] == "cancer_ghidra_analyze")


def test_mcp_jsonrpc_dispatch_and_blocking(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact, harness, campaign, crash, report = _prepare_workspace(tmp_path, monkeypatch)
    monkeypatch.setenv("CANCER_WORKSPACE_ROOT", str(settings.workspace_root))

    import apps.api.deps as api_deps
    import cancer.llm.explain as explain_module
    import cancer.llm.reports as report_llm_module

    api_deps.get_settings.cache_clear()
    monkeypatch.setattr(explain_module, "get_llm_provider", lambda _settings: FakeExplainProvider())
    monkeypatch.setattr(report_llm_module, "get_llm_provider", lambda _settings: FakeReportProvider())

    project_response = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "cancer_project_list", "arguments": {}}})
    profile_response = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "cancer_artifact_profile", "arguments": {"artifact_id": artifact.id}}})
    explain_artifact_response = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "cancer_explain_artifact", "arguments": {"artifact_id": artifact.id}}})
    crash_response = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "cancer_list_crashes", "arguments": {"campaign_id": campaign.id}}})
    explain_crash_response = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "cancer_explain_crash", "arguments": {"crash_id": crash.id}}})
    report_response = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "cancer_generate_report", "arguments": {"artifact_id": artifact.id}}})
    blocked_response = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "cancer_exploit_target", "arguments": {}}})
    ghidra_check_response = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "cancer_ghidra_check", "arguments": {}}})
    ghidra_analyze_response = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "cancer_ghidra_analyze", "arguments": {}}})
    decompiled_response = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "cancer_get_decompiled_function", "arguments": {}}})

    assert project_response["result"]["ok"] is True
    assert profile_response["result"]["ok"] is True
    assert explain_artifact_response["result"]["ok"] is True
    assert crash_response["result"]["ok"] is True
    assert explain_crash_response["result"]["ok"] is True
    assert report_response["result"]["ok"] is True
    assert report_response["result"]["approval_required"] is True
    assert blocked_response["result"]["blocked"] is True
    assert "unsupported" in blocked_response["result"]["reason"].lower()
    assert ghidra_check_response["result"]["ok"] is True
    assert ghidra_check_response["result"]["tool"] == "cancer_ghidra_check"
    assert ghidra_analyze_response["result"]["blocked"] is True
    assert ghidra_analyze_response["result"]["approval_required"] is True
    assert decompiled_response["result"]["blocked"] is True

    for response in (project_response, profile_response, explain_artifact_response, crash_response, explain_crash_response, report_response, blocked_response, ghidra_check_response, ghidra_analyze_response, decompiled_response):
        assert "ok" in response["result"] or response["result"].get("blocked") is True
        if "result" in response and not response["result"].get("blocked"):
            assert "tool" in response["result"]
            assert "approval_required" in response["result"]
            assert "data" in response["result"]
            assert "warnings" in response["result"]
            assert "safe_next_steps" in response["result"]


def test_mcp_server_initialize_and_tools_list() -> None:
    init_response = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    list_response = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})

    assert init_response["result"]["serverInfo"]["name"] == "Cancer MCP Server"
    assert len(list_response["result"]["tools"]) >= 13


def test_mcp_cli_serve_command(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_server = FakeMcpServer()
    import apps.cli.main as cli_main

    monkeypatch.setattr(cli_main, "serve_mcp_stdio", fake_server)

    runner = CliRunner()
    result = runner.invoke(cli_app, ["mcp", "serve"])

    assert result.exit_code == 0
    assert fake_server.called is True
