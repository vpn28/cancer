from __future__ import annotations

import json
import importlib
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from cancer.core.analysis import run_analysis
from cancer.core.artifacts import ingest_artifact
from cancer.core.config import Settings
from cancer.core.functions import extract_functions, list_functions
from cancer.core.ghidra import ghidra_decompiled_root, ghidra_exports_root
from cancer.core.workspace import initialize_workspace


def _make_workspace(tmp_path: Path) -> Path:
    initialize_workspace(tmp_path, "demo")
    return tmp_path


def _write_dummy_binary(tmp_path: Path) -> Path:
    sample_file = tmp_path / "dummy.bin"
    sample_file.write_bytes(
        b"\x7fELF" + b"phase5 sample http://example /api/secret strcpy socket\n"
    )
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
    if tool == "rabin2" and "-qj" in joined:
        return """[
  {
    "name": "sym.main",
    "address": "0x401000",
    "size": 2048,
    "calls": ["strcpy", "socket", "system", "recv", "send"],
    "strings": ["http://example", "/api/secret", "parser"]
  },
  {
    "name": "sym.helper",
    "address": "0x401800",
    "size": 128,
    "calls": ["memcpy"],
    "strings": ["debug"]
  }
]
"""
    return None


class FakeProvider:
    def __init__(self) -> None:
        self.calls = 0

    def complete(self, messages):
        self.calls += 1
        return """{
  "hypothesis": "The function appears to be a network-facing parser entry point.",
  "evidence": ["large function", "socket and strcpy calls", "http and /api/ strings"],
  "missing_evidence": ["No function-level disassembly review", "No runtime traces"],
  "confidence": "medium",
  "safe_next_steps": ["Inspect call graph", "Review parser inputs", "Preserve samples for later triage"]
}"""


def _prepare_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    workspace_root = _make_workspace(tmp_path)
    sample_file = _write_dummy_binary(tmp_path)
    settings = Settings(workspace_root=workspace_root)
    artifact = ingest_artifact(settings, sample_file)

    import cancer.core.analysis as analysis_module
    import cancer.core.functions as functions_module

    monkeypatch.setattr(analysis_module, "_run_tool", _fake_tool_runner)
    monkeypatch.setattr(functions_module, "_run_tool", _fake_tool_runner)
    run_analysis(settings, artifact.id)
    return settings, artifact


def test_function_extraction_and_scoring(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact = _prepare_workspace(tmp_path, monkeypatch)

    result = extract_functions(settings, artifact.id)

    assert result.functions
    top = result.functions[0]
    assert top.risk_score >= 90
    assert "network-related strings" in top.suspicious_indicators
    assert "memory-related API calls" in top.suspicious_indicators
    assert "command execution API calls" in top.suspicious_indicators


def test_function_cli_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact = _prepare_workspace(tmp_path, monkeypatch)
    monkeypatch.chdir(settings.workspace_root)

    runner = CliRunner()
    list_result = runner.invoke(cli_app, ["functions", "--artifact", artifact.id])

    assert list_result.exit_code == 0
    assert "sym.main" in list_result.stdout

    extracted = list_functions(settings, artifact.id)
    function_id = extracted.functions[0].id
    show_result = runner.invoke(cli_app, ["function", "show", function_id])

    assert show_result.exit_code == 0
    assert function_id in show_result.stdout
    assert "Risk Score" in show_result.stdout


def test_function_api_and_explain(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact = _prepare_workspace(tmp_path, monkeypatch)
    fake_provider = FakeProvider()

    import cancer.llm.explain as explain_module

    monkeypatch.setattr(explain_module, "get_llm_provider", lambda _settings: fake_provider)
    monkeypatch.setenv("CANCER_WORKSPACE_ROOT", str(settings.workspace_root))

    import apps.api.deps as api_deps

    api_deps.get_settings.cache_clear()
    api_main = importlib.reload(importlib.import_module("apps.api.main"))

    client = TestClient(api_main.app)
    list_response = client.get(f"/artifacts/{artifact.id}/functions?sort=risk_desc")
    assert list_response.status_code == 200
    payload = list_response.json()
    assert payload["items"]

    function_id = payload["items"][0]["id"]
    detail_response = client.get(f"/functions/{function_id}")
    assert detail_response.status_code == 200
    assert detail_response.json()["name"]

    explain_response = client.post(f"/explain/function/{function_id}")
    assert explain_response.status_code == 200
    assert explain_response.json()["prompt_type"] == "function"
    assert "Hypothesis:" in explain_response.json()["rendered_text"]

    notes_response = client.get(f"/explain/notes/function/{function_id}")
    assert notes_response.status_code == 200
    assert notes_response.json()[0]["rendered_text"].startswith("Hypothesis:")


def test_function_api_includes_ghidra_exports(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact = _prepare_workspace(tmp_path, monkeypatch)
    exports_root = ghidra_exports_root(settings, artifact.id)
    decompiled_root = ghidra_decompiled_root(settings, artifact.id)
    decompiled_root.mkdir(parents=True, exist_ok=True)

    (exports_root / "functions.json").parent.mkdir(parents=True, exist_ok=True)
    (exports_root / "functions.json").write_text(
        json.dumps(
            [
                {
                    "name": "sym.main",
                    "address": "0x401000",
                    "size": 2048,
                    "calls": ["sym.helper"],
                    "strings": ["http://example", "/api/secret"],
                },
                {
                    "name": "sym.helper",
                    "address": "0x401100",
                    "size": 128,
                    "calls": [],
                    "strings": ["debug"],
                },
            ]
        ),
        encoding="utf-8",
    )
    (exports_root / "callgraph.json").write_text(
        json.dumps({"edges": [{"source": "sym.main", "target": "sym.helper"}]}),
        encoding="utf-8",
    )
    (exports_root / "xrefs.json").write_text(
        json.dumps({"items": [{"source": "sym.main", "target": "0x401100"}]}),
        encoding="utf-8",
    )
    (decompiled_root / "fn_0x401000.c").write_text("int sym_main(void) { return 0; }", encoding="utf-8")

    headless_path = tmp_path / "analyzeHeadless.bat"
    headless_path.write_text("echo ghidra", encoding="utf-8")

    monkeypatch.setenv("CANCER_WORKSPACE_ROOT", str(settings.workspace_root))
    monkeypatch.setenv("CANCER_GHIDRA_ENABLED", "true")
    monkeypatch.setenv("CANCER_GHIDRA_HEADLESS_PATH", str(headless_path))
    import apps.api.deps as api_deps

    api_deps.get_settings.cache_clear()
    api_main = importlib.reload(importlib.import_module("apps.api.main"))
    import cancer.core.ghidra as ghidra_module

    monkeypatch.setattr(
        ghidra_module.GhidraHeadlessRunner,
        "analyze",
        lambda self, current_settings, current_artifact_id: SimpleNamespace(
            ok=True,
            warnings=["mock warning"],
            exports={"functions": ["sym.main"]},
            command=[str(headless_path)],
            stdout="ghidra ok",
            stderr="",
            log_path=str(tmp_path / "ghidra.log"),
        ),
    )

    client = TestClient(api_main.app)
    status_response = client.get("/ghidra/check")
    assert status_response.status_code == 200
    status_payload = status_response.json()
    assert status_payload["configured"] is True
    assert status_payload["available"] is True

    analyze_response = client.post(f"/ghidra/analyze/{artifact.id}")
    assert analyze_response.status_code == 200
    analyze_payload = analyze_response.json()
    assert analyze_payload["ok"] is True
    assert analyze_payload["warnings"] == ["mock warning"]

    list_response = client.get(f"/artifacts/{artifact.id}/functions?sort=risk_desc")
    assert list_response.status_code == 200

    payload = list_response.json()
    function_item = next(item for item in payload["items"] if item["name"] == "sym.main")
    assert function_item["source"] == "ghidra"
    assert function_item["decompiled_preview"]
    assert function_item["ghidra_status"] == "completed"
    assert function_item["callers"] or function_item["callees"]
    assert function_item["xrefs_from"]

    decompiled_response = client.get(f"/functions/{function_item['id']}/decompiled")
    assert decompiled_response.status_code == 200
    decompiled_payload = decompiled_response.json()
    assert decompiled_payload["decompiled_text"].startswith("int sym_main")
    assert decompiled_payload["source"] == "ghidra"


def test_function_missing_function_returns_clear_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact = _prepare_workspace(tmp_path, monkeypatch)
    monkeypatch.setenv("CANCER_WORKSPACE_ROOT", str(settings.workspace_root))

    import apps.api.deps as api_deps

    api_deps.get_settings.cache_clear()
    api_main = importlib.reload(importlib.import_module("apps.api.main"))

    client = TestClient(api_main.app)
    response = client.get("/functions/missing-function")
    assert response.status_code == 404
