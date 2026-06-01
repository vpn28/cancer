from __future__ import annotations

from pathlib import Path

import importlib

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from cancer.core.analysis import run_analysis
from cancer.core.config import Settings
from cancer.core.artifacts import ingest_artifact
from cancer.core.workspace import initialize_workspace


def _make_workspace(tmp_path: Path) -> Path:
    initialize_workspace(tmp_path, "demo")
    return tmp_path


def _write_dummy_binary(tmp_path: Path) -> Path:
    sample_file = tmp_path / "dummy.bin"
    sample_file.write_bytes(
        b"\x7fELF" + b"phase3 sample http://example /api/secret strcpy socket\n"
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
    return None


def test_analysis_service_extracts_results(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    workspace_root = _make_workspace(tmp_path)
    sample_file = _write_dummy_binary(tmp_path)
    settings = Settings(workspace_root=workspace_root)
    artifact = ingest_artifact(settings, sample_file)

    import cancer.core.analysis as analysis_module

    monkeypatch.setattr(analysis_module, "_run_tool", _fake_tool_runner)

    result = run_analysis(settings, artifact.id)

    assert result.file_format == "ELF"
    assert result.architecture == "x86_64"
    assert result.platform == "linux"
    assert ".text" in result.sections
    assert "strcpy" in result.imports
    assert "socket" in result.suspicious_apis
    assert "http://example" in result.interesting_strings
    assert result.hardening["pie"] == "yes"
    assert result.hardening["canary"] == "yes"


def test_analysis_service_handles_missing_tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    workspace_root = _make_workspace(tmp_path)
    sample_file = _write_dummy_binary(tmp_path)
    settings = Settings(workspace_root=workspace_root)
    artifact = ingest_artifact(settings, sample_file)

    import cancer.core.analysis as analysis_module

    monkeypatch.setattr(analysis_module, "_run_tool", lambda *args, **kwargs: None)

    result = run_analysis(settings, artifact.id)

    assert result.status == "completed"
    assert result.strings
    assert result.warnings


def test_analysis_cli_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    workspace_root = _make_workspace(tmp_path)
    sample_file = _write_dummy_binary(tmp_path)
    settings = Settings(workspace_root=workspace_root)
    artifact = ingest_artifact(settings, sample_file)

    import cancer.core.analysis as analysis_module

    monkeypatch.setattr(analysis_module, "_run_tool", _fake_tool_runner)
    monkeypatch.chdir(workspace_root)

    runner = CliRunner()
    analyze_result = runner.invoke(cli_app, ["analyze", "--artifact", artifact.id])
    strings_result = runner.invoke(cli_app, ["strings", "--artifact", artifact.id])
    imports_result = runner.invoke(cli_app, ["imports", "--artifact", artifact.id])
    hardening_result = runner.invoke(cli_app, ["hardening", "--artifact", artifact.id])

    assert analyze_result.exit_code == 0
    assert "Format: ELF" in analyze_result.stdout
    assert "Suspicious APIs:" in analyze_result.stdout
    assert strings_result.exit_code == 0
    assert "http://example" in strings_result.stdout
    assert imports_result.exit_code == 0
    assert "strcpy" in imports_result.stdout
    assert hardening_result.exit_code == 0
    assert "pie: yes" in hardening_result.stdout


def test_analysis_api_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    workspace_root = _make_workspace(tmp_path)
    sample_file = _write_dummy_binary(tmp_path)
    settings = Settings(workspace_root=workspace_root)
    artifact = ingest_artifact(settings, sample_file)

    import cancer.core.analysis as analysis_module

    monkeypatch.setattr(analysis_module, "_run_tool", _fake_tool_runner)
    monkeypatch.setenv("CANCER_WORKSPACE_ROOT", str(workspace_root))

    import apps.api.deps as api_deps

    api_deps.get_settings.cache_clear()
    api_main = importlib.reload(importlib.import_module("apps.api.main"))

    client = TestClient(api_main.app)

    run_response = client.post(f"/analysis/{artifact.id}/run")
    assert run_response.status_code == 200
    assert run_response.json()["file_format"] == "ELF"

    get_response = client.get(f"/analysis/{artifact.id}")
    assert get_response.status_code == 200
    assert get_response.json()["architecture"] == "x86_64"

    strings_response = client.get(f"/analysis/{artifact.id}/strings")
    assert strings_response.status_code == 200
    assert "http://example" in strings_response.json()["strings"]

    imports_response = client.get(f"/analysis/{artifact.id}/imports")
    assert imports_response.status_code == 200
    assert "strcpy" in imports_response.json()["imports"]
