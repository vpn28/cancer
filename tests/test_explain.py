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
from cancer.core.workspace import initialize_workspace


def _make_workspace(tmp_path: Path) -> Path:
    initialize_workspace(tmp_path, "demo")
    return tmp_path


def _write_dummy_binary(tmp_path: Path) -> Path:
    sample_file = tmp_path / "dummy.bin"
    sample_file.write_bytes(
        b"\x7fELF" + b"phase4 sample http://example /api/secret strcpy socket\n"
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


class FakeProvider:
    def __init__(self) -> None:
        self.calls = 0

    def complete(self, messages):
        self.calls += 1
        return """{
  "hypothesis": "The binary appears to be a small network-facing parser or utility.",
  "evidence": ["ELF x86-64 metadata", "suspicious socket and strcpy usage", "http and /api/ strings"],
  "missing_evidence": ["No function-level review yet", "No runtime traces"],
  "confidence": "medium",
  "safe_next_steps": ["Review imported APIs", "Inspect parser entry points", "Preserve sample inputs for later triage"]
}"""


def _prepare_analysis(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    workspace_root = _make_workspace(tmp_path)
    sample_file = _write_dummy_binary(tmp_path)
    settings = Settings(workspace_root=workspace_root)
    artifact = ingest_artifact(settings, sample_file)

    import cancer.core.analysis as analysis_module

    monkeypatch.setattr(analysis_module, "_run_tool", _fake_tool_runner)
    run_analysis(settings, artifact.id)
    return settings, artifact


def test_explain_service_creates_and_caches_notes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact = _prepare_analysis(tmp_path, monkeypatch)

    fake_provider = FakeProvider()

    import cancer.llm.explain as explain_module

    monkeypatch.setattr(explain_module, "get_llm_provider", lambda _settings: fake_provider)

    note_one = explain_module.explain_artifact(settings, artifact.id)
    note_two = explain_module.explain_artifact(settings, artifact.id)

    assert note_one.id == note_two.id
    assert fake_provider.calls == 1
    assert note_one.hypothesis
    assert note_one.evidence
    assert note_one.missing_evidence
    assert note_one.safe_next_steps


def test_explain_cli_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact = _prepare_analysis(tmp_path, monkeypatch)
    fake_provider = FakeProvider()

    import cancer.llm.explain as explain_module

    monkeypatch.setattr(explain_module, "get_llm_provider", lambda _settings: fake_provider)
    monkeypatch.chdir(settings.workspace_root)

    runner = CliRunner()
    artifact_result = runner.invoke(cli_app, ["explain", "artifact", artifact.id])
    risk_result = runner.invoke(cli_app, ["explain", "risk", artifact.id])

    assert artifact_result.exit_code == 0
    assert "Hypothesis:" in artifact_result.stdout
    assert "Evidence:" in artifact_result.stdout
    assert risk_result.exit_code == 0
    assert "Safe Next Steps:" in risk_result.stdout


def test_explain_api_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact = _prepare_analysis(tmp_path, monkeypatch)
    fake_provider = FakeProvider()

    import cancer.llm.explain as explain_module

    monkeypatch.setattr(explain_module, "get_llm_provider", lambda _settings: fake_provider)
    monkeypatch.setenv("CANCER_WORKSPACE_ROOT", str(settings.workspace_root))

    import apps.api.deps as api_deps

    api_deps.get_settings.cache_clear()
    api_main = importlib.reload(importlib.import_module("apps.api.main"))

    client = TestClient(api_main.app)

    create_response = client.post(f"/explain/artifact/{artifact.id}", json={"prompt_type": "artifact"})
    assert create_response.status_code == 200
    assert create_response.json()["prompt_type"] == "artifact"
    assert "Hypothesis:" in create_response.json()["rendered_text"]

    notes_response = client.get(f"/explain/notes/artifact/{artifact.id}")
    assert notes_response.status_code == 200
    assert len(notes_response.json()) == 1
    assert notes_response.json()[0]["rendered_text"].startswith("Hypothesis:")
