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
from cancer.core.fuzzing import create_campaign, get_campaign, stop_campaign
from cancer.core.harnesses import generate_harness
from cancer.core.workspace import initialize_workspace


def _make_workspace(tmp_path: Path) -> Path:
    initialize_workspace(tmp_path, "demo")
    return tmp_path


def _write_dummy_binary(tmp_path: Path) -> Path:
    sample_file = tmp_path / "dummy.bin"
    sample_file.write_bytes(b"\x7fELF" + b"phase7 sample http://example /api/secret strcpy socket\n")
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


class FakeProcess:
    def __init__(self, pid: int = 4242) -> None:
        self.pid = pid
        self.returncode: int | None = None
        self.killed = False

    def wait(self, timeout: float | None = None) -> int:
        self.returncode = 0
        return 0

    def poll(self) -> int | None:
        return self.returncode

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9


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

    return settings, artifact, harness.harness


def test_fuzz_service_create_run_status_stop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact, harness = _prepare_workspace(tmp_path, monkeypatch)

    import cancer.core.fuzzing as fuzz_module

    spawn_calls: list[list[str]] = []

    def fake_spawn(command: list[str], cwd: Path, log_path: Path) -> FakeProcess:
        spawn_calls.append(command)
        log_path.write_text("execs/sec : 1337\n", encoding="utf-8")
        return FakeProcess(pid=9001)

    monkeypatch.setattr(fuzz_module, "_spawn_process", fake_spawn)
    monkeypatch.setattr(fuzz_module, "_monitor_campaign", lambda *args, **kwargs: None)
    monkeypatch.setattr(fuzz_module, "_is_process_running", lambda pid: True)

    campaign = create_campaign(settings, artifact.id, harness.id, engine="afl++", timeout_seconds=60)
    started = fuzz_module.run_campaign(settings, campaign.id, confirm=True)

    assert started.status == "running"
    assert started.pid == 9001
    assert spawn_calls
    assert spawn_calls[0][0] == "afl-fuzz"

    output_root = settings.workspace_root / Path(started.output_path)
    (output_root / "crashes").mkdir(parents=True, exist_ok=True)
    (output_root / "hangs").mkdir(parents=True, exist_ok=True)
    (output_root / "crashes" / "id:000001").write_text("crash", encoding="utf-8")
    (output_root / "hangs" / "id:000002").write_text("hang", encoding="utf-8")

    monkeypatch.setattr(fuzz_module, "_is_process_running", lambda pid: True)
    status = fuzz_module.get_campaign(settings, campaign.id)
    assert status is not None
    assert status.execs_per_second == 1337
    assert status.crashes == 1
    assert status.hangs == 1
    assert status.status == "running"

    terminated: list[int] = []
    monkeypatch.setattr(fuzz_module, "_is_process_running", lambda pid: True)
    monkeypatch.setattr(fuzz_module, "_terminate_process", lambda pid: terminated.append(pid or -1))
    stopped = stop_campaign(settings, campaign.id)

    assert stopped.status == "stopped"
    assert terminated == [9001]


def test_fuzz_service_missing_resources(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact, harness = _prepare_workspace(tmp_path, monkeypatch)

    with pytest.raises(LookupError):
        create_campaign(settings, "missing-artifact", harness.id)

    with pytest.raises(LookupError):
        create_campaign(settings, artifact.id, "missing-harness")


def test_fuzz_cli_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact, harness = _prepare_workspace(tmp_path, monkeypatch)
    monkeypatch.chdir(settings.workspace_root)

    import cancer.core.fuzzing as fuzz_module

    monkeypatch.setattr(fuzz_module, "_spawn_process", lambda command, cwd, log_path: FakeProcess(pid=9876))
    monkeypatch.setattr(fuzz_module, "_monitor_campaign", lambda *args, **kwargs: None)
    monkeypatch.setattr(fuzz_module, "_is_process_running", lambda pid: True)

    runner = CliRunner()
    create_result = runner.invoke(
        cli_app,
        ["fuzz", "create", "--artifact", artifact.id, "--engine", "afl++", "--harness", harness.id, "--timeout-seconds", "30"],
    )
    assert create_result.exit_code == 0

    campaign_id = create_result.stdout.split()[3]

    run_result = runner.invoke(cli_app, ["fuzz", "run", campaign_id], input="y\n")
    assert run_result.exit_code == 0
    assert "running" in run_result.stdout.lower()

    status_result = runner.invoke(cli_app, ["fuzz", "status", campaign_id])
    assert status_result.exit_code == 0
    assert "Execs/sec:" in status_result.stdout

    stop_result = runner.invoke(cli_app, ["fuzz", "stop", campaign_id])
    assert stop_result.exit_code == 0
    assert "stopped" in stop_result.stdout.lower()


def test_fuzz_api_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact, harness = _prepare_workspace(tmp_path, monkeypatch)
    monkeypatch.setenv("CANCER_WORKSPACE_ROOT", str(settings.workspace_root))

    import cancer.core.fuzzing as fuzz_module

    monkeypatch.setattr(fuzz_module, "_spawn_process", lambda command, cwd, log_path: FakeProcess(pid=2468))
    monkeypatch.setattr(fuzz_module, "_monitor_campaign", lambda *args, **kwargs: None)
    monkeypatch.setattr(fuzz_module, "_is_process_running", lambda pid: True)
    monkeypatch.setattr(fuzz_module, "_terminate_process", lambda pid: None)

    import apps.api.deps as api_deps

    api_deps.get_settings.cache_clear()
    api_main = importlib.reload(importlib.import_module("apps.api.main"))

    client = TestClient(api_main.app)
    create_response = client.post(
        "/fuzz/campaigns",
        json={"artifact_id": artifact.id, "harness_id": harness.id, "engine": "afl++", "timeout_seconds": 45},
    )
    assert create_response.status_code == 200
    campaign_id = create_response.json()["id"]

    run_response = client.post(f"/fuzz/campaigns/{campaign_id}/run", json={"confirm": True})
    assert run_response.status_code == 200
    assert run_response.json()["status"] == "running"

    output_root = settings.workspace_root / Path(run_response.json()["output_path"])
    (output_root / "default" / "crashes").mkdir(parents=True, exist_ok=True)
    (output_root / "default" / "hangs").mkdir(parents=True, exist_ok=True)
    (settings.workspace_root / Path(run_response.json()["log_path"])).write_text("execs/s : 222\n", encoding="utf-8")
    (output_root / "default" / "crashes" / "id:000003").write_text("crash", encoding="utf-8")
    (output_root / "default" / "hangs" / "id:000004").write_text("hang", encoding="utf-8")

    status_response = client.get(f"/fuzz/campaigns/{campaign_id}/status")
    assert status_response.status_code == 200
    payload = status_response.json()
    assert payload["execs_per_second"] == 222
    assert payload["crashes"] == 1
    assert payload["hangs"] == 1

    list_response = client.get("/fuzz/campaigns")
    assert list_response.status_code == 200
    assert list_response.json()["items"]

    stop_response = client.post(f"/fuzz/campaigns/{campaign_id}/stop")
    assert stop_response.status_code == 200
    assert stop_response.json()["status"] == "stopped"
