from __future__ import annotations

import importlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from cancer.core.agent import approve_agent_step, create_agent_plan, get_agent_plan, reject_agent_step, run_agent_plan
from cancer.core.analysis import run_analysis
from cancer.core.artifacts import ingest_artifact
from cancer.core.config import Settings
from cancer.core.workspace import initialize_workspace


def _make_workspace(tmp_path: Path) -> Path:
    initialize_workspace(tmp_path, "demo")
    return tmp_path


def _write_dummy_binary(tmp_path: Path) -> Path:
    sample_file = tmp_path / "dummy.bin"
    sample_file.write_bytes(b"\x7fELF" + b"phase11 sample http://example /api/secret strcpy socket\n")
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
    return settings, artifact


def test_agent_service_runs_until_approval_gate_and_resumes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact = _prepare_workspace(tmp_path, monkeypatch)

    created = create_agent_plan(settings, artifact.id)
    assert created.plan.status == "created"
    assert len(created.steps) == 13

    first_run = run_agent_plan(settings, created.plan.id)
    assert first_run.plan.status == "waiting_approval"
    assert "Hypothesis:" in first_run.plan.summary
    assert "Evidence:" in first_run.plan.summary
    assert first_run.steps[7].tool_name == "generate_harness"
    assert first_run.steps[7].status == "waiting_approval"
    assert first_run.steps[7].approval_state == "pending"
    assert all(step.status == "completed" for step in first_run.steps[:7])

    approved = approve_agent_step(settings, first_run.steps[7].id)
    assert approved.steps[7].approval_state == "approved"

    second_run = run_agent_plan(settings, created.plan.id)
    assert second_run.steps[7].status == "completed"
    assert second_run.steps[8].tool_name == "create_fuzz_campaign"
    assert second_run.steps[8].status == "waiting_approval"
    assert second_run.plan.status == "waiting_approval"

    rejected = reject_agent_step(settings, second_run.steps[8].id)
    assert rejected.plan.status == "blocked"
    assert rejected.steps[8].status == "blocked"
    assert rejected.steps[8].approval_state == "rejected"


def test_agent_api_endpoints_cover_plan_lifecycle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact = _prepare_workspace(tmp_path, monkeypatch)
    monkeypatch.setenv("CANCER_WORKSPACE_ROOT", str(settings.workspace_root))

    import apps.api.deps as api_deps

    api_deps.get_settings.cache_clear()
    api_main = importlib.reload(importlib.import_module("apps.api.main"))
    client = TestClient(api_main.app)

    create_response = client.post("/agent/plans", json={"artifact_id": artifact.id})
    assert create_response.status_code == 200
    plan_payload = create_response.json()
    assert plan_payload["status"] == "created"
    assert plan_payload["steps"]

    list_response = client.get("/agent/plans")
    assert list_response.status_code == 200
    assert list_response.json()["items"]

    plan_id = plan_payload["id"]
    detail_response = client.get(f"/agent/plans/{plan_id}")
    assert detail_response.status_code == 200
    assert detail_response.json()["summary"]

    run_response = client.post(f"/agent/plans/{plan_id}/run")
    assert run_response.status_code == 200
    running_plan = run_response.json()
    assert running_plan["status"] == "waiting_approval"

    waiting_step = next(step for step in running_plan["steps"] if step["status"] == "waiting_approval")
    approve_response = client.post(f"/agent/steps/{waiting_step['id']}/approve")
    assert approve_response.status_code == 200
    approved_plan = approve_response.json()
    assert approved_plan["steps"][7]["approval_state"] == "approved"

    rerun_response = client.post(f"/agent/plans/{plan_id}/run")
    assert rerun_response.status_code == 200
    rerun_plan = rerun_response.json()
    assert rerun_plan["steps"][7]["status"] == "completed"
    next_step = rerun_plan["steps"][8]
    reject_response = client.post(f"/agent/steps/{next_step['id']}/reject")
    assert reject_response.status_code == 200
    blocked_plan = reject_response.json()
    assert blocked_plan["status"] == "blocked"


def test_agent_cli_commands_show_and_manage_steps(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, artifact = _prepare_workspace(tmp_path, monkeypatch)
    monkeypatch.chdir(settings.workspace_root)

    runner = CliRunner()
    create_result = runner.invoke(cli_app, ["agent", "plan", "--artifact", artifact.id])
    assert create_result.exit_code == 0
    assert "Plan:" in create_result.stdout

    plan_line = next(line for line in create_result.stdout.splitlines() if line.startswith("Plan: "))
    plan_id = plan_line.split("Plan: ", 1)[1].strip()

    show_result = runner.invoke(cli_app, ["agent", "show", plan_id])
    assert show_result.exit_code == 0
    assert "generate_harness" in show_result.stdout

    run_result = runner.invoke(cli_app, ["agent", "run", plan_id])
    assert run_result.exit_code == 0
    assert "Status: waiting_approval" in run_result.stdout
    assert "Hypothesis:" in run_result.stdout

    bundle = get_agent_plan(settings, plan_id)
    waiting_step = next(step for step in bundle.steps if step.status == "waiting_approval")

    approve_result = runner.invoke(cli_app, ["agent", "approve", waiting_step.id])
    assert approve_result.exit_code == 0
    assert "approved" in approve_result.stdout.lower()

    rerun_result = runner.invoke(cli_app, ["agent", "run", plan_id])
    assert rerun_result.exit_code == 0

    bundle_after_rerun = get_agent_plan(settings, plan_id)
    next_waiting_step = next(step for step in bundle_after_rerun.steps if step.status == "waiting_approval")
    reject_result = runner.invoke(cli_app, ["agent", "reject", next_waiting_step.id])
    assert reject_result.exit_code == 0
    assert "blocked" in reject_result.stdout.lower()
