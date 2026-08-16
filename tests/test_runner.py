"""Tests for cancer.runner (Go runner Python wrapper).

All tests mock subprocess.run so no Go binary is required.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from cancer.core.config import Settings
from cancer.runner.go_runner import (
    check_runner,
    is_runner_enabled,
    run_job,
    runner_version,
)
from cancer.runner.jobs import JobConfig, JobResult, make_job_id


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _settings(enabled: bool = False, path: str = "") -> Settings:
    return Settings(
        workspace=".",
        runner_enabled=enabled,
        runner_path=path,
    )


def _job_cfg() -> JobConfig:
    return JobConfig(
        id=make_job_id("test"),
        command="echo",
        args=["hello"],
        working_dir=".",
        timeout_seconds=30,
        log_path="",
        stdout_path="",
        stderr_path="",
    )


def _good_result_json(job_id: str) -> str:
    return json.dumps(
        {
            "ok": True,
            "job_id": job_id,
            "exit_code": 0,
            "timed_out": False,
            "duration_ms": 50,
            "stdout_path": "",
            "stderr_path": "",
            "log_path": "",
            "error": None,
        }
    )


def _fail_result_json(job_id: str) -> str:
    return json.dumps(
        {
            "ok": False,
            "job_id": job_id,
            "exit_code": 1,
            "timed_out": False,
            "duration_ms": 30,
            "stdout_path": "",
            "stderr_path": "",
            "log_path": "",
            "error": "exit status 1",
        }
    )


# ---------------------------------------------------------------------------
# check_runner / is_runner_enabled
# ---------------------------------------------------------------------------


def test_runner_check_disabled():
    settings = _settings(enabled=False)
    status = check_runner(settings)
    assert status["enabled"] is False
    assert status["configured"] is False


def test_runner_check_missing_binary(tmp_path: Path):
    missing = str(tmp_path / "cancer-runner")
    settings = _settings(enabled=True, path=missing)
    status = check_runner(settings)
    assert status["enabled"] is True
    assert status["configured"] is False
    assert status["binary_exists"] is False
    assert any("not found" in w for w in status["warnings"])


def test_runner_check_configured(tmp_path: Path):
    binary = tmp_path / "cancer-runner"
    binary.write_text("stub")
    settings = _settings(enabled=True, path=str(binary))
    mock_proc = MagicMock()
    mock_proc.stdout = "cancer-runner v0.1.0"
    with patch("cancer.runner.go_runner.subprocess.run", return_value=mock_proc):
        status = check_runner(settings)
    assert status["configured"] is True
    assert status["binary_exists"] is True
    assert "v0.1.0" in str(status["version"])


def test_is_runner_enabled_false_when_disabled():
    assert is_runner_enabled(_settings(enabled=False)) is False


def test_is_runner_enabled_false_when_binary_missing(tmp_path: Path):
    settings = _settings(enabled=True, path=str(tmp_path / "no-such-binary"))
    assert is_runner_enabled(settings) is False


def test_is_runner_enabled_true(tmp_path: Path):
    binary = tmp_path / "cancer-runner"
    binary.write_text("stub")
    settings = _settings(enabled=True, path=str(binary))
    assert is_runner_enabled(settings) is True


# ---------------------------------------------------------------------------
# runner_version
# ---------------------------------------------------------------------------


def test_runner_version_returns_none_when_disabled():
    assert runner_version(_settings(enabled=False)) is None


def test_runner_version_returns_none_when_missing(tmp_path: Path):
    settings = _settings(enabled=True, path=str(tmp_path / "no-binary"))
    assert runner_version(settings) is None


def test_runner_version_returns_string(tmp_path: Path):
    binary = tmp_path / "cancer-runner"
    binary.write_text("stub")
    settings = _settings(enabled=True, path=str(binary))
    mock_proc = MagicMock()
    mock_proc.stdout = "cancer-runner v0.2.0\n"
    with patch("cancer.runner.go_runner.subprocess.run", return_value=mock_proc):
        version = runner_version(settings)
    assert version == "cancer-runner v0.2.0"


# ---------------------------------------------------------------------------
# run_job
# ---------------------------------------------------------------------------


def test_run_job_disabled_returns_failure():
    result = run_job(_settings(enabled=False), _job_cfg())
    assert result.ok is False
    assert "not enabled" in (result.error or "").lower()


def test_run_job_mocked_success(tmp_path: Path):
    binary = tmp_path / "cancer-runner"
    binary.write_text("stub")
    settings = _settings(enabled=True, path=str(binary))
    cfg = _job_cfg()

    mock_proc = MagicMock()
    mock_proc.stdout = _good_result_json(cfg.id)
    mock_proc.returncode = 0
    mock_proc.stderr = ""

    with patch("cancer.runner.go_runner.subprocess.run", return_value=mock_proc):
        result = run_job(settings, cfg)

    assert result.ok is True
    assert result.exit_code == 0
    assert result.job_id == cfg.id


def test_run_job_mocked_failure(tmp_path: Path):
    binary = tmp_path / "cancer-runner"
    binary.write_text("stub")
    settings = _settings(enabled=True, path=str(binary))
    cfg = _job_cfg()

    mock_proc = MagicMock()
    mock_proc.stdout = _fail_result_json(cfg.id)
    mock_proc.returncode = 1
    mock_proc.stderr = ""

    with patch("cancer.runner.go_runner.subprocess.run", return_value=mock_proc):
        result = run_job(settings, cfg)

    assert result.ok is False
    assert result.error is not None


def test_run_job_invalid_json_returns_failure(tmp_path: Path):
    binary = tmp_path / "cancer-runner"
    binary.write_text("stub")
    settings = _settings(enabled=True, path=str(binary))
    cfg = _job_cfg()

    mock_proc = MagicMock()
    mock_proc.stdout = "not valid json at all"
    mock_proc.returncode = 0
    mock_proc.stderr = ""

    with patch("cancer.runner.go_runner.subprocess.run", return_value=mock_proc):
        result = run_job(settings, cfg)

    assert result.ok is False
    assert "invalid JSON" in (result.error or "")


def test_run_job_timeout_returns_failure(tmp_path: Path):
    binary = tmp_path / "cancer-runner"
    binary.write_text("stub")
    settings = _settings(enabled=True, path=str(binary))
    cfg = _job_cfg()

    with patch("cancer.runner.go_runner.subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="cancer-runner", timeout=30)):
        result = run_job(settings, cfg)

    assert result.ok is False
    assert "timed out" in (result.error or "").lower()


def test_run_job_os_error_returns_failure(tmp_path: Path):
    binary = tmp_path / "cancer-runner"
    binary.write_text("stub")
    settings = _settings(enabled=True, path=str(binary))
    cfg = _job_cfg()

    with patch("cancer.runner.go_runner.subprocess.run", side_effect=OSError("permission denied")):
        result = run_job(settings, cfg)

    assert result.ok is False
    assert "permission denied" in (result.error or "")


def test_run_job_no_output_returns_failure(tmp_path: Path):
    binary = tmp_path / "cancer-runner"
    binary.write_text("stub")
    settings = _settings(enabled=True, path=str(binary))
    cfg = _job_cfg()

    mock_proc = MagicMock()
    mock_proc.stdout = ""
    mock_proc.returncode = 1
    mock_proc.stderr = "some error"

    with patch("cancer.runner.go_runner.subprocess.run", return_value=mock_proc):
        result = run_job(settings, cfg)

    assert result.ok is False
    assert "no output" in (result.error or "").lower()


# ---------------------------------------------------------------------------
# JobResult helpers
# ---------------------------------------------------------------------------


def test_job_result_failure_helper():
    r = JobResult.failure("j1", "some error")
    assert r.ok is False
    assert r.job_id == "j1"
    assert r.error == "some error"
    assert r.exit_code == 1
    assert r.timed_out is False


def test_job_result_from_dict_roundtrip():
    data = {
        "ok": True,
        "job_id": "test-abc",
        "exit_code": 0,
        "timed_out": False,
        "duration_ms": 100,
        "stdout_path": "/tmp/out.log",
        "stderr_path": "/tmp/err.log",
        "log_path": "/tmp/run.log",
        "error": None,
    }
    result = JobResult.from_dict(data)
    assert result.ok is True
    assert result.job_id == "test-abc"
    assert result.duration_ms == 100
    assert result.error is None


def test_make_job_id():
    jid = make_job_id("fuzz")
    assert jid.startswith("fuzz-")
    assert len(jid) > 8
    # IDs should be unique
    assert make_job_id("fuzz") != make_job_id("fuzz")
