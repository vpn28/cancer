"""Python wrapper for the optional Go cancer-runner binary.

The wrapper:
- detects whether the Go runner is installed and enabled
- falls back gracefully when it is not
- runs jobs via subprocess and parses JSON results
- never raises exceptions on runner misconfiguration (returns structured errors)
"""
from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path

from cancer.core.config import Settings
from cancer.core.logging import get_logger
from cancer.runner.jobs import JobConfig, JobResult

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Status checks
# ---------------------------------------------------------------------------


def _runner_binary(settings: Settings) -> Path | None:
    """Return the resolved runner binary path, or None if not configured."""
    path = settings.runner_path
    if path:
        return Path(path)
    return None


def is_runner_enabled(settings: Settings) -> bool:
    """True only if CANCER_RUNNER_ENABLED=true and binary exists."""
    if not settings.runner_enabled:
        return False
    binary = _runner_binary(settings)
    if binary is None:
        return False
    return binary.exists() and binary.is_file()


def runner_version(settings: Settings) -> str | None:
    """Return the version string from cancer-runner, or None on any error."""
    binary = _runner_binary(settings)
    if binary is None or not binary.exists():
        return None
    try:
        result = subprocess.run(
            [str(binary), "version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return result.stdout.strip() or None
    except (OSError, subprocess.TimeoutExpired):
        return None


def check_runner(settings: Settings) -> dict[str, object]:
    """Return a status dict summarising runner availability."""
    enabled = settings.runner_enabled
    path = settings.runner_path or None
    binary = _runner_binary(settings)
    exists = binary is not None and binary.exists()
    version = runner_version(settings) if exists else None
    configured = enabled and exists
    return {
        "enabled": enabled,
        "configured": configured,
        "runner_path": str(binary) if binary else None,
        "binary_exists": exists,
        "version": version,
        "warnings": _collect_warnings(settings),
    }


def _collect_warnings(settings: Settings) -> list[str]:
    warnings: list[str] = []
    if settings.runner_enabled and not settings.runner_path:
        warnings.append("CANCER_RUNNER_ENABLED=true but CANCER_RUNNER_PATH is not set.")
    binary = _runner_binary(settings)
    if settings.runner_enabled and binary and not binary.exists():
        warnings.append(f"cancer-runner binary not found at {binary}. Run `make runner-build`.")
    return warnings


# ---------------------------------------------------------------------------
# Job execution
# ---------------------------------------------------------------------------


def run_job(settings: Settings, cfg: JobConfig) -> JobResult:
    """Execute a job via cancer-runner.

    Returns a JobResult. Falls back to a structured failure if the runner
    is unavailable or the binary crashes unexpectedly.
    """
    if not is_runner_enabled(settings):
        return JobResult.failure(cfg.id, "Go runner not enabled or not found; use Python runner instead")

    binary = _runner_binary(settings)
    assert binary is not None  # guaranteed by is_runner_enabled()

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False, prefix="cancer-job-"
    ) as tmp:
        job_file = tmp.name
        tmp.write(json.dumps(cfg.to_dict(), indent=2))

    try:
        result = subprocess.run(
            [str(binary), "run", "--job", job_file],
            capture_output=True,
            text=True,
            timeout=cfg.timeout_seconds + 30,  # give runner extra time to write result
            check=False,
        )
    except subprocess.TimeoutExpired:
        return JobResult.failure(cfg.id, "cancer-runner process timed out before returning a result")
    except OSError as exc:
        return JobResult.failure(cfg.id, f"failed to launch cancer-runner: {exc}")
    finally:
        try:
            Path(job_file).unlink()
        except OSError:
            pass

    stdout = result.stdout.strip()
    if not stdout:
        return JobResult.failure(cfg.id, f"cancer-runner produced no output (stderr: {result.stderr.strip()!r})")

    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as exc:
        return JobResult.failure(cfg.id, f"cancer-runner returned invalid JSON: {exc}")

    job_result = JobResult.from_dict(data)
    if job_result.ok:
        logger.info("runner.run job_id=%s duration_ms=%s", job_result.job_id, job_result.duration_ms)
    else:
        logger.warning(
            "runner.run job_id=%s exit_code=%s timed_out=%s error=%r",
            job_result.job_id,
            job_result.exit_code,
            job_result.timed_out,
            job_result.error,
        )
    return job_result
