from __future__ import annotations

import os
import re
import signal
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path

from sqlmodel import select

from cancer.core.artifacts import get_artifact
from cancer.core.config import Settings
from cancer.core.database import load_project, session_for
from cancer.core.logging import get_logger
from cancer.core.harnesses import get_harness
from cancer.core.models import Artifact, FuzzCampaign, Harness
from cancer.core.models import utc_now
from cancer.core.paths import cancer_path, cancer_record_path, cancer_record_relative_path

logger = get_logger(__name__)

SUPPORTED_ENGINES = {"afl++", "libfuzzer", "boofuzz"}
SUPPORTED_RUNNING_ENGINES = {"afl++"}
SUPPORTED_HARNESS_TYPES = {"file", "stdin", "afl"}


@dataclass(frozen=True)
class FuzzCampaignCollectionResult:
    items: list[FuzzCampaign]
    warnings: list[str]


@dataclass(frozen=True)
class FuzzCampaignRunResult:
    campaign: FuzzCampaign
    warnings: list[str]


def _require_project(settings: Settings) -> None:
    if load_project(settings) is None:
        raise ValueError("No Cancer project found in this workspace. Run `cancer init <project-name>` first.")


def _load_artifact_and_harness(settings: Settings, artifact_id: str, harness_id: str) -> tuple[Artifact, Harness]:
    _require_project(settings)
    artifact = get_artifact(settings, artifact_id)
    if artifact is None:
        raise LookupError(f"Artifact not found: {artifact_id}")

    harness = get_harness(settings, harness_id)
    if harness is None:
        raise LookupError(f"Harness not found: {harness_id}")

    if harness.artifact_id != artifact.id:
        raise ValueError("Harness does not belong to the selected artifact")

    return artifact, harness


def _campaign_root(settings: Settings, campaign_id: str) -> Path:
    return cancer_path(settings, ".cancer", "fuzz", campaign_id)


def _campaign_corpus_dir(settings: Settings, campaign_id: str) -> Path:
    return _campaign_root(settings, campaign_id) / "corpus"


def _campaign_output_dir(settings: Settings, campaign_id: str) -> Path:
    return _campaign_root(settings, campaign_id) / "out"


def _campaign_logs_dir(settings: Settings, campaign_id: str) -> Path:
    return _campaign_root(settings, campaign_id) / "logs"


def _campaign_log_path(settings: Settings, campaign_id: str) -> Path:
    return _campaign_logs_dir(settings, campaign_id) / "campaign.log"


def _workspace_relative(settings: Settings, path: Path) -> str:
    return cancer_record_relative_path(settings, path)


def _ensure_campaign_dirs(settings: Settings, campaign_id: str) -> None:
    _campaign_corpus_dir(settings, campaign_id).mkdir(parents=True, exist_ok=True)
    _campaign_output_dir(settings, campaign_id).mkdir(parents=True, exist_ok=True)
    _campaign_logs_dir(settings, campaign_id).mkdir(parents=True, exist_ok=True)
    _campaign_log_path(settings, campaign_id).touch(exist_ok=True)


def _count_files(path: Path) -> int:
    if not path.exists():
        return 0
    return sum(1 for item in path.iterdir() if item.is_file() and not item.name.startswith("."))


def _count_crashes_or_hangs(output_path: Path, name: str) -> int:
    candidates = [
        output_path / name,
        output_path / "default" / name,
    ]
    for candidate in candidates:
        if candidate.exists():
            return _count_files(candidate)
    return 0


def _parse_execs_per_second(log_text: str) -> int:
    patterns = [
        r"execs/sec\s*:\s*([0-9]+(?:\.[0-9]+)?)",
        r"execs/s\s*:\s*([0-9]+(?:\.[0-9]+)?)",
    ]
    for pattern in patterns:
        match = re.search(pattern, log_text, re.IGNORECASE)
        if match:
            return int(float(match.group(1)))
    return 0


def _read_log_tail(log_path: Path, line_count: int = 20) -> str:
    if not log_path.exists():
        return ""
    try:
        lines = log_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return ""
    return "\n".join(lines[-line_count:])


def _read_log_text(log_path: Path) -> str:
    if not log_path.exists():
        return ""
    try:
        return log_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _is_process_running(pid: int | None) -> bool:
    if pid is None:
        return False

    if os.name == "nt":
        try:
            result = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}"],
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError:
            return False

        output = result.stdout + result.stderr
        return str(pid) in output and "No tasks are running" not in output

    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _terminate_process(pid: int | None) -> None:
    if pid is None:
        return

    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, text=True, check=False)
        return

    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return


def _target_binary_path(settings: Settings, harness: Harness) -> Path:
    harness_path = cancer_record_path(settings, harness.path)
    return harness_path.with_name("harness")


def _build_afl_command(settings: Settings, campaign: FuzzCampaign, artifact: Artifact, harness: Harness) -> list[str]:
    target_binary = _target_binary_path(settings, harness)
    if not target_binary.exists():
        raise FileNotFoundError(
            f"Harness binary not found for campaign {campaign.id}: {target_binary}. Build the harness first with its build.sh helper."
        )

    command = [
        "afl-fuzz",
        "-i",
        str(cancer_record_path(settings, campaign.corpus_path)),
        "-o",
        str(cancer_record_path(settings, campaign.output_path)),
        "-t",
        f"{max(campaign.timeout_seconds, 1) * 1000}+",
        "--",
        str(target_binary),
    ]

    if harness.harness_type == "file":
        command.append("@@")

    return command


def _persist_campaign(settings: Settings, campaign: FuzzCampaign) -> FuzzCampaign:
    with session_for(settings) as session:
        session.add(campaign)
        session.commit()
        session.refresh(campaign)
        return campaign


def _refresh_campaign_metrics(settings: Settings, campaign: FuzzCampaign) -> FuzzCampaign:
    log_path = cancer_record_path(settings, campaign.log_path)
    output_path = cancer_record_path(settings, campaign.output_path)
    log_text = _read_log_text(log_path)
    crashes = _count_crashes_or_hangs(output_path, "crashes")
    hangs = _count_crashes_or_hangs(output_path, "hangs")
    execs_per_second = _parse_execs_per_second(log_text)

    current_status = campaign.status
    pid_running = _is_process_running(campaign.pid)
    if campaign.status == "running" and not pid_running:
        current_status = "completed"

    with session_for(settings) as session:
        statement = select(FuzzCampaign).where(FuzzCampaign.id == campaign.id)
        stored = session.exec(statement).first()
        if stored is None:
            return campaign
        stored.crashes = crashes
        stored.hangs = hangs
        stored.execs_per_second = execs_per_second
        stored.status = current_status
        stored.updated_at = utc_now()
        session.add(stored)
        session.commit()
        session.refresh(stored)
        return stored


def _spawn_process(command: list[str], cwd: Path, log_path: Path) -> subprocess.Popen[str]:
    log_file = log_path.open("a", encoding="utf-8", errors="ignore")
    try:
        kwargs: dict[str, object] = {
            "cwd": str(cwd),
            "stdout": log_file,
            "stderr": subprocess.STDOUT,
            "text": True,
        }
        if os.name != "nt":
            kwargs["start_new_session"] = True
        process = subprocess.Popen(command, **kwargs)  # type: ignore[arg-type]
    except Exception:
        log_file.close()
        raise

    log_file.close()
    return process


def _monitor_campaign(settings: Settings, campaign_id: str, process: subprocess.Popen[str], timeout_seconds: int) -> None:
    try:
        process.wait(timeout=timeout_seconds if timeout_seconds > 0 else None)
        returncode = process.returncode
        if returncode is None:
            returncode = process.poll()
    except subprocess.TimeoutExpired:
        process.kill()
        returncode = None

    with session_for(settings) as session:
        statement = select(FuzzCampaign).where(FuzzCampaign.id == campaign_id)
        campaign = session.exec(statement).first()
        if campaign is None or campaign.status == "stopped":
            return

        if returncode is None:
            campaign.status = "failed"
        elif returncode == 0:
            campaign.status = "completed"
        else:
            campaign.status = "failed"
        campaign.pid = None
        campaign.updated_at = utc_now()
        session.add(campaign)
        session.commit()


def create_campaign(
    settings: Settings,
    artifact_id: str,
    harness_id: str,
    engine: str = "afl++",
    timeout_seconds: int = 3600,
) -> FuzzCampaign:
    if engine not in SUPPORTED_ENGINES:
        raise ValueError(f"Unsupported fuzz engine: {engine}")

    artifact, harness = _load_artifact_and_harness(settings, artifact_id, harness_id)
    if harness.harness_type not in SUPPORTED_HARNESS_TYPES:
        raise ValueError(f"Harness type is not suitable for AFL++ fuzzing: {harness.harness_type}")

    campaign = FuzzCampaign(
        artifact_id=artifact.id,
        harness_id=harness.id,
        engine=engine,
        corpus_path="",
        output_path="",
        log_path="",
        status="created",
        pid=None,
        execs_per_second=0,
        crashes=0,
        hangs=0,
        timeout_seconds=max(int(timeout_seconds), 1),
    )
    campaign_root = _campaign_root(settings, campaign.id)
    campaign.corpus_path = _workspace_relative(settings, _campaign_corpus_dir(settings, campaign.id))
    campaign.output_path = _workspace_relative(settings, _campaign_output_dir(settings, campaign.id))
    campaign.log_path = _workspace_relative(settings, _campaign_log_path(settings, campaign.id))

    _ensure_campaign_dirs(settings, campaign.id)
    persisted = _persist_campaign(settings, campaign)
    logger.info("fuzz.create campaign_id=%s artifact_id=%s harness_id=%s engine=%s", persisted.id, persisted.artifact_id, persisted.harness_id, persisted.engine)
    return persisted


def list_campaigns(settings: Settings, artifact_id: str | None = None) -> FuzzCampaignCollectionResult:
    _require_project(settings)
    with session_for(settings) as session:
        statement = select(FuzzCampaign).order_by(FuzzCampaign.created_at.desc())
        if artifact_id:
            statement = statement.where(FuzzCampaign.artifact_id == artifact_id)
        items = list(session.exec(statement).all())
    refreshed = [_refresh_campaign_metrics(settings, campaign) for campaign in items]
    return FuzzCampaignCollectionResult(items=refreshed, warnings=[])


def get_campaign(settings: Settings, campaign_id: str) -> FuzzCampaign | None:
    _require_project(settings)
    with session_for(settings) as session:
        statement = select(FuzzCampaign).where(FuzzCampaign.id == campaign_id)
        campaign = session.exec(statement).first()
    if campaign is None:
        return None
    return _refresh_campaign_metrics(settings, campaign)


def run_campaign(settings: Settings, campaign_id: str, confirm: bool = False) -> FuzzCampaign:
    if not confirm:
        raise ValueError("Safety confirmation required before starting a fuzz campaign.")

    campaign = get_campaign(settings, campaign_id)
    if campaign is None:
        raise LookupError(f"Fuzz campaign not found: {campaign_id}")

    if campaign.status == "running" and _is_process_running(campaign.pid):
        return campaign

    if campaign.engine not in SUPPORTED_RUNNING_ENGINES:
        raise ValueError(f"Engine not yet supported by the runner: {campaign.engine}")

    artifact, harness = _load_artifact_and_harness(settings, campaign.artifact_id, campaign.harness_id)
    command = _build_afl_command(settings, campaign, artifact, harness)
    log_path = cancer_record_path(settings, campaign.log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    with log_path.open("a", encoding="utf-8", errors="ignore") as log_file:
        log_file.write("[Cancer] Starting AFL++ campaign for authorized local fuzzing only.\n")
        log_file.flush()

    # Attempt optional Go runner if enabled; fall back to Python runner silently.
    from cancer.runner.go_runner import is_runner_enabled, run_job
    from cancer.runner.jobs import JobConfig, make_job_id

    if is_runner_enabled(settings):
        logs_dir = _campaign_logs_dir(settings, campaign.id)
        job_id = make_job_id("fuzz")
        job_cfg = JobConfig(
            id=job_id,
            command=command[0],
            args=command[1:],
            working_dir=str(settings.workspace_root),
            timeout_seconds=campaign.timeout_seconds,
            log_path=str(logs_dir / "runner.log"),
            stdout_path=str(logs_dir / "runner_stdout.log"),
            stderr_path=str(logs_dir / "runner_stderr.log"),
        )
        logger.info("fuzz.run campaign_id=%s using Go runner job_id=%s", campaign.id, job_id)
        # Run the Go runner in a background thread so the campaign record is
        # immediately visible.  The monitor thread below updates status when done.
        def _go_runner_thread() -> None:
            result = run_job(settings, job_cfg)
            with session_for(settings) as session:
                statement = select(FuzzCampaign).where(FuzzCampaign.id == campaign_id)
                stored = session.exec(statement).first()
                if stored is None or stored.status == "stopped":
                    return
                stored.status = "completed" if result.ok else "failed"
                stored.pid = None
                stored.updated_at = utc_now()
                session.add(stored)
                session.commit()

        campaign.status = "running"
        campaign.pid = None  # Go runner manages its own process
        campaign = _persist_campaign(settings, campaign)
        t = threading.Thread(target=_go_runner_thread, daemon=True)
        t.start()
        return campaign

    process = _spawn_process(command, settings.workspace_root, log_path)

    campaign.pid = process.pid
    campaign.status = "running"
    campaign = _persist_campaign(settings, campaign)
    logger.info("fuzz.run campaign_id=%s pid=%s", campaign.id, campaign.pid)

    monitor = threading.Thread(target=_monitor_campaign, args=(settings, campaign.id, process, campaign.timeout_seconds), daemon=True)
    monitor.start()
    return campaign


def stop_campaign(settings: Settings, campaign_id: str) -> FuzzCampaign:
    campaign = get_campaign(settings, campaign_id)
    if campaign is None:
        raise LookupError(f"Fuzz campaign not found: {campaign_id}")

    if campaign.pid is not None and _is_process_running(campaign.pid):
        _terminate_process(campaign.pid)

    with session_for(settings) as session:
        statement = select(FuzzCampaign).where(FuzzCampaign.id == campaign.id)
        stored = session.exec(statement).first()
        if stored is None:
            raise LookupError(f"Fuzz campaign not found: {campaign_id}")
        stored.status = "stopped"
        stored.pid = None
        stored.updated_at = utc_now()
        session.add(stored)
        session.commit()
        session.refresh(stored)
        logger.info("fuzz.stop campaign_id=%s", stored.id)
        return _refresh_campaign_metrics(settings, stored)


def campaign_to_read(settings: Settings, campaign: FuzzCampaign) -> dict[str, object]:
    refreshed = _refresh_campaign_metrics(settings, campaign)
    data = refreshed.model_dump()
    data["log_excerpt"] = _read_log_tail(cancer_record_path(settings, refreshed.log_path))
    return data
