"""Job configuration and result dataclasses for cancer-runner."""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class JobConfig:
    """Maps to the JSON job config consumed by cancer-runner."""

    id: str
    command: str
    args: list[str]
    working_dir: str
    timeout_seconds: int
    log_path: str
    stdout_path: str
    stderr_path: str
    env: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "command": self.command,
            "args": self.args,
            "working_dir": self.working_dir,
            "timeout_seconds": self.timeout_seconds,
            "env": self.env,
            "log_path": self.log_path,
            "stdout_path": self.stdout_path,
            "stderr_path": self.stderr_path,
        }

    def write(self, path: str | Path) -> None:
        """Serialise this config to a JSON file."""
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")


@dataclass
class JobResult:
    """Parsed response from cancer-runner."""

    ok: bool
    job_id: str
    exit_code: int
    timed_out: bool
    duration_ms: int
    stdout_path: str
    stderr_path: str
    log_path: str
    error: str | None

    @classmethod
    def from_dict(cls, d: dict[str, object]) -> "JobResult":
        return cls(
            ok=bool(d.get("ok", False)),
            job_id=str(d.get("job_id", "")),
            exit_code=int(d.get("exit_code", 1)),
            timed_out=bool(d.get("timed_out", False)),
            duration_ms=int(d.get("duration_ms", 0)),
            stdout_path=str(d.get("stdout_path", "")),
            stderr_path=str(d.get("stderr_path", "")),
            log_path=str(d.get("log_path", "")),
            error=d.get("error") if d.get("error") else None,
        )

    @classmethod
    def failure(cls, job_id: str, error: str) -> "JobResult":
        return cls(
            ok=False,
            job_id=job_id,
            exit_code=1,
            timed_out=False,
            duration_ms=0,
            stdout_path="",
            stderr_path="",
            log_path="",
            error=error,
        )


def make_job_id(prefix: str = "job") -> str:
    """Generate a unique job ID."""
    return f"{prefix}-{uuid.uuid4().hex[:12]}"
