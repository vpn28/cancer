from __future__ import annotations

import hashlib
import mimetypes
import shutil
import subprocess
from pathlib import Path
from uuid import uuid4

from sqlalchemy.exc import IntegrityError
from sqlmodel import select

from cancer.core.config import Settings
from cancer.core.database import load_project, session_for
from cancer.core.logging import get_logger
from cancer.core.models import Artifact, Project
from cancer.core.paths import cancer_path, cancer_record_path, cancer_record_relative_path

logger = get_logger(__name__)


def _read_hashes(path: Path) -> tuple[str, str, str]:
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()

    with path.open("rb") as file_handle:
        for chunk in iter(lambda: file_handle.read(1024 * 1024), b""):
            sha256.update(chunk)
            sha1.update(chunk)
            md5.update(chunk)

    return sha256.hexdigest(), sha1.hexdigest(), md5.hexdigest()


def _detect_type_with_file_command(path: Path) -> str | None:
    if shutil.which("file") is None:
        return None

    try:
        result = subprocess.run(
            ["file", "-b", str(path)],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None

    output = result.stdout.strip()
    return output or None


def detect_file_type(path: Path) -> str:
    detected = _detect_type_with_file_command(path)
    if detected:
        return detected

    guessed_type, _ = mimetypes.guess_type(path.name)
    if guessed_type:
        return guessed_type

    suffix = path.suffix.lower().lstrip(".")
    if suffix:
        return suffix

    return "unknown"


def _require_project(settings: Settings) -> Project:
    project = load_project(settings)
    if project is None:
        raise ValueError("No Cancer project found in this workspace. Run `cancer init <project-name>` first.")
    return project


def _artifact_root(settings: Settings) -> Path:
    return cancer_path(settings, ".cancer", "artifacts")


def _artifact_workspace_path(settings: Settings, artifact: Artifact) -> Path:
    return cancer_record_path(settings, artifact.workspace_path)


def _copy_artifact(source_path: Path, workspace_target: Path) -> None:
    workspace_target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source_path, workspace_target)


def _find_duplicate(settings: Settings, project_id: str, sha256: str) -> Artifact | None:
    with session_for(settings) as session:
        statement = select(Artifact).where(
            Artifact.project_id == project_id,
            Artifact.sha256 == sha256,
        )
        return session.exec(statement).first()


def ingest_artifact(settings: Settings, source: str | Path) -> Artifact:
    project = _require_project(settings)
    source_path = Path(source).expanduser()
    if not source_path.exists():
        raise FileNotFoundError(f"Artifact source not found: {source_path}")
    if not source_path.is_file():
        raise IsADirectoryError(f"Artifact source is not a file: {source_path}")

    resolved_source = source_path.resolve()
    size_bytes = resolved_source.stat().st_size
    sha256, sha1, md5 = _read_hashes(resolved_source)

    existing = _find_duplicate(settings, project.id, sha256)
    if existing is not None:
        logger.info("artifact.ingest duplicate source=%s artifact_id=%s", source_path, existing.id)
        return existing

    artifact_id = str(uuid4())
    workspace_path_value = cancer_record_relative_path(settings, _artifact_root(settings) / artifact_id / resolved_source.name)
    artifact = Artifact(
        id=artifact_id,
        project_id=project.id,
        filename=resolved_source.name,
        original_path=str(resolved_source),
        workspace_path=workspace_path_value,
        size_bytes=size_bytes,
        sha256=sha256,
        sha1=sha1,
        md5=md5,
        detected_type=detect_file_type(resolved_source),
    )

    artifact_dir = _artifact_root(settings) / artifact.id
    workspace_target = artifact_dir / artifact.filename

    _copy_artifact(resolved_source, workspace_target)

    try:
        with session_for(settings) as session:
            session.add(artifact)
            session.commit()
            session.refresh(artifact)
            logger.info("artifact.ingest artifact_id=%s filename=%s", artifact.id, artifact.filename)
            return artifact
    except IntegrityError:
        if workspace_target.exists():
            workspace_target.unlink()
        duplicate = _find_duplicate(settings, project.id, sha256)
        if duplicate is not None:
            return duplicate
        raise


def list_artifacts(settings: Settings) -> list[Artifact]:
    project = _require_project(settings)
    with session_for(settings) as session:
        statement = (
            select(Artifact)
            .where(Artifact.project_id == project.id)
            .order_by(Artifact.created_at.desc())
        )
        return list(session.exec(statement).all())


def get_artifact(settings: Settings, artifact_id: str) -> Artifact | None:
    project = _require_project(settings)
    with session_for(settings) as session:
        statement = select(Artifact).where(
            Artifact.project_id == project.id,
            Artifact.id == artifact_id,
        )
        return session.exec(statement).first()

