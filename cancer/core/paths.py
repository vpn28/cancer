from __future__ import annotations

from pathlib import Path

from cancer.core.config import Settings


def workspace_root(settings: Settings) -> Path:
    return settings.workspace_root.resolve()


def workspace_path(settings: Settings, *parts: str | Path) -> Path:
    candidate = workspace_root(settings).joinpath(*parts).resolve()
    root = workspace_root(settings)
    if candidate != root and root not in candidate.parents:
        raise ValueError(f"Workspace path escapes the local workspace root: {candidate}")
    return candidate


def workspace_relative_path(settings: Settings, path: str | Path) -> str:
    candidate = Path(path)
    resolved = candidate.resolve() if candidate.is_absolute() else workspace_path(settings, candidate)
    root = workspace_root(settings)
    try:
        return resolved.relative_to(root).as_posix()
    except ValueError as error:
        raise ValueError(f"Path is outside the local .cancer workspace: {path}") from error


def cancer_path(settings: Settings, *parts: str | Path) -> Path:
    candidate = workspace_path(settings, *parts)
    cancer_dir = workspace_path(settings, ".cancer")
    if candidate != cancer_dir and cancer_dir not in candidate.parents:
        raise ValueError(f"Path is outside the local .cancer directory: {candidate}")
    return candidate


def cancer_record_path(settings: Settings, path: str | Path) -> Path:
    candidate = Path(path)
    if candidate.is_absolute():
        resolved = candidate.resolve()
    else:
        resolved = workspace_path(settings, candidate)
    cancer_dir = workspace_path(settings, ".cancer")
    if resolved != cancer_dir and cancer_dir not in resolved.parents:
        raise ValueError(f"Record path is outside the local .cancer directory: {path}")
    return resolved


def cancer_record_relative_path(settings: Settings, path: str | Path) -> str:
    resolved = cancer_record_path(settings, path)
    return workspace_relative_path(settings, resolved)