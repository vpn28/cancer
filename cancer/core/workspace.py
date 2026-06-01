from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from cancer.core.config import Settings
from cancer.core.database import init_database, upsert_project


WORKSPACE_DIRS = (
    "artifacts",
    "analysis",
    "harnesses",
    "fuzz",
    "crashes",
    "reports",
    "agents",
    "notes",
)


@dataclass(frozen=True)
class Workspace:
    root: Path
    settings: Settings


def ensure_workspace(root: Path) -> Workspace:
    settings = Settings(workspace_root=root)
    settings.cancer_dir.mkdir(parents=True, exist_ok=True)
    for subdir in WORKSPACE_DIRS:
        (settings.cancer_dir / subdir).mkdir(parents=True, exist_ok=True)
    init_database(settings)
    return Workspace(root=root, settings=settings)


def initialize_workspace(root: Path, project_name: str) -> Workspace:
    workspace = ensure_workspace(root)
    upsert_project(workspace.settings, project_name)
    return workspace


def locate_workspace(start: Path | None = None) -> Workspace | None:
    current = (start or Path.cwd()).resolve()
    for candidate in (current, *current.parents):
        cancer_dir = candidate / ".cancer"
        if cancer_dir.exists():
            return Workspace(root=candidate, settings=Settings(workspace_root=candidate))
    return None
