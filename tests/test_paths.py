from __future__ import annotations

from pathlib import Path

import pytest

from cancer.core.config import Settings
from cancer.core.paths import cancer_path, cancer_record_path, cancer_record_relative_path, workspace_path, workspace_relative_path
from cancer.core.workspace import initialize_workspace


def test_workspace_path_helpers_reject_traversal(tmp_path: Path) -> None:
    initialize_workspace(tmp_path, "demo")
    settings = Settings(workspace_root=tmp_path)

    safe_path = workspace_path(settings, ".cancer", "artifacts")
    assert safe_path.is_relative_to(settings.workspace_root)
    assert cancer_path(settings, ".cancer", "artifacts").is_relative_to(settings.cancer_dir)

    with pytest.raises(ValueError):
        workspace_path(settings, "..", "escape")

    with pytest.raises(ValueError):
        cancer_path(settings, "outside", "workspace")

    with pytest.raises(ValueError):
        workspace_relative_path(settings, tmp_path.parent / "escape.bin")

    with pytest.raises(ValueError):
        cancer_record_path(settings, "notes/readme.txt")

    with pytest.raises(ValueError):
        cancer_record_relative_path(settings, tmp_path.parent / "escape.bin")
