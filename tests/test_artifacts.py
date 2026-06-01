from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from cancer.core.config import Settings
from cancer.core.artifacts import ingest_artifact, list_artifacts
from cancer.core.database import load_project
from cancer.core.workspace import initialize_workspace


def _make_workspace(tmp_path: Path) -> Path:
    initialize_workspace(tmp_path, "demo")
    return tmp_path


def _write_sample_file(tmp_path: Path, name: str = "sample.bin", content: bytes = b"Cancer phase 2 sample") -> Path:
    sample_file = tmp_path / name
    sample_file.write_bytes(content)
    return sample_file


def test_service_ingest_valid_file(tmp_path: Path) -> None:
    workspace_root = _make_workspace(tmp_path)
    settings = Settings(workspace_root=workspace_root)
    sample_file = _write_sample_file(tmp_path)

    artifact = ingest_artifact(settings, sample_file)

    assert artifact.filename == sample_file.name
    copied_path = workspace_root / artifact.workspace_path
    assert copied_path.exists()
    assert artifact.sha256
    assert artifact.sha1
    assert artifact.md5
    assert artifact.detected_type


def test_service_reject_missing_file(tmp_path: Path) -> None:
    workspace_root = _make_workspace(tmp_path)
    settings = Settings(workspace_root=workspace_root)

    with pytest.raises(FileNotFoundError):
        ingest_artifact(settings, tmp_path / "missing.bin")


def test_service_duplicate_file_handling(tmp_path: Path) -> None:
    workspace_root = _make_workspace(tmp_path)
    settings = Settings(workspace_root=workspace_root)
    sample_file = _write_sample_file(tmp_path)

    first = ingest_artifact(settings, sample_file)
    second = ingest_artifact(settings, sample_file)
    artifacts = list_artifacts(settings)

    assert first.id == second.id
    assert len(artifacts) == 1


def test_cli_artifact_list_and_show(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    workspace_root = _make_workspace(tmp_path)
    sample_file = _write_sample_file(tmp_path)
    settings = Settings(workspace_root=workspace_root)
    artifact = ingest_artifact(settings, sample_file)
    monkeypatch.chdir(workspace_root)

    runner = CliRunner()
    list_result = runner.invoke(cli_app, ["artifact", "list"])
    show_result = runner.invoke(cli_app, ["artifact", "show", artifact.id])

    assert list_result.exit_code == 0
    assert artifact.filename in list_result.stdout
    assert show_result.exit_code == 0
    assert artifact.id in show_result.stdout
    assert artifact.sha256 in show_result.stdout


def test_api_artifact_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    workspace_root = _make_workspace(tmp_path)
    sample_file = _write_sample_file(tmp_path)
    monkeypatch.setenv("CANCER_WORKSPACE_ROOT", str(workspace_root))

    import apps.api.deps as api_deps

    api_deps.get_settings.cache_clear()

    from apps.api.main import app

    client = TestClient(app)

    ingest_response = client.post("/artifacts/ingest", json={"path": str(sample_file)})
    assert ingest_response.status_code == 200
    artifact_id = ingest_response.json()["id"]

    list_response = client.get("/artifacts")
    assert list_response.status_code == 200
    assert len(list_response.json()) == 1

    show_response = client.get(f"/artifacts/{artifact_id}")
    assert show_response.status_code == 200
    assert show_response.json()["filename"] == sample_file.name
