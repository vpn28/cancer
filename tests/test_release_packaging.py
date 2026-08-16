from __future__ import annotations

from pathlib import Path

import importlib

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from cancer.core.config import Settings


def test_settings_accepts_workspace_and_db_aliases(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("CANCER_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("CANCER_DB_URL", "sqlite:///./custom.db")

    settings = Settings()

    assert settings.workspace_root == tmp_path
    assert settings.database_url == "sqlite:///./custom.db"


def test_cli_version_help_and_init(tmp_path: Path, monkeypatch) -> None:
    runner = CliRunner()

    help_result = runner.invoke(cli_app, ["--help"])
    version_result = runner.invoke(cli_app, ["version"])

    monkeypatch.chdir(tmp_path)
    init_result = runner.invoke(cli_app, ["init", "demo"])

    assert help_result.exit_code == 0
    assert "Cancer CLI" in help_result.stdout
    assert version_result.exit_code == 0
    assert "Cancer " in version_result.stdout
    assert init_result.exit_code == 0
    assert (tmp_path / "demo" / ".cancer").exists()


def test_api_health_reports_version(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("CANCER_WORKSPACE", str(tmp_path))

    import apps.api.deps as api_deps

    api_deps.get_settings.cache_clear()
    api_main = importlib.reload(importlib.import_module("apps.api.main"))

    client = TestClient(api_main.app)
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["version"]


def test_api_settings_reports_environment_metadata(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("CANCER_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("CANCER_LOG_LEVEL", "DEBUG")

    import apps.api.deps as api_deps

    api_deps.get_settings.cache_clear()
    api_main = importlib.reload(importlib.import_module("apps.api.main"))

    client = TestClient(api_main.app)
    response = client.get("/settings")

    assert response.status_code == 200
    payload = response.json()
    assert payload["workspace_root"] == str(tmp_path)
    assert payload["version"]
    assert payload["log_level"] == "DEBUG"
    assert "file" in payload["available_tools"]


def test_api_serve_command_is_exposed() -> None:
    runner = CliRunner()
    result = runner.invoke(cli_app, ["api", "serve", "--help"])

    assert result.exit_code == 0
    assert "Run the Cancer API server." in result.stdout