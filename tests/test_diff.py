"""Tests for cancer patch diffing.

All tests use local temp workspaces; no Ghidra, AFL, or LLM required.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from apps.api.main import app as api_app
from apps.cli.main import app as cli_app
from cancer.core.artifacts import ingest_artifact
from cancer.core.config import Settings
from cancer.core.diff import (
    create_diff,
    get_diff,
    get_diff_functions,
    list_diffs,
    run_diff,
)
from cancer.core.workspace import initialize_workspace


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_workspace(tmp_path: Path) -> Path:
    initialize_workspace(tmp_path, "demo")
    return tmp_path


def _write_binary(path: Path, name: str) -> Path:
    f = path / name
    f.write_bytes(
        b"\x7fELF" + b"\x00" * 12
        + b"memcpy\x00strcpy\x00free\x00"
        + name.encode() + b"\x00"
    )
    return f


def _make_analysis_stub(artifact_id: str, strings: list[str] | None = None) -> Any:
    from cancer.core.models import AnalysisResult
    result = MagicMock(spec=AnalysisResult)
    result.artifact_id = artifact_id
    result.strings = strings or ["Content-Length", "upload"]
    result.imports = ["memcpy", "strcpy"]
    result.exports = []
    result.arch = "x86_64"
    result.detected_type = "elf"
    return result


def _make_function_stub(name: str, address: int = 0x1000, risk: int = 3) -> Any:
    fn = MagicMock()
    fn.id = f"fn-{name}"
    fn.name = name
    fn.artifact_id = "art-stub"
    fn.address = hex(address)
    fn.size_bytes = 64
    fn.strings = ["hello", "world"]
    fn.calls = ["malloc", "free"]
    fn.risk_score = risk
    fn.decompiled_text = f"void {name}() {{ memcpy(buf, src, len); }}"
    fn.decompiled_preview = f"void {name}() {{ }}"
    return fn


# ---------------------------------------------------------------------------
# Core diff engine tests
# ---------------------------------------------------------------------------


def test_create_diff_returns_created_status(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path)
    settings = Settings(workspace_root=ws)

    old_file = _write_binary(tmp_path, "old.bin")
    new_file = _write_binary(tmp_path, "new.bin")
    old_art = ingest_artifact(settings, old_file)
    new_art = ingest_artifact(settings, new_file)

    diff = create_diff(settings, old_art.id, new_art.id)

    assert diff.id
    assert diff.status == "created"
    assert diff.old_artifact_id == old_art.id
    assert diff.new_artifact_id == new_art.id


def test_create_diff_missing_artifact_raises(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path)
    settings = Settings(workspace_root=ws)

    old_file = _write_binary(tmp_path, "old.bin")
    old_art = ingest_artifact(settings, old_file)

    with pytest.raises(LookupError):
        create_diff(settings, old_art.id, "nonexistent-id")


def test_list_diffs_returns_all(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path)
    settings = Settings(workspace_root=ws)

    old_file = _write_binary(tmp_path, "a.bin")
    new_file = _write_binary(tmp_path, "b.bin")
    old_art = ingest_artifact(settings, old_file)
    new_art = ingest_artifact(settings, new_file)

    create_diff(settings, old_art.id, new_art.id)
    create_diff(settings, old_art.id, new_art.id)

    diffs = list_diffs(settings)
    assert len(diffs) >= 2


def test_get_diff_returns_none_for_missing(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path)
    settings = Settings(workspace_root=ws)
    assert get_diff(settings, "does-not-exist") is None


def test_run_diff_completes_with_mocked_analysis(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Run a full diff using mocked analysis so we don't need real tools."""
    ws = _make_workspace(tmp_path)
    settings = Settings(workspace_root=ws)

    old_file = _write_binary(tmp_path, "old.bin")
    new_file = _write_binary(tmp_path, "new.bin")
    old_art = ingest_artifact(settings, old_file)
    new_art = ingest_artifact(settings, new_file)

    # Patch get_analysis and run_analysis so nothing real runs
    old_analysis = _make_analysis_stub(old_art.id, strings=["old_string", "common"])
    new_analysis = _make_analysis_stub(new_art.id, strings=["new_string", "common"])

    old_fn = _make_function_stub("parse_input", 0x1000, risk=4)
    old_fn.artifact_id = old_art.id
    new_fn = _make_function_stub("parse_input", 0x1000, risk=2)
    new_fn.artifact_id = new_art.id

    old_collection = MagicMock()
    old_collection.functions = [old_fn]
    new_collection = MagicMock()
    new_collection.functions = [new_fn]

    monkeypatch.setattr("cancer.core.diff.get_analysis", lambda s, aid: old_analysis if aid == old_art.id else new_analysis)
    monkeypatch.setattr("cancer.core.diff.run_analysis", lambda s, aid: old_analysis if aid == old_art.id else new_analysis)
    monkeypatch.setattr("cancer.core.diff.list_functions", lambda s, aid, **kw: old_collection if aid == old_art.id else new_collection)

    diff = create_diff(settings, old_art.id, new_art.id)
    result = run_diff(settings, diff.id)

    assert result.status == "completed"
    assert result.changed_function_count >= 0


def test_get_diff_functions_empty_for_created_diff(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path)
    settings = Settings(workspace_root=ws)

    old_file = _write_binary(tmp_path, "x.bin")
    new_file = _write_binary(tmp_path, "y.bin")
    old_art = ingest_artifact(settings, old_file)
    new_art = ingest_artifact(settings, new_file)

    diff = create_diff(settings, old_art.id, new_art.id)
    funcs = get_diff_functions(settings, diff.id)
    assert isinstance(funcs, list)


def test_get_diff_functions_raises_for_missing_diff(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path)
    settings = Settings(workspace_root=ws)
    with pytest.raises(LookupError):
        get_diff_functions(settings, "bad-id")


# ---------------------------------------------------------------------------
# API route tests
# ---------------------------------------------------------------------------


def _api_client(tmp_path: Path) -> tuple[TestClient, Settings]:
    ws = _make_workspace(tmp_path)
    settings = Settings(workspace_root=ws)

    from apps.api.deps import get_settings
    api_app.dependency_overrides[get_settings] = lambda: settings
    client = TestClient(api_app, raise_server_exceptions=False)
    return client, settings


def test_api_create_diff(tmp_path: Path) -> None:
    client, settings = _api_client(tmp_path)
    old_file = _write_binary(tmp_path, "old.bin")
    new_file = _write_binary(tmp_path, "new.bin")
    old_art = ingest_artifact(settings, old_file)
    new_art = ingest_artifact(settings, new_file)

    resp = client.post("/diffs", json={"old_artifact_id": old_art.id, "new_artifact_id": new_art.id})
    assert resp.status_code == 201
    data = resp.json()
    assert data["status"] == "created"
    assert data["old_artifact_id"] == old_art.id


def test_api_create_diff_missing_artifact(tmp_path: Path) -> None:
    client, settings = _api_client(tmp_path)
    old_file = _write_binary(tmp_path, "old.bin")
    old_art = ingest_artifact(settings, old_file)

    resp = client.post("/diffs", json={"old_artifact_id": old_art.id, "new_artifact_id": "bad-id"})
    assert resp.status_code == 404


def test_api_list_diffs(tmp_path: Path) -> None:
    client, settings = _api_client(tmp_path)
    old_file = _write_binary(tmp_path, "a.bin")
    new_file = _write_binary(tmp_path, "b.bin")
    old_art = ingest_artifact(settings, old_file)
    new_art = ingest_artifact(settings, new_file)
    ingest_artifact(settings, old_file)  # just ingests, not creates a diff

    # Create a diff first
    create_diff(settings, old_art.id, new_art.id)

    resp = client.get("/diffs")
    assert resp.status_code == 200
    data = resp.json()
    assert "items" in data
    assert len(data["items"]) >= 1


def test_api_get_diff_not_found(tmp_path: Path) -> None:
    client, _ = _api_client(tmp_path)
    resp = client.get("/diffs/nonexistent-id")
    assert resp.status_code == 404


def test_api_get_diff(tmp_path: Path) -> None:
    client, settings = _api_client(tmp_path)
    old_file = _write_binary(tmp_path, "a.bin")
    new_file = _write_binary(tmp_path, "b.bin")
    old_art = ingest_artifact(settings, old_file)
    new_art = ingest_artifact(settings, new_file)
    diff = create_diff(settings, old_art.id, new_art.id)

    resp = client.get(f"/diffs/{diff.id}")
    assert resp.status_code == 200
    assert resp.json()["id"] == diff.id


def test_api_get_diff_functions(tmp_path: Path) -> None:
    client, settings = _api_client(tmp_path)
    old_file = _write_binary(tmp_path, "a.bin")
    new_file = _write_binary(tmp_path, "b.bin")
    old_art = ingest_artifact(settings, old_file)
    new_art = ingest_artifact(settings, new_file)
    diff = create_diff(settings, old_art.id, new_art.id)

    resp = client.get(f"/diffs/{diff.id}/functions")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


def test_api_run_diff_not_found(tmp_path: Path) -> None:
    client, _ = _api_client(tmp_path)
    resp = client.post("/diffs/bad-id/run")
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# CLI diff commands tests
# ---------------------------------------------------------------------------


def test_cli_diff_create(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path)
    settings = Settings(workspace_root=ws)
    old_file = _write_binary(tmp_path, "a.bin")
    new_file = _write_binary(tmp_path, "b.bin")
    old_art = ingest_artifact(settings, old_file)
    new_art = ingest_artifact(settings, new_file)

    runner = CliRunner()

    with patch("apps.cli.main.locate_workspace") as mock_ws:
        mock_ws.return_value = MagicMock(settings=settings)
        result = runner.invoke(cli_app, ["diff", "create", old_art.id, new_art.id])

    assert result.exit_code == 0
    assert "Created diff:" in result.output


def test_cli_diff_list(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path)
    settings = Settings(workspace_root=ws)
    old_file = _write_binary(tmp_path, "a.bin")
    new_file = _write_binary(tmp_path, "b.bin")
    old_art = ingest_artifact(settings, old_file)
    new_art = ingest_artifact(settings, new_file)
    create_diff(settings, old_art.id, new_art.id)

    runner = CliRunner()

    with patch("apps.cli.main.locate_workspace") as mock_ws:
        mock_ws.return_value = MagicMock(settings=settings)
        result = runner.invoke(cli_app, ["diff", "list"])

    assert result.exit_code == 0


def test_cli_diff_show(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path)
    settings = Settings(workspace_root=ws)
    old_file = _write_binary(tmp_path, "a.bin")
    new_file = _write_binary(tmp_path, "b.bin")
    old_art = ingest_artifact(settings, old_file)
    new_art = ingest_artifact(settings, new_file)
    diff = create_diff(settings, old_art.id, new_art.id)

    runner = CliRunner()

    with patch("apps.cli.main.locate_workspace") as mock_ws:
        mock_ws.return_value = MagicMock(settings=settings)
        result = runner.invoke(cli_app, ["diff", "show", diff.id])

    assert result.exit_code == 0
    assert diff.id in result.output


# ---------------------------------------------------------------------------
# Chat router tests
# ---------------------------------------------------------------------------


def test_chat_router_diff_slash_commands() -> None:
    from cancer.cli_interactive.router import IntentRouter

    r = IntentRouter()

    intent = r.parse("/diff list")
    assert intent.name == "diff_list"

    intent = r.parse("/diff show latest")
    assert intent.name == "diff_show"
    assert intent.target == "latest"

    intent = r.parse("/diff create old-id new-id")
    assert intent.name == "diff_create"
    assert intent.approval_required is True
    assert intent.args["old_artifact_id"] == "old-id"
    assert intent.args["new_artifact_id"] == "new-id"

    intent = r.parse("/diff explain abc")
    assert intent.name == "diff_explain"

    intent = r.parse("/diff run abc")
    assert intent.name == "diff_run"
    assert intent.approval_required is True


def test_chat_router_diff_natural_language() -> None:
    from cancer.cli_interactive.router import IntentRouter

    r = IntentRouter()

    intent = r.parse("list diffs")
    assert intent.name == "diff_list"

    intent = r.parse("explain diff abc")
    assert intent.name == "diff_explain"

    intent = r.parse("compare artifact old with new")
    assert intent.name == "diff_create"


# ---------------------------------------------------------------------------
# MCP tool structure tests
# ---------------------------------------------------------------------------


def test_mcp_diff_tools_listed() -> None:
    from apps.mcp.server import list_tools

    tools = list_tools()
    names = {t["name"] for t in tools}
    assert "cancer_diff_create" in names
    assert "cancer_diff_run" in names
    assert "cancer_diff_show" in names
    assert "cancer_diff_list" in names
    assert "cancer_diff_explain" in names
    assert "cancer_diff_functions" in names


def test_mcp_diff_create_approval_required() -> None:
    from apps.mcp.server import APPROVAL_REQUIRED_TOOL_NAMES, SAFE_TOOL_NAMES

    assert "cancer_diff_create" in APPROVAL_REQUIRED_TOOL_NAMES
    assert "cancer_diff_run" in APPROVAL_REQUIRED_TOOL_NAMES
    assert "cancer_diff_show" in SAFE_TOOL_NAMES
    assert "cancer_diff_list" in SAFE_TOOL_NAMES
    assert "cancer_diff_explain" in SAFE_TOOL_NAMES


def test_mcp_diff_show_missing(tmp_path: Path) -> None:
    from apps.mcp.server import call_tool

    ws = _make_workspace(tmp_path)
    settings = Settings(workspace_root=ws)

    with patch("apps.mcp.server._settings", return_value=settings):
        result = call_tool("cancer_diff_show", {"diff_id": "does-not-exist"})

    assert result["ok"] is False
    assert result["blocked"] is True


# ---------------------------------------------------------------------------
# Report from diff test
# ---------------------------------------------------------------------------


def test_report_from_diff_requires_completed_status(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path)
    settings = Settings(workspace_root=ws)
    old_file = _write_binary(tmp_path, "a.bin")
    new_file = _write_binary(tmp_path, "b.bin")
    old_art = ingest_artifact(settings, old_file)
    new_art = ingest_artifact(settings, new_file)
    diff = create_diff(settings, old_art.id, new_art.id)

    from cancer.core.reports import generate_report

    with pytest.raises(ValueError, match="completed"):
        generate_report(settings, diff_id=diff.id)


# ---------------------------------------------------------------------------
# Demo target file existence check
# ---------------------------------------------------------------------------


def test_demo_patched_target_exists() -> None:
    from pathlib import Path

    target = Path(__file__).resolve().parents[1] / "examples" / "demo-target" / "demo_parser_v2_patched.c"
    assert target.exists(), f"Patched demo target not found: {target}"
    content = target.read_text(encoding="utf-8")
    assert "process_payload" in content
    assert "PATCHED" in content
    assert "memcpy" in content  # patch still uses memcpy but with a bound
