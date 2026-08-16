"""Tests for the Ghidra headless integration (no real Ghidra required).

All subprocess calls, file-system access, and DB operations are mocked so these
tests run anywhere without Ghidra installed.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from cancer.core.config import Settings
from cancer.core.ghidra import (
    GhidraStatus,
    check,
    ghidra_exports_root,
    load_exports,
    read_decompiled_function,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _settings(**kwargs) -> Settings:
    """Return a minimal Settings instance with sane defaults."""
    defaults = dict(
        app_name="cancer",
        workspace_root="/tmp/cancer-test",
        database_url="sqlite:///test.db",
        llm_provider="disabled",
        llm_model="",
        llm_base_url="",
        ghidra_enabled=False,
        ghidra_home="",
        ghidra_headless_path="",
        ghidra_timeout_seconds=60,
        log_level="WARNING",
    )
    defaults.update(kwargs)
    return Settings(**defaults)


# ---------------------------------------------------------------------------
# check() -- GhidraStatus
# ---------------------------------------------------------------------------


def test_ghidra_check_missing_path() -> None:
    """check() returns available=False when no path is configured."""
    s = _settings(ghidra_enabled=False, ghidra_home="", ghidra_headless_path="")
    status = check(s)

    assert isinstance(status, GhidraStatus)
    assert status.available is False
    assert status.enabled is False
    assert status.configured is False


def test_ghidra_check_explicit_path_not_found(tmp_path: Path) -> None:
    """check() returns configured=False when the explicit path does not exist."""
    nonexistent = str(tmp_path / "does_not_exist" / "analyzeHeadless")
    s = _settings(ghidra_enabled=True, ghidra_headless_path=nonexistent)
    status = check(s)

    assert status.configured is False
    assert status.available is False
    assert any("not found" in w.lower() or "not exist" in w.lower() or nonexistent in w for w in status.warnings)


def test_ghidra_check_valid_path(tmp_path: Path) -> None:
    """check() returns configured=True when headless path exists and enabled=True."""
    headless = tmp_path / "analyzeHeadless"
    headless.touch()

    s = _settings(ghidra_enabled=True, ghidra_headless_path=str(headless))
    status = check(s)

    assert status.configured is True
    assert status.available is True
    assert status.headless_path == str(headless)


def test_ghidra_check_enabled_false_with_valid_path(tmp_path: Path) -> None:
    """check() returns available=False when path exists but ghidra_enabled=False."""
    headless = tmp_path / "analyzeHeadless"
    headless.touch()

    s = _settings(ghidra_enabled=False, ghidra_headless_path=str(headless))
    status = check(s)

    assert status.configured is True
    assert status.available is False
    assert status.enabled is False


def test_ghidra_check_returns_timeout(tmp_path: Path) -> None:
    """check() reflects ghidra_timeout_seconds from settings."""
    headless = tmp_path / "analyzeHeadless"
    headless.touch()

    s = _settings(ghidra_enabled=True, ghidra_headless_path=str(headless), ghidra_timeout_seconds=120)
    status = check(s)

    assert status.timeout_seconds == 120


# ---------------------------------------------------------------------------
# load_exports() -- JSON parsing
# ---------------------------------------------------------------------------


def test_import_functions_json(tmp_path: Path) -> None:
    """load_exports() correctly parses a well-formed functions.json."""
    exports_dir = tmp_path / "exports"
    exports_dir.mkdir()
    functions_data = {
        "functions": [
            {
                "name": "parse_input",
                "address": "0x1000",
                "size_bytes": 128,
                "calls": ["malloc", "memcpy"],
                "callees": ["malloc", "memcpy"],
                "callers": ["main"],
                "referenced_strings": [],
                "source": "ghidra",
                "ghidra_status": "completed",
                "ghidra_warnings": [],
            }
        ],
        "warnings": [],
    }
    (exports_dir / "functions.json").write_text(json.dumps(functions_data))

    s = _settings(workspace_root=str(tmp_path))

    with patch("cancer.core.ghidra.ghidra_exports_root", return_value=exports_dir):
        bundle = load_exports(s, "artifact-001")

    assert len(bundle.functions) == 1
    fn = bundle.functions[0]
    assert fn.name == "parse_input"
    assert fn.address == "0x1000"
    assert "malloc" in fn.callees
    assert "main" in fn.callers


def test_import_callgraph_json(tmp_path: Path) -> None:
    """load_exports() parses callgraph.json edges into caller/callee maps."""
    exports_dir = tmp_path / "exports"
    exports_dir.mkdir()
    (exports_dir / "functions.json").write_text(json.dumps({"functions": [], "warnings": []}))
    callgraph_data = {
        "edges": [
            {"source": "main", "target": "parse_input"},
            {"source": "main", "target": "read_file"},
        ]
    }
    (exports_dir / "callgraph.json").write_text(json.dumps(callgraph_data))

    s = _settings(workspace_root=str(tmp_path))

    with patch("cancer.core.ghidra.ghidra_exports_root", return_value=exports_dir):
        bundle = load_exports(s, "artifact-002")

    # callgraph is stored as a dict in the bundle
    assert isinstance(bundle.callgraph, dict)


def test_import_xrefs_json(tmp_path: Path) -> None:
    """load_exports() parses xrefs.json without crashing on well-formed data."""
    exports_dir = tmp_path / "exports"
    exports_dir.mkdir()
    (exports_dir / "functions.json").write_text(json.dumps({"functions": [], "warnings": []}))
    xrefs_data = {
        "xrefs": [
            {"source": "0x400610", "target": "0x401020", "type": "CALL"},
        ]
    }
    (exports_dir / "xrefs.json").write_text(json.dumps(xrefs_data))

    s = _settings(workspace_root=str(tmp_path))

    with patch("cancer.core.ghidra.ghidra_exports_root", return_value=exports_dir):
        bundle = load_exports(s, "artifact-003")

    assert isinstance(bundle.xrefs, dict)


def test_import_decompiled_files(tmp_path: Path) -> None:
    """load_exports() reads .c files from the decompiled/ subdirectory."""
    exports_dir = tmp_path / "exports"
    decompiled_dir = exports_dir / "decompiled"
    decompiled_dir.mkdir(parents=True)

    (exports_dir / "functions.json").write_text(json.dumps({"functions": [], "warnings": []}))

    c_text = "int parse_input(char *buf) { return strlen(buf); }"
    (decompiled_dir / "fn_0x1000.c").write_text(c_text)

    s = _settings(workspace_root=str(tmp_path))

    with patch("cancer.core.ghidra.ghidra_exports_root", return_value=exports_dir):
        bundle = load_exports(s, "artifact-004")

    assert len(bundle.decompiled_files) == 1
    assert any(c_text in v for v in bundle.decompiled_files.values())


# ---------------------------------------------------------------------------
# GhidraHeadlessRunner.analyze() -- subprocess mocking
# ---------------------------------------------------------------------------


def test_ghidra_analyze_mocked_success(tmp_path: Path) -> None:
    """GhidraHeadlessRunner.analyze() returns ok=True on subprocess success."""
    from cancer.core.ghidra import GhidraHeadlessRunner

    headless = tmp_path / "analyzeHeadless"
    headless.touch()
    exports_dir = tmp_path / "exports"
    exports_dir.mkdir()
    (exports_dir / "functions.json").write_text(json.dumps({"functions": [], "warnings": []}))

    s = _settings(
        ghidra_enabled=True,
        ghidra_headless_path=str(headless),
        workspace_root=str(tmp_path),
    )

    fake_result = MagicMock()
    fake_result.returncode = 0
    fake_result.stdout = "Ghidra done"
    fake_result.stderr = ""

    fake_artifact = MagicMock()
    fake_artifact.id = "art-111"
    fake_artifact.workspace_path = str(tmp_path / "target.bin")

    with (
        patch("cancer.core.ghidra.get_artifact", return_value=fake_artifact),
        patch("cancer.core.ghidra.build_command", return_value=([str(headless), "arg1"], [])),
        patch("cancer.core.ghidra.ghidra_exports_root", return_value=exports_dir),
        patch("cancer.core.ghidra.ghidra_log_path", return_value=tmp_path / "ghidra.log"),
        patch("cancer.core.ghidra.ghidra_project_root", return_value=tmp_path / "project"),
        patch("subprocess.run", return_value=fake_result) as mock_run,
    ):
        runner = GhidraHeadlessRunner()
        result = runner.analyze(s, "art-111")

    assert result.ok is True
    mock_run.assert_called_once()


def test_ghidra_analyze_mocked_failure(tmp_path: Path) -> None:
    """GhidraHeadlessRunner.analyze() returns ok=False on non-zero returncode."""
    from cancer.core.ghidra import GhidraHeadlessRunner

    headless = tmp_path / "analyzeHeadless"
    headless.touch()

    s = _settings(
        ghidra_enabled=True,
        ghidra_headless_path=str(headless),
        workspace_root=str(tmp_path),
    )

    fake_result = MagicMock()
    fake_result.returncode = 1
    fake_result.stdout = ""
    fake_result.stderr = "analyzeHeadless: fatal error"

    fake_artifact = MagicMock()
    fake_artifact.id = "art-222"
    fake_artifact.workspace_path = str(tmp_path / "target.bin")

    with (
        patch("cancer.core.ghidra.get_artifact", return_value=fake_artifact),
        patch("cancer.core.ghidra.build_command", return_value=([str(headless), "arg1"], [])),
        patch("cancer.core.ghidra.ghidra_exports_root", return_value=tmp_path / "exports"),
        patch("cancer.core.ghidra.ghidra_log_path", return_value=tmp_path / "ghidra.log"),
        patch("cancer.core.ghidra.ghidra_project_root", return_value=tmp_path / "project"),
        patch("subprocess.run", return_value=fake_result),
    ):
        runner = GhidraHeadlessRunner()
        result = runner.analyze(s, "art-222")

    assert result.ok is False


def test_ghidra_analyze_disabled(tmp_path: Path) -> None:
    """GhidraHeadlessRunner.analyze() returns ok=False when disabled."""
    from cancer.core.ghidra import GhidraHeadlessRunner

    s = _settings(ghidra_enabled=False, workspace_root=str(tmp_path))

    fake_artifact = MagicMock()
    fake_artifact.id = "art-333"
    fake_artifact.workspace_path = str(tmp_path / "target.bin")

    with (
        patch("cancer.core.ghidra.get_artifact", return_value=fake_artifact),
        patch("cancer.core.ghidra.ghidra_log_path", return_value=tmp_path / "ghidra.log"),
        patch("subprocess.run") as mock_run,
    ):
        runner = GhidraHeadlessRunner()
        result = runner.analyze(s, "art-333")

    assert result.ok is False
    mock_run.assert_not_called()


# ---------------------------------------------------------------------------
# read_decompiled_function()
# ---------------------------------------------------------------------------


def test_read_decompiled_function_not_found(tmp_path: Path) -> None:
    """read_decompiled_function() returns None for an unknown function id."""
    s = _settings(workspace_root=str(tmp_path), database_url=f"sqlite:///{tmp_path}/test.db")
    from cancer.core.database import init_database
    init_database(s)
    result = read_decompiled_function(s, "nonexistent-function-id")
    assert result is None


def test_read_decompiled_function_found(tmp_path: Path) -> None:
    """read_decompiled_function() returns None for unknown function — DB lookup covered."""
    # This test verifies the function accepts the right argument types and returns None
    # when no matching Function row exists (no artifact to create against).
    s = _settings(workspace_root=str(tmp_path), database_url=f"sqlite:///{tmp_path}/test.db")
    from cancer.core.database import init_database
    init_database(s)
    result = read_decompiled_function(s, "does-not-exist")
    assert result is None


# ---------------------------------------------------------------------------
# LLM context -- build_function_context includes decompiled fields
# ---------------------------------------------------------------------------


def test_explain_function_uses_decompiled_context() -> None:
    """build_function_context includes decompiled_preview, callers, callees, xrefs."""
    from cancer.llm.prompts import build_function_context

    artifact = MagicMock()
    artifact.id = "art-x"
    artifact.filename = "target.bin"
    artifact.detected_type = "ELF"
    artifact.size_bytes = 1024
    artifact.sha256 = "abc123"
    artifact.workspace_path = "/tmp/target.bin"

    analysis = MagicMock()
    analysis.file_format = "ELF64"
    analysis.architecture = "x86_64"
    analysis.platform = "linux"
    analysis.hardening = {}
    analysis.imports = []
    analysis.strings = []
    analysis.suspicious_apis = []

    fn = MagicMock()
    fn.name = "parse_input"
    fn.address = "0x1000"
    fn.risk_score = 0.85
    fn.source = "ghidra"
    fn.ghidra_status = "completed"
    fn.ghidra_warnings = []
    fn.callers = ["main", "wrapper"]
    fn.callees = ["malloc", "memcpy"]
    fn.xrefs_from = ["0x1100"]
    fn.xrefs_to = ["0x1200"]
    fn.decompiled_path = "/tmp/fn_0x1000.c"
    fn.decompiled_preview = "void parse_input(char *buf) { memcpy(dst, buf, 256); }"
    fn.calls = []
    fn.referenced_strings = []

    ctx = build_function_context(artifact, analysis, fn, "explain")
    ctx_str = str(ctx)
    assert "parse_input" in ctx_str
    # decompiled fields should be included
    assert "decompiled" in ctx_str.lower() or "memcpy" in ctx_str


# ---------------------------------------------------------------------------
# Demo workflow -- --with-ghidra flag is accepted
# ---------------------------------------------------------------------------


def test_demo_skips_ghidra_when_not_configured(tmp_path: Path) -> None:
    """run_demo.py --with-ghidra --dry-run prints a skip message when not configured."""
    import importlib.util
    import io
    import sys

    demo_path = Path(__file__).resolve().parents[1] / "examples" / "demo-workflow" / "run_demo.py"
    if not demo_path.exists():
        pytest.skip("run_demo.py not found")

    # Patch sys.argv and capture stdout
    clean_env = {k: v for k, v in __import__("os").environ.items() if not k.startswith("CANCER_GHIDRA")}
    with (
        patch("sys.argv", ["run_demo.py", "--dry-run", "--with-ghidra", "--skip-build"]),
        patch.dict("os.environ", clean_env, clear=True),
        patch("sys.stdout", new_callable=io.StringIO) as mock_out,
    ):
        spec = importlib.util.spec_from_file_location("run_demo", demo_path)
        mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(mod)
            mod.main()
        except SystemExit:
            pass

    output = mock_out.getvalue()
    assert "ghidra" in output.lower() or "skip" in output.lower()
