from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# File existence tests
# ---------------------------------------------------------------------------

def test_demo_files_exist() -> None:
    demo_target = ROOT / "examples" / "demo-target"
    demo_workflow = ROOT / "examples" / "demo-workflow"

    # Demo target source and build
    assert (demo_target / "demo_parser.c").exists()
    assert (demo_target / "Makefile").exists()
    assert (demo_target / "build.sh").exists()
    assert (demo_target / "README.md").exists()

    # Seed corpus
    assert (demo_target / "seeds" / "seed_valid_1.bin").exists()
    assert (demo_target / "seeds" / "seed_valid_2.bin").exists()
    assert (demo_target / "seeds" / "seed_edge_1.bin").exists()
    assert (demo_target / "seeds" / "seed_invalid_1.bin").exists()

    # Expected evidence files
    assert (demo_target / "expected" / "expected_indicators.md").exists()
    assert (demo_target / "expected" / "expected_strings.json").exists()
    assert (demo_target / "expected" / "expected_suspicious_apis.json").exists()
    assert (demo_target / "expected" / "expected_explanation.json").exists()
    assert (demo_target / "expected" / "expected_functions.json").exists()
    assert (demo_target / "expected" / "expected_report.md").exists()

    # Workflow scripts
    assert (demo_workflow / "run_demo.py").exists()
    assert (demo_workflow / "run_demo.sh").exists()
    assert (demo_workflow / "load_demo_workspace.py").exists()
    assert (demo_workflow / "README.md").exists()
    assert (demo_workflow / "demo_screens.md").exists()

    # Docs
    assert (ROOT / "docs" / "demo.md").exists()
    assert (ROOT / "docs" / "demo-workflow.md").exists()


def test_readme_links_demo_docs() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "docs/demo.md" in readme
    assert "demo-workflow" in readme.lower() or "demo workflow" in readme.lower()


def test_expected_strings_json_valid() -> None:
    import json
    data = json.loads((ROOT / "examples" / "demo-target" / "expected" / "expected_strings.json").read_text())
    assert "interesting_strings" in data
    strings = data["interesting_strings"]
    assert isinstance(strings, list)
    assert len(strings) >= 4
    expected_present = {"Content-Length", "upload", "token", "/api/demo"}
    assert expected_present.issubset(set(strings))


def test_expected_suspicious_apis_json_valid() -> None:
    import json
    data = json.loads((ROOT / "examples" / "demo-target" / "expected" / "expected_suspicious_apis.json").read_text())
    assert "suspicious_apis" in data
    apis = data["suspicious_apis"]
    assert isinstance(apis, list)
    assert "memcpy" in apis
    assert "fopen" in apis


def test_expected_explanation_json_valid() -> None:
    import json
    data = json.loads((ROOT / "examples" / "demo-target" / "expected" / "expected_explanation.json").read_text())
    for field in ("hypothesis", "evidence", "missing_evidence", "confidence", "safe_next_steps"):
        assert field in data, f"Missing field: {field}"
    assert isinstance(data["evidence"], list)
    assert len(data["evidence"]) >= 3


def test_expected_functions_json_valid() -> None:
    import json
    data = json.loads((ROOT / "examples" / "demo-target" / "expected" / "expected_functions.json").read_text())
    assert "functions" in data
    functions = data["functions"]
    assert isinstance(functions, list)
    assert len(functions) >= 3
    names = {f["name"] for f in functions}
    assert "main" in names
    assert "parse_demo" in names


def test_seed_corpus_magic() -> None:
    """Valid seeds must start with CANCER magic; invalid seed must not."""
    seeds_dir = ROOT / "examples" / "demo-target" / "seeds"
    magic = b"CANCER"

    for name in ("seed_valid_1.bin", "seed_valid_2.bin", "seed_edge_1.bin"):
        data = (seeds_dir / name).read_bytes()
        assert data[:6] == magic, f"{name} should start with CANCER magic"

    invalid = (seeds_dir / "seed_invalid_1.bin").read_bytes()
    assert invalid[:6] != magic, "seed_invalid_1.bin should NOT start with CANCER magic"


# ---------------------------------------------------------------------------
# Dry-run tests
# ---------------------------------------------------------------------------

def test_demo_dry_run_does_not_require_optional_tools() -> None:
    result = subprocess.run(
        [sys.executable, "examples/demo-workflow/run_demo.py", "--dry-run"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0
    output = result.stdout + result.stderr
    assert "Skipping optional fuzz steps" in output or "AFL++" in output


def test_demo_dry_run_prints_planned_commands() -> None:
    result = subprocess.run(
        [sys.executable, "examples/demo-workflow/run_demo.py", "--dry-run"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0
    output = result.stdout
    # Should print cancer CLI commands
    assert "cancer" in output or "python" in output
    assert "init" in output
    assert "ingest" in output
    assert "analyze" in output
    assert "harness" in output
    assert "report" in output


def test_demo_dry_run_does_not_modify_workspace(tmp_path: Path) -> None:
    result = subprocess.run(
        [sys.executable, "examples/demo-workflow/run_demo.py", "--dry-run", "--workspace", str(tmp_path / "ws")],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0
    # Dry-run should not create a .cancer/ directory
    assert not (tmp_path / "ws" / ".cancer").exists()


def test_load_demo_workspace_dry_run() -> None:
    result = subprocess.run(
        [sys.executable, "examples/demo-workflow/load_demo_workspace.py", "--dry-run"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0
    output = result.stdout
    assert "dry-run" in output.lower()
    assert "ingest_artifact" in output or "artifact" in output.lower()


def test_demo_build_skips_when_no_compiler(monkeypatch: pytest.MonkeyPatch) -> None:
    compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang") or shutil.which("cl")
    if compiler is not None:
        pytest.skip("Compiler is available; build test is covered by the demo run itself.")

    result = subprocess.run(
        [sys.executable, "examples/demo-workflow/run_demo.py", "--dry-run"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0
    # Skipping message appears when no compiler is available and build runs
    # In dry-run mode the build itself is skipped so this just checks zero exit.
