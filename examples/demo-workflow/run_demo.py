"""Cancer Demo Workflow -- safe, local, reproducible.

This script walks through the full Cancer research pipeline on the toy demo_parser
binary. It requires no external tools by default: no AFL++, no Ghidra, no real LLM key.

Safety:
  - Only operates on the local toy target in examples/demo-target/
  - Does not contact external services
  - Does not generate weaponized payloads
  - Fuzzing steps are explicitly opt-in via --run-fuzz
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
TARGET_DIR = ROOT / "examples" / "demo-target"
TARGET_BINARY = TARGET_DIR / "demo_parser"

STEP_WIDTH = 60


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def which_any(names: list[str]) -> str | None:
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


def step(label: str) -> None:
    print(f"\n{'-' * STEP_WIDTH}")
    print(f"  {label}")
    print(f"{'-' * STEP_WIDTH}")


def run_command(
    command: list[str],
    *,
    cwd: Path | None = None,
    dry_run: bool = False,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str] | None:
    display = " ".join(str(part) for part in command)
    print(f"$ {display}")
    if dry_run:
        print("  [dry-run -- skipped]")
        return None
    run_env = {**os.environ, **(env or {})}
    result = subprocess.run(
        command,
        cwd=str(cwd or ROOT),
        text=True,
        capture_output=True,
        env=run_env,
    )
    if result.stdout.strip():
        print(result.stdout.rstrip())
    if result.returncode != 0:
        if result.stderr.strip():
            print(result.stderr.rstrip(), file=sys.stderr)
        raise SystemExit(result.returncode)
    return result


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

def build_target(*, dry_run: bool = False) -> bool:
    compiler = which_any(["cc", "gcc", "clang", "cl"])
    if compiler is None:
        print("Skipping demo target build: no compiler found on PATH.")
        return False

    step("Step 0 -- build demo target")
    if sys.platform == "win32" and compiler.lower().endswith("cl.exe"):
        out = str(TARGET_BINARY.with_suffix(".exe"))
        command: list[str] = [
            compiler, "/nologo", "/W3", "/O2",
            str(TARGET_DIR / "demo_parser.c"),
            f"/Fe:{out}",
        ]
    else:
        command = ["make", "-C", str(TARGET_DIR)]
    run_command(command, dry_run=dry_run)
    return True


def locate_demo_binary() -> Path:
    for candidate in (TARGET_BINARY, TARGET_BINARY.with_suffix(".exe")):
        if candidate.exists():
            return candidate
    raise FileNotFoundError(
        "Demo target binary not found. "
        "Install a C compiler and run: make demo-build"
    )


# ---------------------------------------------------------------------------
# Workspace helpers
# ---------------------------------------------------------------------------

def cancer_cmd(workspace: Path) -> list[str]:
    return [sys.executable, "-m", "cancer"]


def extract_first_id(output: str) -> str | None:
    for line in output.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith(("ID", "id", "-", "+", "|", "+", "Name")):
            parts = stripped.split()
            if parts and (parts[0].isalnum() or "-" in parts[0]):
                return parts[0]
    return None


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the Cancer end-to-end demo workflow on a safe local toy target.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--dry-run", action="store_true",
                        help="Print planned commands without executing them.")
    parser.add_argument("--workspace", metavar="PATH", default=None,
                        help="Use a specific workspace directory. Defaults to a temp dir.")
    parser.add_argument("--skip-build", action="store_true",
                        help="Skip building the demo target binary.")
    parser.add_argument("--skip-llm", action="store_true",
                        help="Skip LLM-backed explain steps (use mock output).")
    parser.add_argument("--skip-fuzz", action="store_true",
                        help="Skip optional fuzzing steps even if AFL++ is available.")
    parser.add_argument("--run-fuzz", action="store_true",
                        help="Run a short local fuzz campaign if AFL++ is installed.")
    parser.add_argument("--load-sample-data", action="store_true",
                        help="Run load_demo_workspace.py to preload sample records.")
    parser.add_argument("--reset", action="store_true",
                        help="Remove an existing workspace directory before starting.")
    parser.add_argument("--keep-workspace", action="store_true",
                        help="Keep the workspace directory after the run completes.")
    parser.add_argument("--with-ghidra", action="store_true",
                        help="Run Ghidra headless analysis steps if configured (CANCER_GHIDRA_ENABLED=true).")
    args = parser.parse_args()

    afl_available = which_any(["afl-fuzz", "afl-fuzz.exe"]) is not None
    llm_configured = (
        bool(os.environ.get("CANCER_LLM_API_KEY"))
        and os.environ.get("CANCER_LLM_PROVIDER", "disabled") != "disabled"
    )
    use_llm = llm_configured and not args.skip_llm
    run_fuzz_steps = args.run_fuzz and afl_available and not args.skip_fuzz
    ghidra_configured = (
        os.environ.get("CANCER_GHIDRA_ENABLED", "").lower() in ("1", "true", "yes")
        and bool(os.environ.get("CANCER_GHIDRA_HOME"))
    )
    run_ghidra_steps = args.with_ghidra and ghidra_configured

    # -- build --------------------------------------------------------------
    if not args.skip_build:
        build_target(dry_run=args.dry_run)

    target_binary: Path | None = None
    if not args.dry_run and not args.skip_build:
        try:
            target_binary = locate_demo_binary()
        except FileNotFoundError as exc:
            print(f"Warning: {exc}", file=sys.stderr)
            print("Continuing demo without binary ingest.", file=sys.stderr)
    elif args.dry_run:
        target_binary = TARGET_BINARY  # path for display only

    # -- workspace ----------------------------------------------------------
    tmp_ctx: tempfile.TemporaryDirectory[str] | None = None

    if args.workspace:
        ws_root = Path(args.workspace).resolve()
        if args.reset and ws_root.exists():
            step("Resetting workspace")
            print(f"$ rm -rf {ws_root}")
            if not args.dry_run:
                shutil.rmtree(ws_root)
        ws_root.mkdir(parents=True, exist_ok=True)
    else:
        if args.dry_run:
            ws_root = Path("/tmp/cancer-demo-<tmp>")
        else:
            tmp_ctx = tempfile.TemporaryDirectory(prefix="cancer-demo-")
            ws_root = Path(tmp_ctx.name)

    # -- summary ------------------------------------------------------------
    print(f"\n{'=' * STEP_WIDTH}")
    print("  Cancer Demo Workflow")
    print(f"{'=' * STEP_WIDTH}")
    print(f"  Workspace : {ws_root}")
    print(f"  Dry-run   : {args.dry_run}")
    print(f"  LLM mode  : {'live' if use_llm else 'mock/fallback'}")
    print(f"  AFL++     : {'yes' if afl_available else 'not found'}")
    print(f"  Fuzz steps: {'enabled' if run_fuzz_steps else 'skipped'}")
    print(f"  Ghidra    : {'enabled' if run_ghidra_steps else 'skipped (not configured or --with-ghidra not passed)'}")
    print(f"{'=' * STEP_WIDTH}\n")

    # -- planned steps (dry-run) --------------------------------------------
    if args.dry_run:
        binary_placeholder = str(target_binary or TARGET_BINARY)
        planned: list[list[str]] = [
            [*cancer_cmd(ws_root), "init", "demo"],
            [*cancer_cmd(ws_root), "ingest", binary_placeholder],
            [*cancer_cmd(ws_root), "analyze", "--artifact", "latest"],
            [*cancer_cmd(ws_root), "explain", "artifact", "latest"],
            [*cancer_cmd(ws_root), "functions", "--artifact", "latest"],
            [*cancer_cmd(ws_root), "harness", "generate", "--artifact", "latest", "--type", "file"],
            [*cancer_cmd(ws_root), "harness", "generate", "--artifact", "latest", "--type", "afl"],
            [*cancer_cmd(ws_root), "agent", "plan", "--artifact", "latest"],
            [*cancer_cmd(ws_root), "report", "generate", "--artifact", "latest"],
        ]
        for cmd in planned:
            run_command(cmd, dry_run=True)

        if run_fuzz_steps:
            run_command([*cancer_cmd(ws_root), "fuzz", "create", "--artifact", "latest", "--engine", "afl++", "--harness", "<harness-id>"], dry_run=True)
            run_command([*cancer_cmd(ws_root), "fuzz", "run", "<campaign-id>"], dry_run=True)
            run_command([*cancer_cmd(ws_root), "crash", "import", "--campaign", "<campaign-id>"], dry_run=True)
        else:
            print("\nSkipping optional fuzz steps because AFL++ is not installed or --run-fuzz was not passed.")

        if args.with_ghidra:
            if ghidra_configured:
                run_command([*cancer_cmd(ws_root), "ghidra", "check"], dry_run=True)
                run_command([*cancer_cmd(ws_root), "ghidra", "analyze", "--artifact", "latest"], dry_run=True)
                run_command([*cancer_cmd(ws_root), "ghidra", "functions", "--artifact", "latest"], dry_run=True)
            else:
                print("\nSkipping Ghidra steps: CANCER_GHIDRA_ENABLED not set or CANCER_GHIDRA_HOME not configured.")

        if args.load_sample_data:
            run_command([sys.executable, str(ROOT / "examples" / "demo-workflow" / "load_demo_workspace.py"), "--workspace", str(ws_root)], dry_run=True)

        print(f"\nNext: cancer api serve  ->  open http://127.0.0.1:8000/")
        return

    # -- execute ------------------------------------------------------------
    ws_env = {"CANCER_WORKSPACE": str(ws_root)}

    step("Step 1 -- initialize workspace")
    run_command([*cancer_cmd(ws_root), "init", "demo"], cwd=ws_root, env=ws_env)

    if target_binary is not None:
        step("Step 2 -- ingest demo artifact")
        run_command([*cancer_cmd(ws_root), "ingest", str(target_binary)], cwd=ws_root, env=ws_env)
    else:
        print("Skipping ingest: demo binary not available.")

    step("Step 3 -- static analysis")
    result = run_command([*cancer_cmd(ws_root), "artifact", "list"], cwd=ws_root, env=ws_env)
    artifact_id: str | None = None
    if result and result.stdout:
        artifact_id = extract_first_id(result.stdout)

    if artifact_id:
        run_command([*cancer_cmd(ws_root), "analyze", "--artifact", artifact_id], cwd=ws_root, env=ws_env)
    else:
        print("No artifact found -- skipping analysis.")

    if artifact_id:
        step("Step 4 -- explain artifact")
        if use_llm:
            run_command([*cancer_cmd(ws_root), "explain", "artifact", artifact_id], cwd=ws_root, env=ws_env)
        else:
            print("Mock explanation (no LLM key configured or --skip-llm set):")
            print("  Hypothesis: demo_parser is a toy file-input parser with unsafe copy patterns.")
            print("  Evidence: memcpy into fixed 32-byte buffer, attacker-controlled file path via argv[1].")
            print("  Confidence: high -- demo target is intentionally constructed with these patterns.")

    if artifact_id:
        step("Step 5 -- list functions")
        run_command([*cancer_cmd(ws_root), "functions", "--artifact", artifact_id], cwd=ws_root, env=ws_env)

    if artifact_id:
        step("Step 6 -- generate harnesses")
        run_command([*cancer_cmd(ws_root), "harness", "generate", "--artifact", artifact_id, "--type", "file"], cwd=ws_root, env=ws_env)
        run_command([*cancer_cmd(ws_root), "harness", "generate", "--artifact", artifact_id, "--type", "afl"], cwd=ws_root, env=ws_env)

    if artifact_id and run_fuzz_steps:
        step("Step 7 (optional) -- create and run fuzz campaign")
        result = run_command([*cancer_cmd(ws_root), "harness", "list", "--artifact", artifact_id], cwd=ws_root, env=ws_env)
        harness_id: str | None = extract_first_id(result.stdout) if result else None
        if harness_id:
            seeds_dir = str(TARGET_DIR / "seeds")
            run_command([*cancer_cmd(ws_root), "fuzz", "create", "--artifact", artifact_id, "--engine", "afl++", "--harness", harness_id, "--corpus", seeds_dir], cwd=ws_root, env=ws_env)
        else:
            print("Skipping fuzz campaign: no harness found.")
    elif not run_fuzz_steps:
        print("\nSkipping optional fuzz steps because AFL++ is not installed or --run-fuzz was not passed.")

    if artifact_id:
        step("Step 8 -- agent plan")
        run_command([*cancer_cmd(ws_root), "agent", "plan", "--artifact", artifact_id], cwd=ws_root, env=ws_env)

    if artifact_id:
        step("Step 9 -- generate report")
        run_command([*cancer_cmd(ws_root), "report", "generate", "--artifact", artifact_id], cwd=ws_root, env=ws_env)

    if artifact_id and run_ghidra_steps:
        step("Step 10 (optional) -- Ghidra headless analysis")
        run_command([*cancer_cmd(ws_root), "ghidra", "check"], cwd=ws_root, env=ws_env)
        run_command([*cancer_cmd(ws_root), "ghidra", "analyze", "--artifact", artifact_id], cwd=ws_root, env=ws_env)
        run_command([*cancer_cmd(ws_root), "ghidra", "functions", "--artifact", artifact_id], cwd=ws_root, env=ws_env)
    elif args.with_ghidra and not ghidra_configured:
        print("\nSkipping Ghidra steps: CANCER_GHIDRA_ENABLED not set or CANCER_GHIDRA_HOME not configured.")

    if args.load_sample_data:
        step("Step 10 -- load sample workspace data")
        run_command([sys.executable, str(ROOT / "examples" / "demo-workflow" / "load_demo_workspace.py"), "--workspace", str(ws_root)], cwd=ws_root)

    step("Done")
    print(f"\n  Workspace: {ws_root}")
    print("  Next steps:")
    print("    cancer api serve")
    print("    open http://127.0.0.1:8000/")
    print("    open http://127.0.0.1:8000/ui/")

    if args.keep_workspace or (args.workspace is not None):
        print(f"\n  Workspace preserved at: {ws_root}")
    elif tmp_ctx is not None:
        tmp_ctx.cleanup()


if __name__ == "__main__":
    main()
