"""load_demo_workspace.py — preload Cancer with demo records.

This script populates a Cancer workspace with a full set of sample records so
the UI dashboard and all pages show real data without requiring AFL++, Ghidra,
or a real LLM API key.

It uses Cancer's own service layer (cancer.core.*) rather than writing directly
to the database wherever possible.

Safety:
  - Local only. No external network calls.
  - Uses the toy demo_parser source as the ingest target.
  - Does not generate weaponized outputs.

Usage:
    python examples/demo-workflow/load_demo_workspace.py
    python examples/demo-workflow/load_demo_workspace.py --workspace /path/to/ws
    python examples/demo-workflow/load_demo_workspace.py --dry-run
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import sys
import tempfile
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
TARGET_DIR = ROOT / "examples" / "demo-target"

# Ensure cancer package is importable when run directly from the repo root.
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _banner(text: str) -> None:
    width = 60
    print(f"\n{'─' * width}")
    print(f"  {text}")
    print(f"{'─' * width}")


def _locate_ingest_target() -> Path:
    """Return the best available ingest target for demo use."""
    for candidate in (
        TARGET_DIR / "demo_parser",
        TARGET_DIR / "demo_parser.exe",
        TARGET_DIR / "demo_parser.c",
    ):
        if candidate.exists():
            return candidate
    raise FileNotFoundError(
        "No demo ingest target found in examples/demo-target/. "
        "Build the binary with 'make demo-build' or ensure demo_parser.c exists."
    )


def run(workspace: Path, *, dry_run: bool = False) -> None:
    if dry_run:
        print(f"[dry-run] Would create demo workspace at: {workspace}")
        print("[dry-run] Steps that would execute:")
        print("  1. initialize_workspace(workspace, 'demo-project')")
        print("  2. ingest_artifact(settings, <demo_parser or demo_parser.c>)")
        print("  3. run_analysis(settings, artifact.id)")
        print("  4. generate_harness(settings, artifact.id, 'file')")
        print("  5. generate_harness(settings, artifact.id, 'afl')")
        print("  6. create_campaign(settings, artifact.id, harness.id)")
        print("  7. _insert_mock_crash(settings, campaign.id, seeds/seed_edge_1.bin)")
        print("  8. generate_report(settings, artifact_id=artifact.id)")
        print("  9. create_agent_plan(settings, artifact.id)")
        return

    from cancer.core.workspace import initialize_workspace
    from cancer.core.config import Settings
    from cancer.core.artifacts import ingest_artifact, list_artifacts
    from cancer.core.analysis import run_analysis
    from cancer.core.harnesses import generate_harness, list_harnesses
    from cancer.core.fuzzing import create_campaign
    from cancer.core.reports import generate_report
    from cancer.core.agent import create_agent_plan
    from cancer.core.database import session_for
    from cancer.core.models import Crash, FuzzCampaign, utc_now

    _banner("Initializing workspace")
    ws = initialize_workspace(workspace, "demo-project")
    settings = ws.settings
    os.environ["CANCER_WORKSPACE"] = str(workspace)
    print(f"  Workspace: {workspace}")
    print(f"  Project  : demo-project")

    _banner("Ingesting demo artifact")
    ingest_source = _locate_ingest_target()
    artifact = ingest_artifact(settings, ingest_source)
    print(f"  Artifact : {artifact.id}")
    print(f"  Filename : {artifact.filename}")
    print(f"  SHA-256  : {artifact.sha256}")

    _banner("Running static analysis")
    analysis = run_analysis(settings, artifact.id)
    print(f"  Analysis : {analysis.id}")
    print(f"  Status   : {analysis.status}")
    print(f"  Strings  : {len(analysis.strings)}")
    print(f"  Suspicious APIs : {len(analysis.suspicious_apis)}")

    _banner("Generating harnesses")
    file_harness_result = generate_harness(settings, artifact.id, "file")
    file_harness = file_harness_result.harness
    print(f"  File harness : {file_harness.id}")

    afl_harness_result = generate_harness(settings, artifact.id, "afl")
    afl_harness = afl_harness_result.harness
    print(f"  AFL harness  : {afl_harness.id}")

    _banner("Creating mock fuzz campaign")
    campaign = create_campaign(
        settings,
        artifact_id=artifact.id,
        harness_id=afl_harness.id,
        engine="afl++",
        timeout_seconds=60,
    )
    print(f"  Campaign : {campaign.id}")
    print(f"  Status   : {campaign.status}")

    _banner("Inserting mock crash record")
    seed_crash_path = TARGET_DIR / "seeds" / "seed_edge_1.bin"
    crash = _insert_mock_crash(settings, campaign, seed_crash_path)
    if crash:
        print(f"  Crash    : {crash.id}")
        print(f"  Kind     : {crash.crash_kind}")
        print(f"  Signal   : {crash.signal}")

    _banner("Generating report")
    report = generate_report(settings, artifact_id=artifact.id)
    print(f"  Report : {report.id}")
    print(f"  Title  : {report.title}")

    _banner("Creating agent plan")
    plan_bundle = create_agent_plan(
        settings,
        artifact.id,
        objective="Perform evidence-first review of demo_parser toy binary.",
    )
    plan = plan_bundle.plan
    print(f"  Plan   : {plan.id}")
    print(f"  Steps  : {len(plan_bundle.steps)}")

    _banner("Done")
    print(f"""
  Demo workspace loaded at: {workspace}

  UI summary (start the API server to browse):
    cancer api serve
    open http://127.0.0.1:8000/
    open http://127.0.0.1:8000/ui/

  Records created:
    Artifacts  : 1
    Analyses   : 1
    Harnesses  : 2  (file, afl)
    Campaigns  : 1
    Crashes    : {1 if crash else 0}
    Reports    : 1
    Agent plans: 1
""")


def _insert_mock_crash(
    settings: object,
    campaign: object,
    seed_path: Path,
) -> object | None:
    """Insert a minimal mock crash record using direct model creation.

    This is isolated here so it is clearly separate from production import logic.
    The seed_edge_1.bin file triggers the toy crash path in demo_parser.
    """
    try:
        from cancer.core.database import session_for
        from cancer.core.models import Crash, utc_now
        from cancer.core.paths import cancer_record_relative_path, cancer_path
        import hashlib as _hashlib

        if not seed_path.exists():
            print(f"  Warning: seed crash file not found at {seed_path} — skipping crash record.")
            return None

        crash_hash = _hashlib.sha256(seed_path.read_bytes()).hexdigest()
        dedup_group = crash_hash[:16]

        # Copy seed into the campaign corpus dir so the path is within the workspace.
        from cancer.core.paths import cancer_path as _cp
        crash_dir = _cp(settings, ".cancer", "crashes", campaign.id)
        crash_dir.mkdir(parents=True, exist_ok=True)
        crash_input = crash_dir / seed_path.name
        shutil.copy2(seed_path, crash_input)
        crash_rel = cancer_record_relative_path(settings, crash_input)

        crash = Crash(
            campaign_id=campaign.id,
            input_path=crash_rel,
            input_sha256=crash_hash,
            crash_kind="divide_by_zero",
            signal="SIGFPE",
            stack_trace="demo_parser: touch_suspicious_patterns+0x18\ndemo_parser: parse_demo+0x6c\ndemo_parser: main+0x94",
            stack_hash=dedup_group,
            dedup_group=dedup_group,
            reproducible=True,
            suspected_type="oob_write_candidate",
            severity_hint="medium",
            repro_command=f"./demo_parser seeds/seed_edge_1.bin",
            notes="Toy crash path — payload starting with 0x21 0x21 triggers intentional divide-by-zero. Demo only.",
        )
        with session_for(settings) as session:
            session.add(crash)
            session.commit()
            session.refresh(crash)
        return crash
    except Exception as exc:
        print(f"  Warning: could not insert mock crash: {exc}")
        return None


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Preload a Cancer workspace with demo records for UI demo.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--workspace", metavar="PATH", default=None,
                        help="Target workspace directory. Defaults to <cwd>/demo-workspace.")
    parser.add_argument("--dry-run", action="store_true",
                        help="Print planned steps without executing them.")
    parser.add_argument("--reset", action="store_true",
                        help="Remove an existing workspace before loading.")
    args = parser.parse_args()

    if args.workspace:
        workspace = Path(args.workspace).resolve()
    else:
        workspace = Path.cwd() / "demo-workspace"

    if args.reset and workspace.exists() and not args.dry_run:
        print(f"Removing existing workspace: {workspace}")
        shutil.rmtree(workspace)

    workspace.mkdir(parents=True, exist_ok=True)
    run(workspace, dry_run=args.dry_run)


if __name__ == "__main__":
    main()
