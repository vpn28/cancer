from __future__ import annotations

from pathlib import Path

import typer

from cancer.core.logging import configure_logging
from cancer.core.artifacts import get_artifact, ingest_artifact, list_artifacts
from cancer.core.analysis import get_analysis, get_analysis_imports, get_analysis_strings, run_analysis
from cancer.core.crashes import crash_to_read, get_crash, import_crashes, list_crashes
from cancer.core.agent import approve_agent_step, create_agent_plan, get_agent_plan, list_agent_plans, plan_bundle_to_read, reject_agent_step, run_agent_plan, step_to_read
from cancer.core.reports import generate_report, get_report, list_reports, report_to_read
from cancer.core.functions import FunctionExtractionResult, extract_functions, get_function, list_functions
from cancer.core.harnesses import generate_harness, get_harness, harness_to_read, list_harnesses
from cancer.core.fuzzing import campaign_to_read, create_campaign, get_campaign, list_campaigns, run_campaign, stop_campaign
from cancer.core.database import fetch_projects, load_project
from cancer.core.config import Settings
from cancer.core.ghidra import GhidraHeadlessRunner, read_decompiled_function
from cancer.core.workspace import initialize_workspace, locate_workspace
from cancer.cli_interactive.session import InteractiveSession
from cancer.llm.explain import (
    explain_artifact as explain_artifact_note,
    explain_crash as explain_crash_note,
    explain_function as explain_function_note,
    explain_harness as explain_harness_note,
    render_note,
)
from apps.mcp.server import serve_stdio as serve_mcp_stdio

app = typer.Typer(add_completion=False, help="Cancer CLI")
project_app = typer.Typer(help="Project commands")
artifact_app = typer.Typer(help="Artifact commands")
explain_app = typer.Typer(help="Explanation commands")
function_app = typer.Typer(help="Function commands")
harness_app = typer.Typer(help="Harness commands")
fuzz_app = typer.Typer(help="Fuzz campaign commands")
crash_app = typer.Typer(help="Crash triage commands")
report_app = typer.Typer(help="Report commands")
agent_app = typer.Typer(help="Agent mode commands")
ghidra_app = typer.Typer(help="Ghidra headless commands")
runner_app = typer.Typer(help="Go runner commands")
diff_app = typer.Typer(help="Patch diff commands")
api_app = typer.Typer(help="API server commands")
mcp_app = typer.Typer(help="MCP server commands")
app.add_typer(project_app, name="project")
app.add_typer(artifact_app, name="artifact")
app.add_typer(explain_app, name="explain")
app.add_typer(function_app, name="function")
app.add_typer(harness_app, name="harness")
app.add_typer(fuzz_app, name="fuzz")
app.add_typer(crash_app, name="crash")
app.add_typer(report_app, name="report")
app.add_typer(agent_app, name="agent")
app.add_typer(ghidra_app, name="ghidra")
app.add_typer(runner_app, name="runner")
app.add_typer(diff_app, name="diff")
app.add_typer(api_app, name="api")
app.add_typer(mcp_app, name="mcp")

configure_logging()

from cancer import __version__

def _print_agent_plan_detail(bundle) -> None:
    plan = plan_bundle_to_read(bundle)
    typer.echo(f"Plan: {plan.id}")
    typer.echo(f"Artifact: {plan.artifact_id}")
    typer.echo(f"Status: {plan.status}")
    typer.echo(f"Objective: {plan.objective}")
    typer.echo(f"Summary: {plan.summary}")
    typer.echo(
        f"Steps: {plan.completed_step_count}/{plan.step_count} completed, {plan.waiting_step_count} waiting approval, {plan.blocked_step_count} blocked"
    )
    if not plan.steps:
        typer.echo("No steps found.")
        return

    typer.echo("Order  Status             Approval    Tool                    Description")
    for step in plan.steps:
        typer.echo(
            f"{step.order:<5}  {step.status:<17}  {step.approval_state:<10}  {step.tool_name:<22}  {step.description}"
        )
        if step.log_entries:
            typer.echo("      Logs:")
            for entry in step.log_entries:
                typer.echo(f"      - {entry}")
        if step.output:
            typer.echo(f"      Output: {step.output}")
        if step.error:
            typer.echo(f"      Error: {step.error}")


def _print_function_detail(function, decompiled: dict[str, object] | None = None) -> None:
    typer.echo(f"ID: {function.id}")
    typer.echo(f"Artifact: {function.artifact_id}")
    typer.echo(f"Name: {function.name}")
    typer.echo(f"Address: {function.address}")
    typer.echo(f"Size: {function.size_bytes}")
    typer.echo(f"Risk: {function.risk_score}")
    typer.echo(f"Source: {function.source}")
    typer.echo(f"Calls: {', '.join(function.calls) if function.calls else 'none'}")
    typer.echo(f"Callers: {', '.join(function.callers) if function.callers else 'none'}")
    typer.echo(f"Callees: {', '.join(function.callees) if function.callees else 'none'}")
    typer.echo(f"Xrefs from: {', '.join(function.xrefs_from) if function.xrefs_from else 'none'}")
    typer.echo(f"Xrefs to: {', '.join(function.xrefs_to) if function.xrefs_to else 'none'}")
    typer.echo(f"Ghidra status: {function.ghidra_status}")
    if function.ghidra_warnings:
        typer.echo("Ghidra warnings:")
        for warning in function.ghidra_warnings:
            typer.echo(f"- {warning}")
    if decompiled is not None:
        typer.echo(f"Decompiled path: {decompiled.get('decompiled_path') or 'none'}")
        preview = decompiled.get("decompiled_preview") or decompiled.get("decompiled_text") or ""
        if preview:
            typer.echo("Decompiled preview:")
            typer.echo(str(preview))


def _run_interactive_session() -> None:
    session = InteractiveSession()
    session.start()


@app.command()
def version() -> None:
    """Print the installed version."""

    typer.echo(f"Cancer {__version__}")


@app.command()
def chat() -> None:
    """Start the Cancer interactive research cockpit."""

    _run_interactive_session()


@app.command(name="interactive")
def interactive() -> None:
    """Alias for cancer chat."""

    _run_interactive_session()


@app.command(name="tui")
def tui() -> None:
    """Alias for cancer chat."""

    _run_interactive_session()


@app.command()
def init(project_name: str) -> None:
    """Create a new Cancer workspace."""

    project_root = Path.cwd() / project_name
    workspace = initialize_workspace(project_root, project_name)
    typer.echo(f"Initialized Cancer workspace at {workspace.root}")


@app.command()
def ingest(path: str) -> None:
    """Ingest a local file into the current Cancer workspace."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        artifact = ingest_artifact(workspace.settings, path)
    except (FileNotFoundError, IsADirectoryError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    typer.echo(f"Ingested artifact {artifact.id}: {artifact.filename}")


@app.command()
def analyze(artifact_id: str = typer.Option(..., "--artifact")) -> None:
    """Run lightweight static analysis for an artifact."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        analysis = run_analysis(workspace.settings, artifact_id)
    except (LookupError, ValueError, FileNotFoundError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    typer.echo(f"Artifact: {analysis.artifact_id}")
    typer.echo(f"Format: {analysis.file_format}")
    typer.echo(f"Architecture: {analysis.architecture}")
    typer.echo(f"Platform: {analysis.platform}")
    typer.echo(f"Imports: {len(analysis.imports)}")
    typer.echo(f"Strings: {len(analysis.strings)}")
    typer.echo(f"Suspicious APIs: {', '.join(analysis.suspicious_apis) if analysis.suspicious_apis else 'none'}")
    typer.echo(
        f"Interesting Strings: {', '.join(analysis.interesting_strings) if analysis.interesting_strings else 'none'}"
    )
    typer.echo(f"Hardening: {analysis.hardening}")
    if analysis.warnings:
        typer.echo("Warnings:")
        for warning in analysis.warnings:
            typer.echo(f"- {warning}")


@app.command()
def strings(artifact_id: str = typer.Option(..., "--artifact")) -> None:
    """Show extracted strings for an artifact."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        run_analysis(workspace.settings, artifact_id)
        strings_list, warnings = get_analysis_strings(workspace.settings, artifact_id)
    except (LookupError, ValueError, FileNotFoundError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    for item in strings_list:
        typer.echo(item)

    if warnings:
        typer.echo("Warnings:", err=True)
        for warning in warnings:
            typer.echo(f"- {warning}", err=True)


@app.command()
def imports(artifact_id: str = typer.Option(..., "--artifact")) -> None:
    """Show extracted imports for an artifact."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        run_analysis(workspace.settings, artifact_id)
        imports_list, warnings = get_analysis_imports(workspace.settings, artifact_id)
    except (LookupError, ValueError, FileNotFoundError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    for item in imports_list:
        typer.echo(item)

    if warnings:
        typer.echo("Warnings:", err=True)
        for warning in warnings:
            typer.echo(f"- {warning}", err=True)


@app.command()
def hardening(artifact_id: str = typer.Option(..., "--artifact")) -> None:
    """Show best-effort hardening indicators for an artifact."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        analysis = run_analysis(workspace.settings, artifact_id)
    except (LookupError, ValueError, FileNotFoundError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    for key, value in analysis.hardening.items():
        typer.echo(f"{key}: {value}")

    if analysis.warnings:
        typer.echo("Warnings:", err=True)
        for warning in analysis.warnings:
            typer.echo(f"- {warning}", err=True)


@app.command()
def functions(
    artifact_id: str = typer.Option(..., "--artifact"),
    sort_risk: str = typer.Option("desc", "--sort-risk", help="Sort by risk score: desc or asc"),
    suspicious: str | None = typer.Option(None, "--suspicious", help="Filter by suspicious indicator substring"),
    interesting: str | None = typer.Option(None, "--interesting", help="Filter by interesting string substring"),
    min_risk: int = typer.Option(0, "--min-risk", help="Minimum risk score to show"),
) -> None:
    """List functions extracted from an artifact."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    sort_by = "risk_desc" if sort_risk.lower() != "asc" else "risk_asc"
    try:
        result = list_functions(
            workspace.settings,
            artifact_id,
            sort_by=sort_by,
            suspicious=suspicious,
            interesting=interesting,
            min_risk=min_risk,
        )
    except (LookupError, ValueError, FileNotFoundError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    if not result.functions:
        typer.echo("No functions found for this artifact.")
    else:
        typer.echo("ID        Risk  Address      Size  Name")
        for function in result.functions:
            typer.echo(
                f"{function.id[:8]}  {function.risk_score:<4}  {function.address[:10]:<10}  {function.size_bytes:<4}  {function.name}"
            )

    if result.warnings:
        typer.echo("Warnings:", err=True)
        for warning in result.warnings:
            typer.echo(f"- {warning}", err=True)


@harness_app.command("generate")
def harness_generate(
    artifact_id: str = typer.Option(..., "--artifact"),
    harness_type: str = typer.Option(..., "--type", help="Harness type: file, stdin, afl, libfuzzer, or boofuzz"),
) -> None:
    """Generate a fuzzing harness template for an artifact."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        result = generate_harness(workspace.settings, artifact_id, harness_type)
    except (LookupError, ValueError, FileNotFoundError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    typer.echo(f"Generated harness {result.harness.id} ({result.harness.harness_type})")
    typer.echo(f"Source: {result.harness.path}")
    typer.echo(f"README: {result.harness.readme_path}")


@harness_app.command("list")
def harness_list(artifact_id: str = typer.Option(..., "--artifact")) -> None:
    """List generated harnesses for an artifact."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        result = list_harnesses(workspace.settings, artifact_id)
    except (LookupError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    if not result.items:
        typer.echo("No harnesses found for this artifact.")
    else:
        typer.echo("ID        Type       Status     Source")
        for harness in result.items:
            typer.echo(f"{harness.id[:8]}  {harness.harness_type:<9}  {harness.status:<9}  {harness.path}")


@harness_app.command("show")
def harness_show(harness_id: str) -> None:
    """Show a generated harness and its supporting files."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        harness = get_harness(workspace.settings, harness_id)
        if harness is None:
            raise LookupError(f"Harness not found: {harness_id}")
        detail = harness_to_read(workspace.settings, harness, include_files=True)
    except (LookupError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    typer.echo(f"Harness: {detail['id']}")
    typer.echo(f"Artifact: {detail['artifact_id']}")
    typer.echo(f"Type: {detail['harness_type']}")
    typer.echo(f"Status: {detail['status']}")
    typer.echo(f"Source: {detail['path']}")
    typer.echo(f"README: {detail['readme_path']}")
    typer.echo("Source code:")
    typer.echo(detail.get("source_text") or "")
    typer.echo("README:")
    typer.echo(detail.get("readme_text") or "")
    typer.echo("Build script:")
    typer.echo(detail.get("build_script_text") or "")


@harness_app.command("explain")
def harness_explain(harness_id: str) -> None:
    """Explain how to adapt a harness safely."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        note = explain_harness_note(workspace.settings, harness_id, prompt_type="harness")
    except (LookupError, ValueError, RuntimeError, FileNotFoundError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    typer.echo(render_note(note))


@fuzz_app.command("create")
def fuzz_create(
    artifact_id: str = typer.Option(..., "--artifact"),
    engine: str = typer.Option("afl++", "--engine"),
    harness_id: str = typer.Option(..., "--harness"),
    timeout_seconds: int = typer.Option(3600, "--timeout-seconds", min=1),
) -> None:
    """Create a fuzzing campaign for a harness and artifact."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        campaign = create_campaign(
            workspace.settings,
            artifact_id,
            harness_id,
            engine=engine,
            timeout_seconds=timeout_seconds,
        )
    except (LookupError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    typer.echo(f"Created fuzz campaign {campaign.id}")
    typer.echo(f"Artifact: {campaign.artifact_id}")
    typer.echo(f"Harness: {campaign.harness_id}")
    typer.echo(f"Engine: {campaign.engine}")
    typer.echo(f"Corpus: {campaign.corpus_path}")
    typer.echo(f"Output: {campaign.output_path}")
    typer.echo(f"Logs: {campaign.log_path}")
    typer.echo(f"Timeout seconds: {campaign.timeout_seconds}")


@fuzz_app.command("run")
def fuzz_run(campaign_id: str) -> None:
    """Start a fuzzing campaign after an explicit safety confirmation."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    typer.echo("Safety warning: this starts a local fuzzing campaign against a workspace artifact and harness only.")
    typer.echo("Do not use it against public systems or unowned targets.")
    if not typer.confirm("Start this campaign now?", abort=True):
        raise typer.Exit(code=1)

    try:
        campaign = run_campaign(workspace.settings, campaign_id, confirm=True)
    except (LookupError, ValueError, FileNotFoundError, RuntimeError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    typer.echo(f"Campaign {campaign.id} is running.")
    typer.echo(f"PID: {campaign.pid}")


@fuzz_app.command("status")
def fuzz_status(campaign_id: str) -> None:
    """Show the current status of a fuzzing campaign."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        campaign = get_campaign(workspace.settings, campaign_id)
        if campaign is None:
            raise LookupError(f"Fuzz campaign not found: {campaign_id}")
    except (LookupError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    detail = campaign_to_read(workspace.settings, campaign)

    typer.echo(f"Campaign: {detail['id']}")
    typer.echo(f"Status: {detail['status']}")
    typer.echo(f"Engine: {detail['engine']}")
    typer.echo(f"PID: {detail['pid'] if detail['pid'] is not None else 'none'}")
    typer.echo(f"Execs/sec: {detail['execs_per_second']}")
    typer.echo(f"Crashes: {detail['crashes']}")
    typer.echo(f"Hangs: {detail['hangs']}")
    typer.echo(f"Corpus: {detail['corpus_path']}")
    typer.echo(f"Output: {detail['output_path']}")
    typer.echo(f"Logs: {detail['log_path']}")

    if detail.get("log_excerpt"):
        typer.echo("Log tail:")
        typer.echo(str(detail["log_excerpt"]))


@fuzz_app.command("stop")
def fuzz_stop(campaign_id: str) -> None:
    """Stop a fuzzing campaign."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        campaign = stop_campaign(workspace.settings, campaign_id)
    except (LookupError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    typer.echo(f"Campaign {campaign.id} stopped.")


@crash_app.command("import")
def crash_import(campaign_id: str = typer.Option(..., "--campaign")) -> None:
    """Import crash and hang candidates from a fuzz campaign."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        result = import_crashes(workspace.settings, campaign_id)
    except (LookupError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    typer.echo(f"Imported {result.imported_count} crash record(s) from campaign {result.campaign_id}.")
    if result.items:
        typer.echo("ID        Kind        Severity   Signal     Input")
        for crash in result.items:
            crash_read = crash_to_read(workspace.settings, crash)
            typer.echo(
                f"{crash.id[:8]}  {str(crash.crash_kind)[:10]:<10}  {str(crash.severity_hint)[:9]:<9}  {str(crash.signal)[:9]:<9}  {crash_read['input_path']}"
            )
    if result.warnings:
        typer.echo("Warnings:", err=True)
        for warning in result.warnings:
            typer.echo(f"- {warning}", err=True)


@crash_app.command("list")
def crash_list(campaign_id: str | None = typer.Option(None, "--campaign")) -> None:
    """List imported crash records."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        result = list_crashes(workspace.settings, campaign_id=campaign_id)
    except ValueError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    if not result.items:
        typer.echo("No crash records found.")
        return

    typer.echo("ID        Kind        Severity   Signal     Campaign   Input")
    for crash in result.items:
        typer.echo(
            f"{crash.id[:8]}  {str(crash.crash_kind)[:10]:<10}  {str(crash.severity_hint)[:9]:<9}  {str(crash.signal)[:9]:<9}  {crash.campaign_id[:8]}  {crash.input_path}"
        )


@crash_app.command("show")
def crash_show(crash_id: str) -> None:
    """Show a crash record."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        crash = get_crash(workspace.settings, crash_id)
    except ValueError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    if crash is None:
        typer.echo(f"Crash not found: {crash_id}", err=True)
        raise typer.Exit(code=1)

    detail = crash_to_read(workspace.settings, crash)
    typer.echo(f"ID: {detail['id']}")
    typer.echo(f"Campaign: {detail['campaign_id']}")
    typer.echo(f"Input: {detail['input_path']}")
    typer.echo(f"SHA256: {detail['input_sha256']}")
    typer.echo(f"Kind: {detail['crash_kind']}")
    typer.echo(f"Signal: {detail['signal']}")
    typer.echo(f"Stack hash: {detail['stack_hash']}")
    typer.echo(f"Dedup group: {detail['dedup_group']}")
    typer.echo(f"Reproducible: {detail['reproducible']}")
    typer.echo(f"Suspected type: {detail['suspected_type']}")
    typer.echo(f"Severity hint: {detail['severity_hint']}")
    typer.echo(f"Repro command: {detail['repro_command'] or 'none'}")
    typer.echo(f"Notes: {detail['notes'] or 'none'}")
    if detail.get("log_excerpt"):
        typer.echo("Log excerpt:")
        typer.echo(str(detail["log_excerpt"]))


@crash_app.command("explain")
def crash_explain(crash_id: str) -> None:
    """Explain a crash record using the evidence-first LLM note flow."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        note = explain_crash_note(workspace.settings, crash_id, prompt_type="crash")
    except (LookupError, ValueError, RuntimeError, FileNotFoundError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    typer.echo(render_note(note))


@report_app.command("generate")
def report_generate(
    artifact_id: str | None = typer.Option(None, "--artifact"),
    crash_id: str | None = typer.Option(None, "--crash"),
    finding_id: str | None = typer.Option(None, "--finding"),
    report_format: str = typer.Option("markdown", "--format"),
) -> None:
    """Generate a Markdown evidence report from an artifact, crash, or finding."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        report = generate_report(
            workspace.settings,
            artifact_id=artifact_id,
            crash_id=crash_id,
            finding_id=finding_id,
            report_format=report_format,
        )
    except (LookupError, ValueError, RuntimeError, FileNotFoundError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    typer.echo(f"Generated report {report.id}")
    typer.echo(f"Title: {report.title}")
    typer.echo(f"Format: {report.format}")
    typer.echo(f"Path: {report.path}")


@report_app.command("list")
def report_list() -> None:
    """List generated reports."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        result = list_reports(workspace.settings)
    except ValueError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    if not result.items:
        typer.echo("No reports found.")
        return

    typer.echo("ID        Format    Title")
    for report in result.items:
        typer.echo(f"{report.id[:8]}  {report.format:<8}  {report.title}")


@report_app.command("show")
def report_show(report_id: str) -> None:
    """Show a generated report and preview its Markdown."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        report = get_report(workspace.settings, report_id)
    except ValueError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    if report is None:
        typer.echo(f"Report not found: {report_id}", err=True)
        raise typer.Exit(code=1)

    detail = report
    typer.echo(f"ID: {detail['id']}")
    typer.echo(f"Title: {detail['title']}")
    typer.echo(f"Format: {detail['format']}")
    typer.echo(f"Path: {detail['path']}")
    typer.echo(f"Artifact: {detail['artifact_id'] or 'none'}")
    typer.echo(f"Crash: {detail['crash_id'] or 'none'}")
    typer.echo(f"Finding: {detail['finding_id'] or 'none'}")
    typer.echo("Markdown preview:")
    typer.echo(detail.get("markdown_text") or "")


@agent_app.command("plan")
def agent_plan(
    artifact_id: str = typer.Option(..., "--artifact"),
    objective: str | None = typer.Option(None, "--objective"),
) -> None:
    """Create a transparent agent plan for an artifact."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        bundle = create_agent_plan(workspace.settings, artifact_id, objective=objective)
    except (LookupError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    _print_agent_plan_detail(bundle)


@agent_app.command("list")
def agent_list() -> None:
    """List agent plans in the current workspace."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        bundles = list_agent_plans(workspace.settings)
    except ValueError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    if not bundles:
        typer.echo("No agent plans found.")
        return

    typer.echo("ID        Status             Artifact   Objective")
    for bundle in bundles:
        plan = plan_bundle_to_read(bundle)
        typer.echo(f"{plan.id[:8]}  {plan.status:<17}  {plan.artifact_id[:8]}  {plan.objective}")


@agent_app.command("show")
def agent_show(plan_id: str) -> None:
    """Show an agent plan and its steps."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        bundle = get_agent_plan(workspace.settings, plan_id)
    except (LookupError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    _print_agent_plan_detail(bundle)


@agent_app.command("run")
def agent_run(plan_id: str) -> None:
    """Run an agent plan until the next approval gate or completion."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        bundle = run_agent_plan(workspace.settings, plan_id)
    except (LookupError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    _print_agent_plan_detail(bundle)


@agent_app.command("approve")
def agent_approve(step_id: str) -> None:
    """Approve a gated agent step."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        bundle = approve_agent_step(workspace.settings, step_id)
    except (LookupError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    _print_agent_plan_detail(bundle)


@agent_app.command("reject")
def agent_reject(step_id: str) -> None:
    """Reject a gated agent step."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        bundle = reject_agent_step(workspace.settings, step_id)
    except (LookupError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    _print_agent_plan_detail(bundle)


@ghidra_app.command("check")
def ghidra_check() -> None:
    """Show optional Ghidra configuration status."""

    settings = locate_workspace()
    runner = GhidraHeadlessRunner()
    status = runner.check(settings.settings if settings is not None else Settings())
    typer.echo(f"Enabled: {status.enabled}")
    typer.echo(f"Configured: {status.configured}")
    typer.echo(f"Available: {status.available}")
    typer.echo(f"Ghidra home: {status.ghidra_home or 'none'}")
    typer.echo(f"Headless path: {status.headless_path or 'none'}")
    typer.echo(f"Timeout seconds: {status.timeout_seconds}")
    if status.warnings:
        typer.echo("Warnings:")
        for warning in status.warnings:
            typer.echo(f"- {warning}")


@ghidra_app.command("analyze")
def ghidra_analyze(artifact_id: str = typer.Option(..., "--artifact")) -> None:
    """Run optional Ghidra headless analysis for an artifact."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    if not workspace.settings.ghidra_enabled:
        typer.echo("Ghidra integration is disabled. Set CANCER_GHIDRA_ENABLED=true to enable it.", err=True)
        raise typer.Exit(code=1)

    typer.echo("Safety warning: Ghidra analysis writes enrichment files into the workspace and may take time.")
    if not typer.confirm("Approve?", abort=True):
        raise typer.Exit(code=1)

    runner = GhidraHeadlessRunner()
    result = runner.analyze(workspace.settings, artifact_id)
    typer.echo(f"OK: {result.ok}")
    typer.echo(f"Log: {result.log_path}")
    typer.echo(f"Exports: {', '.join(result.exports.keys()) if result.exports else 'none'}")
    if result.command:
        typer.echo(f"Command: {' '.join(result.command)}")
    if result.warnings:
        typer.echo("Warnings:")
        for warning in result.warnings:
            typer.echo(f"- {warning}")


@ghidra_app.command("functions")
def ghidra_functions(artifact_id: str = typer.Option(..., "--artifact")) -> None:
    """List functions after Ghidra enrichment when available."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        result = list_functions(workspace.settings, artifact_id)
    except (LookupError, ValueError, FileNotFoundError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    typer.echo("ID        Src      Risk  Address      Size  Name")
    for function in result.functions:
        typer.echo(
            f"{function.id[:8]}  {function.source[:7]:<7}  {function.risk_score:<4}  {function.address[:10]:<10}  {function.size_bytes:<4}  {function.name}"
        )

    if result.warnings:
        typer.echo("Warnings:")
        for warning in result.warnings:
            typer.echo(f"- {warning}")


@ghidra_app.command("show-function")
def ghidra_show_function(function_id: str) -> None:
    """Show a function with any stored Ghidra decompiled context."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        function = get_function(workspace.settings, function_id)
    except ValueError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    if function is None:
        typer.echo(f"Function not found: {function_id}", err=True)
        raise typer.Exit(code=1)

    decompiled = read_decompiled_function(workspace.settings, function_id)
    _print_function_detail(function, decompiled)


@mcp_app.command("serve")
def mcp_serve() -> None:
    """Run the Cancer MCP server over stdio."""

    serve_mcp_stdio()


@api_app.command("serve")
def api_serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Host to bind the API server to"),
    port: int = typer.Option(8000, "--port", min=1, max=65535, help="Port to bind the API server to"),
    reload: bool = typer.Option(False, "--reload", help="Enable auto-reload for development"),
) -> None:
    """Run the Cancer API server."""

    import uvicorn

    uvicorn.run("apps.api.main:app", host=host, port=port, reload=reload)


@explain_app.command("artifact")
def explain_artifact(artifact_id: str) -> None:
    """Explain an artifact using the artifact-focused prompt."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        note = explain_artifact_note(workspace.settings, artifact_id, prompt_type="artifact")
    except (LookupError, ValueError, RuntimeError, FileNotFoundError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    typer.echo(render_note(note))


@explain_app.command("risk")
def explain_risk(artifact_id: str) -> None:
    """Explain an artifact with a risk-focused prompt."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        note = explain_artifact_note(workspace.settings, artifact_id, prompt_type="risk")
    except (LookupError, ValueError, RuntimeError, FileNotFoundError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    typer.echo(render_note(note))


@explain_app.command("function")
def explain_function(function_id: str) -> None:
    """Explain a function using the function-focused prompt."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        note = explain_function_note(workspace.settings, function_id, prompt_type="function")
    except (LookupError, ValueError, RuntimeError, FileNotFoundError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    typer.echo(render_note(note))


@project_app.command("list")
def project_list() -> None:
    """List projects in the current workspace."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    projects = fetch_projects(workspace.settings)
    if not projects:
        typer.echo("No project metadata found in this workspace.")
        return

    for project in projects:
        typer.echo(f"{project.id}  {project.name}  {project.authorization_scope}")


@project_app.command("info")
def project_info() -> None:
    """Show the current workspace project metadata."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    project = load_project(workspace.settings)
    if project is None:
        typer.echo("No project metadata found in this workspace.")
        raise typer.Exit(code=1)

    typer.echo(f"Name: {project.name}")
    typer.echo(f"ID: {project.id}")
    typer.echo(f"Scope: {project.authorization_scope}")
    typer.echo(f"Created: {project.created_at.isoformat()}")
    typer.echo(f"Updated: {project.updated_at.isoformat()}")


@artifact_app.command("list")
def artifact_list() -> None:
    """List artifacts in the current workspace."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        artifacts = list_artifacts(workspace.settings)
    except ValueError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    if not artifacts:
        typer.echo("No artifacts found in this workspace.")
        return

    typer.echo("ID        Filename             Type                 Size      SHA256")
    for artifact in artifacts:
        typer.echo(
            f"{artifact.id[:8]}  {artifact.filename[:20]:<20}  {artifact.detected_type[:20]:<20}  "
            f"{artifact.size_bytes:<8}  {artifact.sha256[:12]}"
        )


@artifact_app.command("show")
def artifact_show(artifact_id: str) -> None:
    """Show artifact details."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        artifact = get_artifact(workspace.settings, artifact_id)
    except ValueError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    if artifact is None:
        typer.echo(f"Artifact not found: {artifact_id}", err=True)
        raise typer.Exit(code=1)

    typer.echo(f"ID: {artifact.id}")
    typer.echo(f"Filename: {artifact.filename}")
    typer.echo(f"Type: {artifact.detected_type}")
    typer.echo(f"Size: {artifact.size_bytes}")
    typer.echo(f"Original path: {artifact.original_path}")
    typer.echo(f"Workspace path: {artifact.workspace_path}")
    typer.echo(f"SHA256: {artifact.sha256}")
    typer.echo(f"SHA1: {artifact.sha1}")
    typer.echo(f"MD5: {artifact.md5}")
    typer.echo(f"Created: {artifact.created_at.isoformat()}")


@function_app.command("show")
def function_show(function_id: str) -> None:
    """Show function details."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    try:
        function = get_function(workspace.settings, function_id)
    except ValueError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1)

    if function is None:
        typer.echo(f"Function not found: {function_id}", err=True)
        raise typer.Exit(code=1)

    typer.echo(f"ID: {function.id}")
    typer.echo(f"Artifact ID: {function.artifact_id}")
    typer.echo(f"Name: {function.name}")
    typer.echo(f"Address: {function.address}")
    typer.echo(f"Size: {function.size_bytes}")
    typer.echo(f"Risk Score: {function.risk_score}")
    typer.echo(f"Calls: {', '.join(function.calls) if function.calls else 'none'}")
    typer.echo(
        f"Referenced Strings: {', '.join(function.referenced_strings) if function.referenced_strings else 'none'}"
    )
    typer.echo(
        f"Suspicious Indicators: {', '.join(function.suspicious_indicators) if function.suspicious_indicators else 'none'}"
    )
    typer.echo(f"Created: {function.created_at.isoformat()}")


# ---------------------------------------------------------------------------
# Runner commands
# ---------------------------------------------------------------------------


@runner_app.command("check")
def runner_check() -> None:
    """Show Go runner availability and version."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    from cancer.runner.go_runner import check_runner

    status = check_runner(workspace.settings)
    typer.echo(f"Enabled:       {status['enabled']}")
    typer.echo(f"Configured:    {status['configured']}")
    typer.echo(f"Binary path:   {status['runner_path'] or '(not set)'}")
    typer.echo(f"Binary exists: {status['binary_exists']}")
    typer.echo(f"Version:       {status['version'] or '(unavailable)'}")
    warnings = status.get("warnings") or []
    if warnings:
        typer.echo("Warnings:")
        for warning in warnings:
            typer.echo(f"  - {warning}")


@runner_app.command("version")
def runner_version_cmd() -> None:
    """Show the cancer-runner binary version string."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    from cancer.runner.go_runner import runner_version

    version = runner_version(workspace.settings)
    if version:
        typer.echo(version)
    else:
        typer.echo("cancer-runner binary not available.", err=True)
        raise typer.Exit(code=1)


@runner_app.command("run-demo")
def runner_run_demo() -> None:
    """Run a demo echo job via the Go runner."""

    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)

    from cancer.runner.go_runner import is_runner_enabled, run_job
    from cancer.runner.jobs import JobConfig, make_job_id
    import sys

    if not is_runner_enabled(workspace.settings):
        typer.echo(
            "Go runner is not enabled or binary not found. "
            "Set CANCER_RUNNER_ENABLED=true and CANCER_RUNNER_PATH to use it.",
            err=True,
        )
        raise typer.Exit(code=1)

    # Use platform-appropriate echo
    if sys.platform == "win32":
        cmd = "cmd"
        args = ["/C", "echo", "Hello from cancer-runner demo"]
    else:
        cmd = "echo"
        args = ["Hello from cancer-runner demo"]

    job_cfg = JobConfig(
        id=make_job_id("demo"),
        command=cmd,
        args=args,
        working_dir=str(workspace.settings.workspace_root),
        timeout_seconds=30,
        log_path="",
        stdout_path="",
        stderr_path="",
    )
    result = run_job(workspace.settings, job_cfg)
    typer.echo(f"OK:          {result.ok}")
    typer.echo(f"Job ID:      {result.job_id}")
    typer.echo(f"Exit code:   {result.exit_code}")
    typer.echo(f"Duration ms: {result.duration_ms}")
    if result.error:
        typer.echo(f"Error:       {result.error}", err=True)
    if not result.ok:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()


# ---------------------------------------------------------------------------
# Diff commands
# ---------------------------------------------------------------------------


@diff_app.command("create")
def diff_create(
    old_artifact_id: str = typer.Argument(..., help="ID of the old (vulnerable) artifact"),
    new_artifact_id: str = typer.Argument(..., help="ID of the new (patched) artifact"),
) -> None:
    """Create a new patch diff between two artifacts."""
    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)
    from cancer.core.diff import create_diff

    try:
        diff = create_diff(workspace.settings, old_artifact_id, new_artifact_id)
    except LookupError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1)
    typer.echo(f"Created diff: {diff.id}")
    typer.echo(f"Status:       {diff.status}")
    typer.echo("Run `cancer diff run <diff-id>` to execute the analysis.")


@diff_app.command("run")
def diff_run(
    diff_id: str = typer.Argument(..., help="Diff ID"),
) -> None:
    """Run the patch diff analysis."""
    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)
    from cancer.core.diff import run_diff

    typer.echo(f"Running diff {diff_id} ...")
    try:
        diff = run_diff(workspace.settings, diff_id)
    except LookupError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1)
    except (ValueError, RuntimeError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1)
    typer.echo(f"Status:             {diff.status}")
    typer.echo(f"Changed functions:  {diff.changed_function_count}")
    typer.echo(f"Added functions:    {diff.added_function_count}")
    typer.echo(f"Removed functions:  {diff.removed_function_count}")
    typer.echo(f"Risk delta:         {diff.risk_delta:+d}")


@diff_app.command("list")
def diff_list() -> None:
    """List all patch diffs."""
    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)
    from cancer.core.diff import list_diffs

    try:
        diffs = list_diffs(workspace.settings)
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1)
    if not diffs:
        typer.echo("No diffs found.")
        return
    for d in diffs:
        typer.echo(f"{d.id}  status={d.status}  changed={d.changed_function_count}  risk_delta={d.risk_delta:+d}")


@diff_app.command("show")
def diff_show(
    diff_id: str = typer.Argument(..., help="Diff ID"),
) -> None:
    """Show details of a patch diff."""
    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)
    from cancer.core.diff import get_diff

    diff = get_diff(workspace.settings, diff_id)
    if diff is None:
        typer.echo(f"Diff not found: {diff_id}", err=True)
        raise typer.Exit(code=1)
    typer.echo(f"ID:                 {diff.id}")
    typer.echo(f"Old artifact:       {diff.old_artifact_id}")
    typer.echo(f"New artifact:       {diff.new_artifact_id}")
    typer.echo(f"Status:             {diff.status}")
    typer.echo(f"Changed functions:  {diff.changed_function_count}")
    typer.echo(f"Added functions:    {diff.added_function_count}")
    typer.echo(f"Removed functions:  {diff.removed_function_count}")
    typer.echo(f"Unchanged:          {diff.unchanged_function_count}")
    typer.echo(f"Risk delta:         {diff.risk_delta:+d}")
    if diff.root_cause_candidates:
        typer.echo("Root-cause candidates (hypothesis, requires manual validation):")
        for c in diff.root_cause_candidates[:5]:
            typer.echo(f"  {c.get('name', '?')}  rcc={c.get('rcc_score', 0):.2f}  sim={c.get('similarity', 1):.2f}")


@diff_app.command("functions")
def diff_functions(
    diff_id: str = typer.Argument(..., help="Diff ID"),
) -> None:
    """List changed functions in a diff."""
    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)
    from cancer.core.diff import get_diff_functions

    try:
        funcs = get_diff_functions(workspace.settings, diff_id)
    except LookupError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1)
    if not funcs:
        typer.echo("No changed functions.")
        return
    for fn in funcs:
        typer.echo(
            f"  [{fn.get('change_type','?')}] {fn.get('old_name','?')} -> {fn.get('new_name','?')}"
            f"  sim={fn.get('similarity_score', 0):.2f}  risk={fn.get('old_risk_score',0)}->{fn.get('new_risk_score',0)}"
        )


@diff_app.command("explain")
def diff_explain(
    diff_id: str = typer.Argument(..., help="Diff ID"),
) -> None:
    """Generate an LLM explanation for a completed diff."""
    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)
    from cancer.llm.explain import explain_diff, note_to_read

    try:
        note = explain_diff(workspace.settings, diff_id)
    except LookupError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1)
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1)
    typer.echo(f"Hypothesis: {note.hypothesis}")
    typer.echo(f"Confidence: {note.confidence}")
    typer.echo("Evidence:")
    for ev in note.evidence:
        typer.echo(f"  - {ev}")
    if note.safe_next_steps:
        typer.echo("Next steps:")
        for step in note.safe_next_steps:
            typer.echo(f"  - {step}")


@diff_app.command("report")
def diff_report(
    diff_id: str = typer.Argument(..., help="Diff ID"),
    fmt: str = typer.Option("markdown", "--format", "-f", help="Report format: markdown|html"),
) -> None:
    """Generate a report for a completed diff."""
    workspace = locate_workspace()
    if workspace is None:
        typer.echo("No Cancer workspace found. Run `cancer init <project-name>` first.", err=True)
        raise typer.Exit(code=1)
    from cancer.core.reports import generate_report

    try:
        report = generate_report(workspace.settings, diff_id=diff_id, report_format=fmt)
    except LookupError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1)
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1)
    typer.echo(f"Report generated: {report.id}")
    typer.echo(f"Path:             {report.path}")
