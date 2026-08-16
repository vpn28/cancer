from __future__ import annotations

from typing import Iterable

from rich.box import ROUNDED
from rich.console import Console, RenderableType
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from cancer.cli_interactive.commands import CommandResult, WorkspaceSnapshot


class InteractiveRenderer:
    def __init__(self, console: Console | None = None) -> None:
        self.console = console or Console()

    def print_renderables(self, renderables: Iterable[RenderableType]) -> None:
        for renderable in renderables:
            self.console.print(renderable)

    def render_banner(self, snapshot: WorkspaceSnapshot) -> RenderableType:
        body = Text()
        body.append("♋ Cancer\n", style="bold magenta")
        body.append("From binary to evidence-backed vulnerability insight.\n\n", style="italic")
        body.append(f"Version: {snapshot.version}\n", style="cyan")
        body.append(f"Workspace: {snapshot.workspace_root}\n", style="blue")
        body.append(f"Project: {snapshot.project_name or 'uninitialized'}\n", style="blue")
        if snapshot.project_scope:
            body.append(f"Scope: {snapshot.project_scope}\n", style="blue")
        if not snapshot.workspace_ready:
            body.append("No active workspace or project found. Run `cancer init <project-name>` to begin.\n", style="yellow")
        return Panel(body, border_style="magenta", box=ROUNDED, title="Cancer interactive CLI")

    def render_status(self, snapshot: WorkspaceSnapshot) -> list[RenderableType]:
        counts = Table.grid(padding=(0, 2))
        counts.add_column(style="blue", no_wrap=True)
        counts.add_column(style="white")
        counts.add_row("Artifacts", str(snapshot.artifact_count))
        counts.add_row("Analyses", str(snapshot.analysis_count))
        counts.add_row("Functions", str(snapshot.function_count))
        counts.add_row("Harnesses", str(snapshot.harness_count))
        counts.add_row("Campaigns", str(snapshot.campaign_count))
        counts.add_row("Crashes", str(snapshot.crash_count))
        counts.add_row("Reports", str(snapshot.report_count))
        counts.add_row("Agent plans", str(snapshot.agent_plan_count))

        artifact_summary = Text()
        artifact_summary.append("Artifact summary\n", style="bold green")
        artifact_summary.append(
            f"{snapshot.latest_artifact.filename if snapshot.latest_artifact else 'No artifact available yet'}\n",
            style="white",
        )
        artifact_summary.append(f"{snapshot.latest_artifact.detected_type if snapshot.latest_artifact else 'N/A'}\n", style="dim")
        if snapshot.latest_analysis is not None:
            artifact_summary.append(
                f"Analysis: {snapshot.latest_analysis.file_format} · {snapshot.latest_analysis.architecture}/{snapshot.latest_analysis.platform}\n",
                style="cyan",
            )
        if snapshot.latest_report is not None:
            artifact_summary.append(f"Latest report: {snapshot.latest_report.title}\n", style="green")

        status_panel = Panel(counts, title="Status", border_style="blue", box=ROUNDED)
        artifact_panel = Panel(artifact_summary, title="Latest artifact", border_style="green", box=ROUNDED)

        activity = Table(title="Recent activity", box=ROUNDED, border_style="cyan", expand=True)
        activity.add_column("Event", style="white")
        if snapshot.recent_activity:
            for item in snapshot.recent_activity:
                activity.add_row(item)
        else:
            activity.add_row("No recent activity")

        quick = Table.grid(padding=(0, 1))
        quick.add_column(style="magenta", no_wrap=True)
        quick.add_column(style="white")
        quick.add_row("/help", "Show commands and examples")
        quick.add_row("/status", "Show workspace status")
        quick.add_row("/artifacts", "List artifacts")
        quick.add_row("/analyze latest", "Run static analysis")
        quick.add_row("/explain latest", "Evidence-first explanation")
        quick.add_row("/functions latest", "List high-risk functions")
        quick.add_row("/agent plan latest", "Create an approval-gated plan")
        quick.add_row("/ghidra check", "Show optional Ghidra status")
        quick.add_row("/ghidra analyze latest", "Run Ghidra enrichment after approval")
        quick_panel = Panel(quick, title="Quick commands", border_style="magenta", box=ROUNDED)

        return [self.render_banner(snapshot), status_panel, artifact_panel, activity, quick_panel]

    def render_help(self) -> list[RenderableType]:
        commands = Table(title="Slash commands", box=ROUNDED, border_style="blue", expand=True)
        commands.add_column("Command", style="magenta", no_wrap=True)
        commands.add_column("Purpose", style="white")
        commands.add_row("/help", "Show this help")
        commands.add_row("/status", "Show workspace and project status")
        commands.add_row("/artifacts", "List artifacts")
        commands.add_row("/analyze <artifact-id|latest>", "Run static analysis")
        commands.add_row("/explain <artifact-id|latest>", "Show an evidence-first explanation")
        commands.add_row("/functions <artifact-id|latest>", "List high-risk functions")
        commands.add_row("/harness <artifact-id|latest>", "Generate a harness template after approval")
        commands.add_row("/fuzz status <campaign-id|latest>", "Show fuzz campaign status")
        commands.add_row("/crashes", "List imported crash records")
        commands.add_row("/reports", "List generated reports")
        commands.add_row("/agent plan <artifact-id|latest>", "Create a transparent agent plan")
        commands.add_row("/ghidra check", "Show optional Ghidra configuration status")
        commands.add_row("/ghidra analyze <artifact-id|latest>", "Run Ghidra enrichment after approval")
        commands.add_row("/ghidra functions <artifact-id|latest>", "List Ghidra-enriched functions")
        commands.add_row("/clear", "Clear the screen")
        commands.add_row("/exit", "Exit Cancer chat")

        examples = Text()
        examples.append("Natural language examples\n", style="bold purple")
        examples.append("analyze latest artifact\n")
        examples.append("explain this binary\n")
        examples.append("show high risk functions\n")
        examples.append("generate afl harness\n")
        examples.append("create a fuzz campaign\n")
        examples.append("import crashes\n")
        examples.append("generate report\n")
        examples.append("plan next steps for latest artifact\n")
        examples.append("what should I do next?\n")

        safety = Panel(
            Text(
                "Approval is required before harness generation, fuzz campaign creation or start, artifact ingest, report generation, "
                "and other long-running workspace mutations.\n"
                "Requests for exploit generation, weaponized payloads, stealth, persistence, malware deployment, or unauthorized access are blocked.",
            ),
            title="Safety boundaries",
            border_style="yellow",
            box=ROUNDED,
        )

        return [commands, Panel(examples, title="Examples", border_style="purple", box=ROUNDED), safety]

    def render_result(self, result: CommandResult) -> list[RenderableType]:
        if result.kind in {"blocked", "error"}:
            body = Text(result.summary or result.title)
            if result.safety_warning:
                body.append(f"\n\n{result.safety_warning}", style="yellow")
            return [Panel(body, title=result.title, border_style="red", box=ROUNDED)]

        if result.kind == "preview":
            body = Text(result.summary)
            if result.safety_warning:
                body.append(f"\n\n{result.safety_warning}", style="yellow")
            if result.next_steps:
                body.append("\n\nNext steps:\n", style="green")
                for step in result.next_steps:
                    body.append(f"- {step}\n")
            return [Panel(body, title=result.title, border_style="yellow", box=ROUNDED)]

        if result.kind == "info" and result.details.get("status") is not None:
            status = result.details["status"]
            table = Table.grid(padding=(0, 1))
            table.add_column(style="blue", no_wrap=True)
            table.add_column(style="white")
            table.add_row("Enabled", str(status.enabled))
            table.add_row("Configured", str(status.configured))
            table.add_row("Available", str(status.available))
            table.add_row("Ghidra home", status.ghidra_home or "none")
            table.add_row("Headless path", status.headless_path or "none")
            table.add_row("Timeout", str(status.timeout_seconds))
            if status.warnings:
                table.add_row("Warnings", "; ".join(status.warnings))
            return [Panel(table, title=result.title, border_style="blue", box=ROUNDED)]

        if result.kind == "approval_declined":
            body = Text(result.summary or "No action taken.")
            return [Panel(body, title=result.title, border_style="yellow", box=ROUNDED)]

        if result.kind == "help":
            return self.render_help()

        if result.kind == "status":
            snapshot = result.details["snapshot"]
            return self.render_status(snapshot)

        if result.kind == "artifacts":
            table = Table(title=result.title, box=ROUNDED, border_style="green", expand=True)
            table.add_column("ID", style="cyan", no_wrap=True)
            table.add_column("Filename", style="white")
            table.add_column("Type", style="white")
            table.add_column("Size", justify="right")
            table.add_column("SHA256", style="dim")
            items = result.details.get("items", [])
            for artifact in items:
                table.add_row(artifact.id[:8], artifact.filename, artifact.detected_type, str(artifact.size_bytes), artifact.sha256[:12])
            if not items:
                return [Panel(Text("No artifacts found in this workspace."), title=result.title, border_style="green", box=ROUNDED)]
            return [table]

        if result.kind == "analysis":
            analysis = result.details["analysis"]
            artifact = result.details["artifact"]
            table = Table.grid(padding=(0, 1))
            table.add_column(style="blue", no_wrap=True)
            table.add_column(style="white")
            table.add_row("Artifact", artifact.filename)
            table.add_row("Format", analysis.file_format)
            table.add_row("Architecture", analysis.architecture)
            table.add_row("Platform", analysis.platform)
            table.add_row("Imports", str(len(analysis.imports)))
            table.add_row("Strings", str(len(analysis.strings)))
            table.add_row("Suspicious APIs", ", ".join(analysis.suspicious_apis) if analysis.suspicious_apis else "none")
            table.add_row("Interesting strings", ", ".join(analysis.interesting_strings) if analysis.interesting_strings else "none")
            if analysis.warnings:
                table.add_row("Warnings", "; ".join(analysis.warnings))
            return [Panel(table, title=result.title, border_style="cyan", box=ROUNDED)]

        if result.kind == "explanation":
            note_text = result.details.get("note_text") or result.summary
            body = Text(note_text)
            return [Panel(body, title=result.title, border_style="magenta", box=ROUNDED)]

        if result.kind == "functions":
            data = result.details["result"]
            table = Table(title=result.title, box=ROUNDED, border_style="blue", expand=True)
            table.add_column("ID", style="cyan", no_wrap=True)
            table.add_column("Risk", justify="right")
            table.add_column("Address", style="white")
            table.add_column("Size", justify="right")
            table.add_column("Name", style="white")
            for function in data.functions[:20]:
                risk_style = "green" if function.risk_score < 30 else "yellow" if function.risk_score < 60 else "red"
                table.add_row(function.id[:8], f"[{risk_style}]{function.risk_score}[/{risk_style}]", function.address, str(function.size_bytes), function.name)
            if not data.functions:
                return [Panel(Text("No functions found for this artifact."), title=result.title, border_style="blue", box=ROUNDED)]
            if data.warnings:
                table.caption = "; ".join(data.warnings)
            return [table]

        if result.kind == "harness":
            artifact = result.details["artifact"]
            harness = result.details["harness"]
            table = Table.grid(padding=(0, 1))
            table.add_column(style="blue", no_wrap=True)
            table.add_column(style="white")
            table.add_row("Artifact", artifact.filename)
            table.add_row("Harness ID", harness.id)
            table.add_row("Type", harness.harness_type)
            table.add_row("Status", harness.status)
            table.add_row("Path", harness.path)
            if result.details.get("warnings"):
                table.add_row("Warnings", "; ".join(result.details["warnings"]))
            return [Panel(table, title=result.title, border_style="yellow", box=ROUNDED)]

        if result.kind == "fuzz_status":
            campaign_read = result.details.get("campaign_read")
            campaign = result.details.get("campaign")
            detail = campaign_read if campaign_read is not None else campaign
            table = Table.grid(padding=(0, 1))
            table.add_column(style="blue", no_wrap=True)
            table.add_column(style="white")
            table.add_row("Campaign", detail.id if hasattr(detail, "id") else detail["id"])
            table.add_row("Status", detail.status if hasattr(detail, "status") else detail["status"])
            table.add_row("Engine", detail.engine if hasattr(detail, "engine") else detail["engine"])
            table.add_row("Crashes", str(detail.crashes if hasattr(detail, "crashes") else detail["crashes"]))
            table.add_row("Hangs", str(detail.hangs if hasattr(detail, "hangs") else detail["hangs"]))
            table.add_row("Execs/sec", str(detail.execs_per_second if hasattr(detail, "execs_per_second") else detail["execs_per_second"]))
            return [Panel(table, title=result.title, border_style="green", box=ROUNDED)]

        if result.kind == "crashes":
            crashes = result.details["result"]
            table = Table(title=result.title, box=ROUNDED, border_style="red", expand=True)
            table.add_column("ID", style="cyan", no_wrap=True)
            table.add_column("Kind", style="white")
            table.add_column("Severity", style="white")
            table.add_column("Signal", style="white")
            table.add_column("Input", style="dim")
            for crash in crashes.items:
                table.add_row(crash.id[:8], crash.crash_kind, crash.severity_hint, crash.signal, crash.input_path)
            if not crashes.items:
                return [Panel(Text("No crash records found."), title=result.title, border_style="red", box=ROUNDED)]
            return [table]

        if result.kind == "reports":
            reports = result.details["result"]
            table = Table(title=result.title, box=ROUNDED, border_style="green", expand=True)
            table.add_column("ID", style="cyan", no_wrap=True)
            table.add_column("Format", style="white")
            table.add_column("Title", style="white")
            table.add_column("Path", style="dim")
            for report in reports.items:
                table.add_row(report.id[:8], report.format, report.title, report.path)
            if not reports.items:
                return [Panel(Text("No reports found."), title=result.title, border_style="green", box=ROUNDED)]
            return [table]

        if result.kind == "agent_plan":
            plan = result.details["plan"]
            steps = result.details["bundle"].steps
            header = Table.grid(padding=(0, 1))
            header.add_column(style="blue", no_wrap=True)
            header.add_column(style="white")
            header.add_row("Plan", plan.id)
            header.add_row("Artifact", plan.artifact_id)
            header.add_row("Status", plan.status)
            header.add_row("Objective", plan.objective or "evidence-first review")
            header.add_row("Summary", plan.summary)

            step_table = Table(title="Steps", box=ROUNDED, border_style="magenta", expand=True)
            step_table.add_column("Order", justify="right")
            step_table.add_column("Status", style="white")
            step_table.add_column("Approval", style="white")
            step_table.add_column("Tool", style="cyan")
            step_table.add_column("Description", style="white")
            for step in steps:
                step_table.add_row(str(step.order), step.status, step.approval_state, step.tool_name, step.description)
            return [Panel(header, title=result.title, border_style="magenta", box=ROUNDED), step_table]

        if result.kind == "clear":
            return []

        if result.kind == "exit":
            return [Panel(Text(result.summary or "Exiting Cancer chat."), title=result.title, border_style="green", box=ROUNDED)]

        return [Panel(Text(result.summary or result.title), title=result.title, border_style="blue", box=ROUNDED)]