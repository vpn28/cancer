from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from sqlalchemy import func, select

from cancer.core.agent import AgentPlanBundle, create_agent_plan, list_agent_plans, plan_bundle_to_read
from cancer.core.analysis import get_analysis, run_analysis
from cancer.core.artifacts import Artifact, get_artifact, ingest_artifact, list_artifacts
from cancer.core.config import Settings
from cancer.core.crashes import CrashCollectionResult, import_crashes, list_crashes
from cancer.core.database import load_project, session_for
from cancer.core.fuzzing import campaign_to_read, create_campaign, get_campaign, list_campaigns, run_campaign
from cancer.core.functions import FunctionExtractionResult, get_function, list_functions
from cancer.core.harnesses import Harness, generate_harness, list_harnesses
from cancer.core.ghidra import GhidraHeadlessRunner, check as ghidra_check, read_decompiled_function
from cancer.core.models import AgentPlan, AnalysisResult, Crash, FuzzCampaign, Function, Harness as HarnessModel, Report
from cancer.core.reports import generate_report, list_reports
from cancer.core.workspace import locate_workspace
from cancer.llm.explain import explain_artifact as explain_artifact_note, explain_function as explain_function_note, note_to_read
from cancer.llm.formatting import render_explanation
from cancer.llm.gateway import LLMProviderError
from cancer.llm.schemas import LLMExplanationPayload


@dataclass(frozen=True)
class WorkspaceSnapshot:
    workspace_root: Path
    project_name: str | None
    project_scope: str | None
    version: str
    workspace_ready: bool
    artifact_count: int
    analysis_count: int
    function_count: int
    harness_count: int
    campaign_count: int
    crash_count: int
    report_count: int
    agent_plan_count: int
    latest_artifact: Artifact | None = None
    latest_analysis: AnalysisResult | None = None
    latest_harness: Harness | None = None
    latest_campaign: FuzzCampaign | None = None
    latest_crash: Crash | None = None
    latest_report: Report | None = None
    latest_plan_bundle: AgentPlanBundle | None = None
    recent_activity: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class CommandResult:
    kind: Literal[
        "status",
        "help",
        "artifacts",
        "analysis",
        "explanation",
        "functions",
        "harness",
        "fuzz_status",
        "crashes",
        "reports",
        "agent_plan",
        "preview",
        "approval_declined",
        "blocked",
        "info",
        "error",
        "clear",
        "exit",
        "diff",
    ]
    title: str
    summary: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    evidence: list[str] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)
    logs: list[str] = field(default_factory=list)
    approval_required: bool = False
    blocked: bool = False
    safety_warning: str | None = None
    prompt: str | None = None


def _count_rows(settings: Settings, model: type[Any]) -> int:
    with session_for(settings) as session:
        statement = select(func.count()).select_from(model)
        row = session.exec(statement).one()
        return int(row[0])


def _latest_row(settings: Settings, model: type[Any]) -> Any | None:
    with session_for(settings) as session:
        statement = select(model).order_by(model.created_at.desc())
        return session.exec(statement).first()


def _artifact_summary(artifact: Artifact | None) -> str:
    if artifact is None:
        return "No artifacts have been ingested yet."
    return f"{artifact.filename} · {artifact.detected_type} · {artifact.size_bytes} bytes"


def _analysis_summary(analysis: AnalysisResult | None) -> str:
    if analysis is None:
        return "No static analysis has been run yet."
    suspicious = ", ".join(analysis.suspicious_apis[:3]) if analysis.suspicious_apis else "none"
    return f"{analysis.file_format} on {analysis.architecture}/{analysis.platform}; suspicious APIs: {suspicious}"


def _function_summary(function: Function | None) -> str:
    if function is None:
        return "No function selected."
    return f"{function.name} @ {function.address} · risk {function.risk_score} · source {function.source}"


def _fallback_function_explanation(function: Function, decompiled: dict[str, Any] | None) -> CommandResult:
    evidence = [
        f"Function name: {function.name}",
        f"Address: {function.address}",
        f"Risk score: {function.risk_score}",
        f"Source: {function.source}",
    ]
    evidence.extend(f"Callers: {value}" for value in function.callers[:5])
    evidence.extend(f"Callees: {value}" for value in function.callees[:5])
    evidence.extend(f"Xref from: {value}" for value in function.xrefs_from[:5])
    evidence.extend(f"Xref to: {value}" for value in function.xrefs_to[:5])
    if function.decompiled_preview:
        evidence.append("Decompiled preview available")
    if decompiled and decompiled.get("decompiled_text"):
        evidence.append("Decompiled text available from stored Ghidra exports")
    missing = ["No LLM response was generated; using deterministic fallback"]
    if not function.decompiled_preview and not (decompiled and decompiled.get("decompiled_text")):
        missing.append("No decompiled code is available")
    payload = LLMExplanationPayload(
        hypothesis=f"This function likely belongs to the reviewed binary's local parsing or dispatch logic, based on the available structural evidence.",
        evidence=evidence,
        missing_evidence=missing,
        confidence="medium" if function.risk_score >= 25 or function.decompiled_preview or (decompiled and decompiled.get("decompiled_text")) else "low",
        safe_next_steps=[
            "Inspect callers and callees",
            "Review the decompiled context if present",
            "Keep validation inside the authorized workspace",
        ],
    )
    note_text = render_explanation(payload)
    return CommandResult(
        kind="explanation",
        title=f"Evidence-first explanation for {function.name}",
        summary=note_text,
        evidence=evidence,
        next_steps=payload.safe_next_steps,
        logs=["LLM provider disabled or unavailable; using deterministic function summary fallback."],
        details={"function": function, "decompiled": decompiled, "note_text": note_text},
    )


def _resolve_function(settings: Settings, target: str | None) -> Function | None:
    target_value = (target or "latest").strip()
    if target_value == "latest":
        artifacts = list_artifacts(settings)
        functions = list_functions(settings, artifacts[0].id).functions if artifacts else []
        return functions[0] if functions else None

    function = get_function(settings, target_value)
    if function is not None:
        return function

    artifact_id = target_value if len(target_value) == 36 or "-" in target_value else None
    if artifact_id:
        functions = list_functions(settings, artifact_id).functions
        return functions[0] if functions else None
    return None


def _fallback_explanation(artifact: Artifact, analysis: AnalysisResult) -> CommandResult:
    evidence = [
        f"Artifact filename: {artifact.filename}",
        f"Detected type: {artifact.detected_type}",
        f"File format: {analysis.file_format}",
        f"Architecture: {analysis.architecture}",
        f"Platform: {analysis.platform}",
    ]
    evidence.extend(f"Suspicious API: {item}" for item in analysis.suspicious_apis[:5])
    evidence.extend(f"Interesting string: {item}" for item in analysis.interesting_strings[:5])
    missing = [
        "Function-level validation has not been confirmed",
        "No crash evidence is available yet",
    ]
    if not analysis.suspicious_apis:
        missing.append("No suspicious APIs were observed in the current static pass")
    confidence = "medium" if analysis.suspicious_apis or analysis.interesting_strings else "low"
    payload = LLMExplanationPayload(
        hypothesis=(
            f"This artifact appears to be a local binary whose review should focus on {analysis.file_format.lower()} evidence and any parser-like behavior."
        ),
        evidence=evidence,
        missing_evidence=missing,
        confidence=confidence,  # type: ignore[arg-type]
        safe_next_steps=[
            "Review high-risk functions",
            "Generate a local-only harness template",
            "Run fuzzing only in an authorized lab environment",
        ],
    )
    note_text = render_explanation(payload)
    return CommandResult(
        kind="explanation",
        title=f"Evidence-first explanation for {artifact.filename}",
        summary=note_text,
        evidence=evidence,
        next_steps=payload.safe_next_steps,
        logs=["LLM provider disabled or unavailable; using deterministic summary fallback."],
        details={"artifact": artifact, "analysis": analysis, "note_text": note_text},
    )


class CommandExecutor:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or Settings()

    def snapshot(self) -> WorkspaceSnapshot:
        workspace = locate_workspace(self.settings.workspace_root)
        settings = workspace.settings if workspace is not None else self.settings
        project = load_project(settings) if workspace is not None else None

        if workspace is None or project is None:
            return WorkspaceSnapshot(
                workspace_root=settings.workspace_root,
            project_name=None if project is None else project.name,
            project_scope=None if project is None else project.authorization_scope,
                version=settings.app_version,
            workspace_ready=False,
                artifact_count=0,
                analysis_count=0,
                function_count=0,
                harness_count=0,
                campaign_count=0,
                crash_count=0,
                report_count=0,
                agent_plan_count=0,
                recent_activity=[],
            )

        artifacts = list_artifacts(settings)
        latest_artifact = artifacts[0] if artifacts else None
        latest_analysis = _latest_row(settings, AnalysisResult)
        latest_harness = _latest_row(settings, HarnessModel)
        campaign_collection = list_campaigns(settings)
        campaigns = campaign_collection.items
        latest_campaign = campaigns[0] if campaigns else None
        crash_collection = list_crashes(settings)
        crashes = crash_collection.items
        latest_crash = crashes[0] if crashes else None
        report_collection = list_reports(settings)
        reports = report_collection.items
        latest_report = reports[0] if reports else None
        plans = list_agent_plans(settings)
        latest_plan_bundle = plans[0] if plans else None

        activity: list[tuple[Any, str]] = []
        if latest_artifact is not None:
            activity.append((latest_artifact.created_at, f"Artifact ingested: {latest_artifact.filename}"))
        if latest_analysis is not None:
            activity.append((latest_analysis.created_at, f"Static analysis completed for {latest_analysis.artifact_id}"))
        if latest_harness is not None:
            activity.append((latest_harness.created_at, f"Harness generated: {latest_harness.harness_type} for {latest_harness.artifact_id[:8]}"))
        if latest_campaign is not None:
            activity.append((latest_campaign.created_at, f"Fuzz campaign: {latest_campaign.status} for {latest_campaign.artifact_id[:8]}"))
        if latest_crash is not None:
            activity.append((latest_crash.created_at, f"Crash recorded: {latest_crash.crash_kind} ({latest_crash.severity_hint})"))
        if latest_report is not None:
            activity.append((latest_report.created_at, f"Report written: {latest_report.title}"))
        if latest_plan_bundle is not None:
            activity.append((latest_plan_bundle.plan.created_at, f"Agent plan created: {latest_plan_bundle.plan.status}"))
        activity.sort(key=lambda item: item[0], reverse=True)

        return WorkspaceSnapshot(
            workspace_root=settings.workspace_root,
            project_name=None if project is None else project.name,
            project_scope=None if project is None else project.authorization_scope,
            version=settings.app_version,
            workspace_ready=True,
            artifact_count=len(artifacts),
            analysis_count=_count_rows(settings, AnalysisResult),
            function_count=_count_rows(settings, Function),
            harness_count=_count_rows(settings, HarnessModel),
            campaign_count=_count_rows(settings, FuzzCampaign),
            crash_count=_count_rows(settings, Crash),
            report_count=_count_rows(settings, Report),
            agent_plan_count=_count_rows(settings, AgentPlan),
            latest_artifact=latest_artifact,
            latest_analysis=latest_analysis,
            latest_harness=latest_harness,
            latest_campaign=latest_campaign,
            latest_crash=latest_crash,
            latest_report=latest_report,
            latest_plan_bundle=latest_plan_bundle,
            recent_activity=[message for _, message in activity[:5]],
        )

    def execute(self, intent) -> CommandResult:
        name = intent.name
        if name == "help":
            return CommandResult(kind="help", title="Help", summary="Show available commands and examples.")
        if name == "status":
            return CommandResult(kind="status", title="Workspace status", details={"snapshot": self.snapshot()})
        if name == "artifacts":
            return self._list_artifacts()
        if name == "analyze_artifact":
            return self._analyze_artifact(intent.target)
        if name == "explain_artifact":
            return self._explain_artifact(intent.target)
        if name == "explain_function":
            return self._explain_function(intent.target)
        if name == "functions":
            return self._list_functions(intent.target)
        if name == "generate_harness":
            return self._generate_harness(intent.target, intent.args.get("type", "file"))
        if name == "fuzz_status":
            return self._fuzz_status(intent.target)
        if name == "crashes":
            return self._list_crashes()
        if name == "reports":
            return self._list_reports()
        if name == "agent_plan":
            return self._agent_plan(intent.target)
        if name == "ghidra_check":
            return self._ghidra_check()
        if name == "ghidra_analyze":
            return self._ghidra_analyze(intent.target)
        if name == "ghidra_functions":
            return self._ghidra_functions(intent.target)
        if name == "create_fuzz_campaign":
            return self._create_fuzz_campaign(intent.target)
        if name == "run_fuzz_campaign":
            return self._run_fuzz_campaign(intent.target)
        if name == "import_crashes":
            return self._import_crashes(intent.target)
        if name == "generate_report":
            return self._generate_report(intent.target)
        if name == "ingest_artifact":
            return self._ingest_artifact(intent.target)
        if name == "diff_list":
            return self._diff_list()
        if name == "diff_create":
            old_id = (intent.args or {}).get("old_artifact_id", "")
            new_id = (intent.args or {}).get("new_artifact_id", "")
            return self._diff_create(old_id, new_id)
        if name == "diff_run":
            return self._diff_run(intent.target)
        if name == "diff_show":
            return self._diff_show(intent.target)
        if name == "diff_explain":
            return self._diff_explain(intent.target)
        if name == "diff_functions":
            return self._diff_functions(intent.target)
        if name == "diff_report":
            return self._diff_report(intent.target)
        if name == "clear":
            return CommandResult(kind="clear", title="Clear", summary="Clear the screen.")
        if name == "exit":
            return CommandResult(kind="exit", title="Exit", summary="Exit the interactive session.")
        return CommandResult(kind="error", title="Unknown command", summary="Type /help to see supported commands.")

    def preview(self, intent) -> CommandResult:
        if intent.name == "generate_harness":
            artifact = self._resolve_artifact(intent.target)
            if artifact is None:
                return CommandResult(kind="error", title="Harness preview failed", summary=f"Artifact not found: {intent.target}", blocked=True)
            harness_type = intent.args.get("type", "file")
            return CommandResult(
                kind="preview",
                title="Approve harness generation",
                summary=f"Generate a {harness_type} harness for {artifact.filename}.",
                details={"artifact": artifact, "harness_type": harness_type},
                safety_warning="Harness generation writes files into the workspace and should be customized before any lab use.",
                next_steps=["Approve only for an authorized local or lab workflow"],
                approval_required=True,
            )
        if intent.name == "create_fuzz_campaign":
            artifact, harness = self._resolve_artifact_and_harness(intent.target)
            if artifact is None or harness is None:
                return CommandResult(kind="error", title="Campaign preview failed", summary="A target artifact and harness are required.", blocked=True)
            return CommandResult(
                kind="preview",
                title="Approve fuzz campaign creation",
                summary=f"Create an AFL++ campaign for {artifact.filename} using {harness.harness_type} harness {harness.id[:8]}.",
                details={"artifact": artifact, "harness": harness, "engine": "afl++"},
                safety_warning="Campaign creation prepares long-running local fuzzing only.",
                next_steps=["Approve only in the authorized workspace"],
                approval_required=True,
            )
        if intent.name == "run_fuzz_campaign":
            campaign = self._resolve_campaign(intent.target)
            if campaign is None:
                return CommandResult(kind="error", title="Campaign preview failed", summary=f"Campaign not found: {intent.target}", blocked=True)
            return CommandResult(
                kind="preview",
                title="Approve fuzz campaign start",
                summary=f"Start campaign {campaign.id[:8]} for artifact {campaign.artifact_id[:8]}.",
                details={"campaign": campaign, "artifact_id": campaign.artifact_id, "harness_id": campaign.harness_id},
                safety_warning="Running a fuzz campaign is long-running and writes workspace output.",
                next_steps=["Approve only after confirming the lab environment is correct"],
                approval_required=True,
            )
        if intent.name == "import_crashes":
            campaign = self._resolve_campaign(intent.target)
            if campaign is None:
                return CommandResult(kind="error", title="Crash import preview failed", summary=f"Campaign not found: {intent.target}", blocked=True)
            return CommandResult(
                kind="preview",
                title="Approve crash import",
                summary=f"Import crashes and hangs from campaign {campaign.id[:8]}.",
                details={"campaign": campaign},
                safety_warning="Crash import writes triage records into the workspace.",
                next_steps=["Approve only for an authorized local campaign"],
                approval_required=True,
            )
        if intent.name == "generate_report":
            artifact = self._resolve_artifact(intent.target)
            if artifact is None:
                return CommandResult(kind="error", title="Report preview failed", summary=f"Artifact not found: {intent.target}", blocked=True)
            return CommandResult(
                kind="preview",
                title="Approve report generation",
                summary=f"Generate an evidence-first report for {artifact.filename}.",
                details={"artifact": artifact},
                safety_warning="Report generation writes files to the workspace and may summarize sensitive evidence.",
                next_steps=["Review the output before sharing it anywhere"],
                approval_required=True,
            )
        if intent.name == "ingest_artifact":
            path = intent.target or ""
            return CommandResult(
                kind="preview",
                title="Approve artifact ingest",
                summary=f"Copy {path} into the current workspace.",
                details={"path": path},
                safety_warning="Artifact ingest copies the input into the workspace and creates local records.",
                next_steps=["Approve only for a local authorized sample"],
                approval_required=True,
            )
        if intent.name == "ghidra_analyze":
            artifact = self._resolve_artifact(intent.target)
            if artifact is None:
                return CommandResult(kind="error", title="Ghidra preview failed", summary=f"Artifact not found: {intent.target or 'latest'}", blocked=True)
            status = ghidra_check(self.settings)
            if not status.enabled:
                return CommandResult(kind="error", title="Ghidra is disabled", summary="Set CANCER_GHIDRA_ENABLED=true and configure a headless path before running analysis.", blocked=True)
            return CommandResult(
                kind="preview",
                title="Approve Ghidra analysis",
                summary=f"Run Ghidra headless analysis for {artifact.filename}.",
                details={"artifact": artifact, "ghidra_status": status},
                safety_warning="Ghidra analysis may take time and writes enrichment files into the workspace.",
                next_steps=["Approve only for an authorized local workspace"],
                approval_required=True,
            )
        return self.execute(intent)

    def _resolve_artifact(self, target: str | None) -> Artifact | None:
        target_value = (target or "latest").strip()
        if target_value == "latest":
            artifacts = list_artifacts(self.settings)
            return artifacts[0] if artifacts else None
        return get_artifact(self.settings, target_value)

    def _resolve_campaign(self, target: str | None):
        target_value = (target or "latest").strip()
        if target_value == "latest":
            campaigns = list_campaigns(self.settings).items
            return campaigns[0] if campaigns else None
        return get_campaign(self.settings, target_value)

    def _resolve_artifact_and_harness(self, target: str | None) -> tuple[Artifact | None, Harness | None]:
        artifact = self._resolve_artifact(target)
        if artifact is None:
            return None, None
        harnesses = list_harnesses(self.settings, artifact.id).items
        harness = harnesses[0] if harnesses else None
        return artifact, harness

    def _resolve_function(self, target: str | None) -> Function | None:
        target_value = (target or "latest").strip()
        if target_value == "latest":
            artifacts = list_artifacts(self.settings)
            if not artifacts:
                return None
            functions = list_functions(self.settings, artifacts[0].id).functions
            return functions[0] if functions else None

        function = get_function(self.settings, target_value)
        if function is not None:
            return function

        if len(target_value) >= 8:
            for artifact in list_artifacts(self.settings):
                result = list_functions(self.settings, artifact.id).functions
                for candidate in result:
                    if candidate.id == target_value or candidate.address == target_value or candidate.name == target_value:
                        return candidate
        return None

    def _list_artifacts(self) -> CommandResult:
        artifacts = list_artifacts(self.settings)
        return CommandResult(
            kind="artifacts",
            title="Artifacts",
            summary=f"{len(artifacts)} artifact(s) in the workspace.",
            details={"items": artifacts},
            logs=["Loaded artifact list from the current workspace."],
        )

    def _analyze_artifact(self, target: str | None) -> CommandResult:
        artifact = self._resolve_artifact(target)
        if artifact is None:
            return CommandResult(kind="error", title="Analyze failed", summary=f"Artifact not found: {target or 'latest'}", blocked=True)
        analysis = run_analysis(self.settings, artifact.id)
        return CommandResult(
            kind="analysis",
            title=f"Static analysis for {artifact.filename}",
            summary=_analysis_summary(analysis),
            details={"artifact": artifact, "analysis": analysis},
            logs=[f"Running static analysis for artifact {artifact.id[:8]}", "Static analysis complete."],
        )

    def _explain_artifact(self, target: str | None) -> CommandResult:
        artifact = self._resolve_artifact(target)
        if artifact is None:
            return CommandResult(kind="error", title="Explain failed", summary=f"Artifact not found: {target or 'latest'}", blocked=True)

        try:
            note = explain_artifact_note(self.settings, artifact.id, prompt_type="artifact")
            rendered_text = note_to_read(note)["rendered_text"]
        except (RuntimeError, LLMProviderError, ValueError):
            analysis = run_analysis(self.settings, artifact.id)
            return _fallback_explanation(artifact, analysis)

        analysis = get_analysis(self.settings, artifact.id)
        return CommandResult(
            kind="explanation",
            title=f"Evidence-first explanation for {artifact.filename}",
            summary=rendered_text,
            details={"artifact": artifact, "analysis": analysis, "note_text": rendered_text},
            logs=["LLM explanation completed."],
        )

    def _list_functions(self, target: str | None) -> CommandResult:
        artifact = self._resolve_artifact(target)
        if artifact is None:
            return CommandResult(kind="error", title="Functions failed", summary=f"Artifact not found: {target or 'latest'}", blocked=True)
        result = list_functions(self.settings, artifact.id, sort_by="risk_desc")
        return CommandResult(
            kind="functions",
            title=f"High-risk functions in {artifact.filename}",
            summary=f"{len(result.functions)} function(s) extracted.",
            details={"artifact": artifact, "result": result},
            logs=["Loaded function candidates and sorted by risk."],
        )

    def _generate_harness(self, target: str | None, harness_type: str) -> CommandResult:
        artifact = self._resolve_artifact(target)
        if artifact is None:
            return CommandResult(kind="error", title="Harness generation failed", summary=f"Artifact not found: {target or 'latest'}", blocked=True)
        result = generate_harness(self.settings, artifact.id, harness_type)
        return CommandResult(
            kind="harness",
            title=f"Harness generated for {artifact.filename}",
            summary=f"{result.harness.harness_type} harness written to {result.harness.path}",
            details={"artifact": artifact, "harness": result.harness, "warnings": result.warnings},
            logs=[f"Generated {result.harness.harness_type} harness {result.harness.id[:8]}."],
        )

    def _fuzz_status(self, target: str | None) -> CommandResult:
        campaign = self._resolve_campaign(target)
        if campaign is None:
            return CommandResult(kind="error", title="Fuzz status failed", summary=f"Campaign not found: {target or 'latest'}", blocked=True)
        return CommandResult(
            kind="fuzz_status",
            title=f"Campaign {campaign.id[:8]}",
            summary=f"{campaign.status} · {campaign.engine}",
            details={"campaign": campaign, "campaign_read": campaign_to_read(self.settings, campaign)},
        )

    def _list_crashes(self) -> CommandResult:
        result = list_crashes(self.settings)
        return CommandResult(kind="crashes", title="Crashes", summary=f"{len(result.items)} crash candidate(s).", details={"result": result})

    def _list_reports(self) -> CommandResult:
        result = list_reports(self.settings)
        return CommandResult(kind="reports", title="Reports", summary=f"{len(result.items)} report(s).", details={"result": result})

    def _ghidra_check(self) -> CommandResult:
        status = ghidra_check(self.settings)
        return CommandResult(
            kind="info",
            title="Ghidra configuration",
            summary=f"Enabled={status.enabled} Configured={status.configured} Available={status.available}",
            details={"status": status},
            logs=list(status.warnings),
        )

    def _ghidra_analyze(self, target: str | None) -> CommandResult:
        artifact = self._resolve_artifact(target)
        if artifact is None:
            return CommandResult(kind="error", title="Ghidra analysis failed", summary=f"Artifact not found: {target or 'latest'}", blocked=True)
        runner = GhidraHeadlessRunner()
        result = runner.analyze(self.settings, artifact.id)
        return CommandResult(
            kind="info",
            title=f"Ghidra analysis for {artifact.filename}",
            summary=f"OK={result.ok} · Log: {result.log_path}",
            details={"artifact": artifact, "result": result},
            logs=result.warnings,
        )

    def _ghidra_functions(self, target: str | None) -> CommandResult:
        artifact = self._resolve_artifact(target)
        if artifact is None:
            return CommandResult(kind="error", title="Ghidra functions failed", summary=f"Artifact not found: {target or 'latest'}", blocked=True)
        result = list_functions(self.settings, artifact.id)
        return CommandResult(
            kind="functions",
            title=f"Ghidra-enriched functions for {artifact.filename}",
            summary=f"{len(result.functions)} function(s) loaded.",
            details={"artifact": artifact, "result": result},
            logs=["Loaded Ghidra-enriched function data when available."],
        )

    def _explain_function(self, target: str | None) -> CommandResult:
        function = self._resolve_function(target)
        if function is None:
            return CommandResult(kind="error", title="Function explanation failed", summary=f"Function not found: {target or 'latest'}", blocked=True)
        decompiled = read_decompiled_function(self.settings, function.id)
        try:
            artifact = get_artifact(self.settings, function.artifact_id)
            if artifact is None:
                raise LookupError(f"Artifact not found: {function.artifact_id}")
            analysis = get_analysis(self.settings, function.artifact_id)
            note = explain_function_note(self.settings, function.id, prompt_type="function")
            rendered_text = note_to_read(note)["rendered_text"]
            return CommandResult(
                kind="explanation",
                title=f"Evidence-first explanation for {function.name}",
                summary=rendered_text,
                details={"artifact": artifact, "analysis": analysis, "function": function, "decompiled": decompiled, "note_text": rendered_text},
                logs=["LLM function explanation completed."],
            )
        except (RuntimeError, LLMProviderError, ValueError, LookupError):
            return _fallback_function_explanation(function, decompiled)

    def _agent_plan(self, target: str | None) -> CommandResult:
        artifact = self._resolve_artifact(target)
        if artifact is None:
            return CommandResult(kind="error", title="Agent plan failed", summary=f"Artifact not found: {target or 'latest'}", blocked=True)
        bundle = create_agent_plan(self.settings, artifact.id)
        plan = plan_bundle_to_read(bundle)
        return CommandResult(
            kind="agent_plan",
            title=f"Agent plan for {artifact.filename}",
            summary=plan.summary,
            details={"artifact": artifact, "bundle": bundle, "plan": plan},
            logs=["Created a transparent agent plan with approval gates."],
        )

    def _create_fuzz_campaign(self, target: str | None) -> CommandResult:
        artifact, harness = self._resolve_artifact_and_harness(target)
        if artifact is None or harness is None:
            return CommandResult(kind="error", title="Campaign creation failed", summary="A target artifact and harness are required.", blocked=True)
        campaign = create_campaign(self.settings, artifact.id, harness.id, engine="afl++")
        return CommandResult(
            kind="fuzz_status",
            title=f"Campaign created for {artifact.filename}",
            summary=f"Campaign {campaign.id} created with {campaign.engine}.",
            details={"campaign": campaign, "artifact": artifact, "harness": harness},
            logs=["Created a fuzz campaign in the workspace."],
        )

    def _run_fuzz_campaign(self, target: str | None) -> CommandResult:
        campaign = self._resolve_campaign(target)
        if campaign is None:
            return CommandResult(kind="error", title="Campaign run failed", summary=f"Campaign not found: {target or 'latest'}", blocked=True)
        running = run_campaign(self.settings, campaign.id, confirm=True)
        return CommandResult(
            kind="fuzz_status",
            title=f"Campaign running: {running.id}",
            summary=f"PID {running.pid} · {running.status}",
            details={"campaign": running, "campaign_read": campaign_to_read(self.settings, running)},
            logs=["Started the local fuzz campaign after explicit approval."],
        )

    def _import_crashes(self, target: str | None) -> CommandResult:
        campaign = self._resolve_campaign(target)
        if campaign is None:
            return CommandResult(kind="error", title="Crash import failed", summary=f"Campaign not found: {target or 'latest'}", blocked=True)
        result = import_crashes(self.settings, campaign.id)
        return CommandResult(
            kind="crashes",
            title=f"Imported crashes from {campaign.id[:8]}",
            summary=f"Imported {result.imported_count} crash record(s).",
            details={"result": result},
            logs=["Imported crash and hang candidates into the workspace."],
        )

    def _generate_report(self, target: str | None) -> CommandResult:
        artifact = self._resolve_artifact(target)
        if artifact is None:
            return CommandResult(kind="error", title="Report generation failed", summary=f"Artifact not found: {target or 'latest'}", blocked=True)
        report = generate_report(self.settings, artifact_id=artifact.id)
        return CommandResult(
            kind="reports",
            title=f"Report generated for {artifact.filename}",
            summary=f"{report.title} · {report.format} · {report.path}",
            details={"report": report, "artifact": artifact},
            logs=["Generated a local evidence report."],
        )

    def _ingest_artifact(self, target: str | None) -> CommandResult:
        path = target or ""
        if not path:
            return CommandResult(kind="error", title="Ingest failed", summary="A file path is required.", blocked=True)
        artifact = ingest_artifact(self.settings, path)
        return CommandResult(
            kind="artifacts",
            title=f"Ingested {artifact.filename}",
            summary=f"Artifact {artifact.id} stored in the workspace.",
            details={"artifact": artifact},
            logs=["Copied the input into the workspace artifact store."],
        )

    # ------------------------------------------------------------------
    # Diff helpers
    # ------------------------------------------------------------------

    def _diff_list(self) -> CommandResult:
        from cancer.core.diff import list_diffs

        diffs = list_diffs(self.settings)
        if not diffs:
            return CommandResult(kind="diff", title="Patch diffs", summary="No diffs found.")
        rows = [
            f"{d.id}  status={d.status}  changed={d.changed_function_count}  risk_delta={d.risk_delta:+d}"
            for d in diffs
        ]
        return CommandResult(kind="diff", title=f"Patch diffs ({len(diffs)})", summary="\n".join(rows), details={"diffs": diffs})

    def _diff_create(self, old_artifact_id: str, new_artifact_id: str) -> CommandResult:
        from cancer.core.diff import create_diff

        if not old_artifact_id or not new_artifact_id:
            return CommandResult(kind="error", title="Diff create failed", summary="Both old_artifact_id and new_artifact_id are required.", blocked=True)
        try:
            diff = create_diff(self.settings, old_artifact_id, new_artifact_id)
        except LookupError as exc:
            return CommandResult(kind="error", title="Diff create failed", summary=str(exc), blocked=True)
        return CommandResult(
            kind="diff",
            title=f"Diff created: {diff.id}",
            summary=f"Status: {diff.status}. Run `/diff run {diff.id}` to execute.",
            details={"diff": diff},
        )

    def _diff_run(self, diff_id: str | None) -> CommandResult:
        from cancer.core.diff import run_diff

        if not diff_id:
            return CommandResult(kind="error", title="Diff run failed", summary="A diff ID is required.", blocked=True)
        try:
            diff = run_diff(self.settings, diff_id)
        except (LookupError, ValueError, RuntimeError) as exc:
            return CommandResult(kind="error", title="Diff run failed", summary=str(exc), blocked=True)
        return CommandResult(
            kind="diff",
            title=f"Diff completed: {diff.id}",
            summary=(
                f"Changed: {diff.changed_function_count}  Added: {diff.added_function_count}  "
                f"Removed: {diff.removed_function_count}  Risk delta: {diff.risk_delta:+d}"
            ),
            details={"diff": diff},
            next_steps=["Run `/diff explain <id>` for LLM analysis.", "Run `/diff report <id>` to generate a report."],
        )

    def _diff_show(self, diff_id: str | None) -> CommandResult:
        from cancer.core.diff import get_diff

        if not diff_id:
            return CommandResult(kind="error", title="Diff show failed", summary="A diff ID is required.", blocked=True)
        diff = get_diff(self.settings, diff_id)
        if diff is None:
            return CommandResult(kind="error", title="Diff not found", summary=f"No diff with ID: {diff_id}", blocked=True)
        candidates = [c.get("name", "?") for c in (diff.root_cause_candidates or [])[:3]]
        return CommandResult(
            kind="diff",
            title=f"Diff {diff.id}",
            summary=f"Status: {diff.status}  Risk delta: {diff.risk_delta:+d}",
            details={"diff": diff},
            evidence=([f"Root-cause candidates (hypothesis): {', '.join(candidates)}"] if candidates else []),
            next_steps=(["Run `/diff explain <id>` for LLM analysis."] if diff.status == "completed" else ["Run `/diff run <id>` to execute the analysis."]),
        )

    def _diff_explain(self, diff_id: str | None) -> CommandResult:
        from cancer.llm.explain import explain_diff

        if not diff_id:
            return CommandResult(kind="error", title="Diff explain failed", summary="A diff ID is required.", blocked=True)
        try:
            note = explain_diff(self.settings, diff_id)
        except (LookupError, ValueError) as exc:
            return CommandResult(kind="error", title="Diff explain failed", summary=str(exc), blocked=True)
        return CommandResult(
            kind="explanation",
            title=f"Patch diff explanation [{note.confidence} confidence]",
            summary=note.hypothesis,
            evidence=note.evidence or [],
            next_steps=note.safe_next_steps or [],
            safety_warning="Hypothesis only — requires manual validation. Does not confirm exploitability.",
        )

    def _diff_functions(self, diff_id: str | None) -> CommandResult:
        from cancer.core.diff import get_diff_functions

        if not diff_id:
            return CommandResult(kind="error", title="Diff functions failed", summary="A diff ID is required.", blocked=True)
        try:
            funcs = get_diff_functions(self.settings, diff_id)
        except LookupError as exc:
            return CommandResult(kind="error", title="Diff functions failed", summary=str(exc), blocked=True)
        if not funcs:
            return CommandResult(kind="diff", title="Changed functions", summary="No changed functions.")
        rows = [
            f"[{fn.get('change_type', '?')}] {fn.get('old_name', '?')} -> {fn.get('new_name', '?')}"
            f"  sim={fn.get('similarity_score', 0):.2f}  risk={fn.get('old_risk_score', 0)}->{fn.get('new_risk_score', 0)}"
            for fn in funcs[:20]
        ]
        return CommandResult(kind="diff", title=f"Changed functions ({len(funcs)})", summary="\n".join(rows), details={"functions": funcs})

    def _diff_report(self, diff_id: str | None) -> CommandResult:
        if not diff_id:
            return CommandResult(kind="error", title="Diff report failed", summary="A diff ID is required.", blocked=True)
        try:
            report = generate_report(self.settings, diff_id=diff_id)
        except (LookupError, ValueError) as exc:
            return CommandResult(kind="error", title="Diff report failed", summary=str(exc), blocked=True)
        return CommandResult(
            kind="reports",
            title=f"Diff report generated: {report.id}",
            summary=f"{report.title}  path={report.path}",
            details={"report": report},
        )