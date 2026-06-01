from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Literal

from sqlmodel import select

from cancer.core.analysis import get_analysis, run_analysis
from cancer.core.artifacts import get_artifact
from cancer.core.crashes import crash_to_read, list_crashes
from cancer.core.database import session_for
from cancer.core.fuzzing import create_campaign, list_campaigns, run_campaign
from cancer.core.functions import list_functions
from cancer.core.harnesses import generate_harness
from cancer.core.logging import get_logger
from cancer.core.models import AgentPlan, AgentStep, utc_now
from cancer.core.reports import generate_report
from cancer.core.schemas import AgentPlanListItemRead, AgentPlanRead, AgentStepRead
from cancer.core.config import Settings
from cancer.llm.formatting import render_explanation
from cancer.llm.schemas import LLMExplanationPayload

logger = get_logger(__name__)

AgentPlanState = Literal["created", "running", "waiting_approval", "completed", "failed", "blocked"]
AgentStepState = Literal["pending", "running", "completed", "failed", "skipped", "waiting_approval", "blocked"]


@dataclass(frozen=True)
class AgentTool:
    name: str
    description: str
    requires_approval: bool
    executor: Callable[[Settings, AgentPlan, AgentStep, dict[str, Any]], dict[str, Any]]


@dataclass(frozen=True)
class AgentPlanBundle:
    plan: AgentPlan
    steps: list[AgentStep]


def _json_value(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, list):
        return [_json_value(item) for item in value]
    if isinstance(value, dict):
        return {key: _json_value(item) for key, item in value.items()}
    return value


def _append_step_log(step: AgentStep, message: str) -> None:
    step.log_entries = [*step.log_entries, message]
    step.updated_at = utc_now()


def _touch_step(step: AgentStep) -> None:
    step.updated_at = utc_now()


def _touch_plan(plan: AgentPlan) -> None:
    plan.updated_at = utc_now()


def _plan_status_from_steps(steps: list[AgentStep], current_status: str) -> str:
    statuses = {step.status for step in steps}
    if "failed" in statuses:
        return "failed"
    if "blocked" in statuses:
        return "blocked"
    if "waiting_approval" in statuses:
        return "waiting_approval"
    if all(step.status in {"completed", "skipped"} for step in steps):
        return "completed"
    return current_status


def _latest_completed_step(steps: list[AgentStep], tool_name: str) -> AgentStep | None:
    for step in reversed(steps):
        if step.tool_name == tool_name and step.status == "completed":
            return step
    return None


def _latest_output(steps: list[AgentStep], tool_name: str) -> dict[str, Any]:
    completed = _latest_completed_step(steps, tool_name)
    if completed is None:
        return {}
    return completed.output


def _find_latest_campaign(settings: Settings, artifact_id: str, steps: list[AgentStep]) -> dict[str, Any]:
    for key in ("run_fuzz_campaign", "create_fuzz_campaign"):
        output = _latest_output(steps, key)
        campaign = output.get("campaign")
        if isinstance(campaign, dict) and campaign.get("id"):
            return campaign

    campaigns = list_campaigns(settings, artifact_id=artifact_id)
    if not campaigns.items:
        return {}
    return _json_value(campaigns.items[0])


def _build_explanation(
    hypothesis: str,
    evidence: list[str],
    missing_evidence: list[str],
    confidence: str,
    safe_next_steps: list[str],
) -> str:
    payload = LLMExplanationPayload(
        hypothesis=hypothesis,
        evidence=evidence,
        missing_evidence=missing_evidence,
        confidence=confidence,  # type: ignore[arg-type]
        safe_next_steps=safe_next_steps,
    )
    return render_explanation(payload)


def _build_plan_summary(plan: AgentPlan, steps: list[AgentStep]) -> str:
    artifact = plan.output.get("artifact", {}) if hasattr(plan, "output") else {}
    analysis = _latest_output(steps, "run_static_analysis") or _latest_output(steps, "extract_signals")
    functions = _latest_output(steps, "list_functions")
    harness = _latest_output(steps, "generate_harness")
    campaign = _latest_output(steps, "create_fuzz_campaign") or _latest_output(steps, "run_fuzz_campaign")
    crashes = _latest_output(steps, "list_crashes")
    report = _latest_output(steps, "generate_report")

    evidence: list[str] = []
    artifact_name = plan.objective or plan.artifact_id
    if isinstance(artifact, dict) and artifact.get("filename"):
        artifact_name = str(artifact["filename"])
        evidence.append(f"Artifact: {artifact_name}")
    evidence.append(f"Plan objective: {plan.objective or 'evidence-first review'}")

    suspicious_apis = []
    interesting_strings = []
    if isinstance(analysis, dict):
        suspicious_apis = [str(item) for item in analysis.get("suspicious_apis", [])][:8]
        interesting_strings = [str(item) for item in analysis.get("interesting_strings", [])][:8]
    if suspicious_apis:
        evidence.append("Suspicious APIs: " + ", ".join(suspicious_apis[:4]))
    if interesting_strings:
        evidence.append("Interesting strings: " + ", ".join(interesting_strings[:4]))

    function_items = []
    if isinstance(functions, dict):
        function_items = [item for item in functions.get("functions", []) if isinstance(item, dict)]
    if function_items:
        top_function = function_items[0]
        evidence.append(
            "Top function candidate: "
            + str(top_function.get("name", top_function.get("id", "unknown")))
            + f" (risk {top_function.get('risk_score', '?')})"
        )

    if isinstance(harness, dict) and harness.get("harness"):
        harness_info = harness["harness"]
        evidence.append(f"Harness candidate: {harness_info.get('harness_type', 'unknown')}")

    if isinstance(campaign, dict) and campaign.get("campaign"):
        campaign_info = campaign["campaign"]
        evidence.append(f"Campaign status: {campaign_info.get('status', 'unknown')}")

    crash_items = []
    if isinstance(crashes, dict):
        crash_items = [item for item in crashes.get("crashes", []) if isinstance(item, dict)]
    if crash_items:
        evidence.append(f"Crashes observed: {len(crash_items)}")

    if isinstance(report, dict) and report.get("report"):
        report_info = report["report"]
        evidence.append(f"Report generated: {report_info.get('title', 'report')}")

    missing_evidence = [
        "No confirmed exploitability in an isolated lab workflow yet",
        "No debugger-backed repro has been captured for the current plan",
    ]
    if not crash_items:
        missing_evidence.append("No crash evidence collected yet")

    confidence = "medium" if evidence else "low"
    next_steps = [
        "Review the evidence trail and keep changes confined to the authorized workspace",
    ]
    if any(step.status == "waiting_approval" for step in steps):
        next_steps.append("Approve the next gated step only if the isolated lab workflow is authorized")
    elif any(step.requires_approval for step in steps if step.status in {"pending", "completed"}):
        next_steps.append("Continue by approving the next approval-gated step when appropriate")
    else:
        next_steps.append("Use the generated report and preserve the evidence trail for follow-up")

    hypothesis = (
        f"The plan suggests {artifact_name} is a defensive research candidate that warrants further local review, "
        "with static evidence prioritized ahead of any long-running fuzzing work."
    )
    return _build_explanation(hypothesis, evidence, missing_evidence, confidence, next_steps)


def _build_default_steps(artifact_id: str) -> list[AgentStep]:
    step_specs = [
        ("profile_artifact", "Profile the artifact and record workspace metadata.", False),
        ("run_static_analysis", "Run static analysis and cache the results.", False),
        ("extract_signals", "Extract suspicious APIs and interesting strings from analysis.", False),
        ("explain_artifact", "Render an evidence-first artifact explanation.", False),
        ("list_functions", "List high-risk functions from the artifact.", False),
        ("explain_top_functions", "Explain the top-risk functions in evidence-first form.", False),
        ("suggest_harness_type", "Suggest a safe harness type from the static evidence.", False),
        ("generate_harness", "Generate a harness for the artifact.", True),
        ("create_fuzz_campaign", "Create an AFL++ fuzz campaign.", True),
        ("run_fuzz_campaign", "Start the fuzz campaign in the lab.", True),
        ("list_crashes", "List any crashes discovered by the campaign.", False),
        ("explain_crashes", "Summarize any crashes that were found.", False),
        ("generate_report", "Generate a Markdown report from the gathered evidence.", True),
    ]

    steps: list[AgentStep] = []
    for order, (tool_name, description, requires_approval) in enumerate(step_specs, start=1):
        step = AgentStep(
            plan_id="",
            order=order,
            tool_name=tool_name,
            description=description,
            status="pending",
            requires_approval=requires_approval,
            approval_state="not_requested",
            input={"artifact_id": artifact_id},
        )
        steps.append(step)
    return steps


def _tool_profile_artifact(settings: Settings, plan: AgentPlan, step: AgentStep, context: dict[str, Any]) -> dict[str, Any]:
    artifact = get_artifact(settings, plan.artifact_id)
    if artifact is None:
        raise LookupError(f"Artifact not found: {plan.artifact_id}")
    try:
        analysis = get_analysis(settings, plan.artifact_id)
        analysis_data = _json_value(analysis)
        context["analysis"] = analysis_data
    except LookupError:
        analysis_data = None
    artifact_data = _json_value(artifact)
    context["artifact"] = artifact_data
    return {"artifact": artifact_data, "analysis_present": analysis_data is not None}


def _tool_run_static_analysis(settings: Settings, plan: AgentPlan, step: AgentStep, context: dict[str, Any]) -> dict[str, Any]:
    result = run_analysis(settings, plan.artifact_id)
    analysis_data = _json_value(result)
    context["analysis"] = analysis_data
    return {"analysis": analysis_data}


def _tool_extract_signals(settings: Settings, plan: AgentPlan, step: AgentStep, context: dict[str, Any]) -> dict[str, Any]:
    analysis = context.get("analysis")
    if not isinstance(analysis, dict):
        analysis = _json_value(get_analysis(settings, plan.artifact_id))
        context["analysis"] = analysis
    return {
        "suspicious_apis": list(analysis.get("suspicious_apis", [])),
        "interesting_strings": list(analysis.get("interesting_strings", [])),
        "warnings": list(analysis.get("warnings", [])),
    }


def _tool_explain_artifact(settings: Settings, plan: AgentPlan, step: AgentStep, context: dict[str, Any]) -> dict[str, Any]:
    artifact = context.get("artifact") or _json_value(get_artifact(settings, plan.artifact_id))
    analysis = context.get("analysis")
    if not isinstance(analysis, dict):
        analysis = _json_value(get_analysis(settings, plan.artifact_id))
        context["analysis"] = analysis

    evidence = [f"Artifact: {artifact.get('filename', plan.artifact_id)}"]
    evidence.extend(f"Suspicious API: {item}" for item in list(analysis.get("suspicious_apis", []))[:5])
    evidence.extend(f"Interesting string: {item}" for item in list(analysis.get("interesting_strings", []))[:5])
    missing = ["No dynamic validation has been run yet"]
    confidence = "medium" if analysis.get("suspicious_apis") else "low"
    rendered_text = _build_explanation(
        f"Static evidence suggests {artifact.get('filename', plan.artifact_id)} should be reviewed in an isolated lab workflow.",
        evidence,
        missing,
        confidence,
        ["Review the analysis findings", "Approve the next gated step only in the authorized workspace"],
    )
    return {"rendered_text": rendered_text, "evidence": evidence, "missing_evidence": missing, "confidence": confidence}


def _tool_list_functions(settings: Settings, plan: AgentPlan, step: AgentStep, context: dict[str, Any]) -> dict[str, Any]:
    result = list_functions(settings, plan.artifact_id, sort_by="risk_desc")
    data = {
        "artifact_id": result.artifact_id,
        "functions": [_json_value(function) for function in result.functions[:20]],
        "warnings": list(result.warnings),
    }
    context["functions"] = data
    return data


def _tool_explain_top_functions(settings: Settings, plan: AgentPlan, step: AgentStep, context: dict[str, Any]) -> dict[str, Any]:
    functions = context.get("functions")
    if not isinstance(functions, dict):
        functions = _tool_list_functions(settings, plan, step, context)
    items = [item for item in functions.get("functions", []) if isinstance(item, dict)][:3]
    notes: list[dict[str, Any]] = []
    for index, function in enumerate(items, start=1):
        name = str(function.get("name", function.get("id", f"function_{index}")))
        evidence = [
            f"Function: {name}",
            f"Risk score: {function.get('risk_score', 'unknown')}",
        ]
        evidence.extend(f"Suspicious indicator: {item}" for item in list(function.get("suspicious_indicators", []))[:3])
        evidence.extend(f"Referenced string: {item}" for item in list(function.get("referenced_strings", []))[:3])
        notes.append(
            {
                "function_id": function.get("id"),
                "function_name": name,
                "rendered_text": _build_explanation(
                    f"{name} is one of the higher-risk functions observed in the artifact and merits follow-up only within the authorized workspace.",
                    evidence,
                    ["No dynamic validation has been run against this function"],
                    "low" if int(function.get("risk_score", 0) or 0) < 60 else "medium",
                    ["Review the function context", "Keep any testing evidence-first and scoped"],
                ),
            }
        )
    return {"items": notes}


def _tool_suggest_harness_type(settings: Settings, plan: AgentPlan, step: AgentStep, context: dict[str, Any]) -> dict[str, Any]:
    analysis = context.get("analysis")
    if not isinstance(analysis, dict):
        analysis = _json_value(get_analysis(settings, plan.artifact_id))
        context["analysis"] = analysis

    suspicious = " ".join(str(item).lower() for item in analysis.get("suspicious_apis", []))
    strings = " ".join(str(item).lower() for item in analysis.get("interesting_strings", []))
    joined = f"{suspicious} {strings}"

    if any(token in joined for token in ("socket", "recv", "send", "http", "tcp", "udp", "network")):
        suggested = "stdin"
        rationale = "The evidence suggests a text or protocol parser that can be exercised safely through stdin before any long-running fuzzing."
    elif any(token in joined for token in ("file", "path", "open", "read", "fopen", "ifstream")):
        suggested = "file"
        rationale = "The evidence suggests a file-oriented input path, so a file harness is the most direct safe starting point."
    else:
        suggested = "afl"
        rationale = "The available evidence does not strongly indicate a file or stdin parser, so an AFL-oriented harness is the conservative default."

    context["suggested_harness_type"] = suggested
    return {"suggested_harness_type": suggested, "rationale": rationale}


def _tool_generate_harness(settings: Settings, plan: AgentPlan, step: AgentStep, context: dict[str, Any]) -> dict[str, Any]:
    harness_type = context.get("suggested_harness_type")
    if not isinstance(harness_type, str):
        harness_type = _tool_suggest_harness_type(settings, plan, step, context)["suggested_harness_type"]
    result = generate_harness(settings, plan.artifact_id, harness_type)
    harness_data = _json_value(result.harness)
    context["harness"] = harness_data
    return {"harness": harness_data, "warnings": list(result.warnings)}


def _tool_create_fuzz_campaign(settings: Settings, plan: AgentPlan, step: AgentStep, context: dict[str, Any]) -> dict[str, Any]:
    harness = context.get("harness")
    if not isinstance(harness, dict) or not harness.get("id"):
        raise ValueError("A generated harness is required before creating a fuzz campaign.")
    campaign = create_campaign(settings, plan.artifact_id, str(harness["id"]), engine="afl++", timeout_seconds=3600)
    campaign_data = _json_value(campaign)
    context["campaign"] = campaign_data
    return {"campaign": campaign_data}


def _tool_run_fuzz_campaign(settings: Settings, plan: AgentPlan, step: AgentStep, context: dict[str, Any]) -> dict[str, Any]:
    campaign = context.get("campaign")
    if not isinstance(campaign, dict) or not campaign.get("id"):
        raise ValueError("A fuzz campaign must exist before it can be started.")
    started = run_campaign(settings, str(campaign["id"]), confirm=True)
    campaign_data = _json_value(started)
    context["campaign"] = campaign_data
    return {"campaign": campaign_data}


def _tool_list_crashes(settings: Settings, plan: AgentPlan, step: AgentStep, context: dict[str, Any]) -> dict[str, Any]:
    campaign = context.get("campaign")
    campaign_id = None
    if isinstance(campaign, dict):
        campaign_id = campaign.get("id")
    if not campaign_id:
        latest = list_campaigns(settings, artifact_id=plan.artifact_id)
        if latest.items:
            campaign_id = latest.items[0].id

    if not campaign_id:
        return {"campaign": None, "crashes": [], "warnings": ["No fuzz campaign is available yet."]}

    result = list_crashes(settings, campaign_id=str(campaign_id))
    crash_items = [_json_value(crash) for crash in result.items]
    data = {"campaign": {"id": campaign_id}, "crashes": crash_items, "warnings": list(result.warnings)}
    context["crashes"] = data
    return data


def _tool_explain_crashes(settings: Settings, plan: AgentPlan, step: AgentStep, context: dict[str, Any]) -> dict[str, Any]:
    crashes = context.get("crashes")
    if not isinstance(crashes, dict):
        crashes = _tool_list_crashes(settings, plan, step, context)
    items = [item for item in crashes.get("crashes", []) if isinstance(item, dict)][:3]
    notes: list[dict[str, Any]] = []
    for crash in items:
        crash_id = str(crash.get("id", "unknown"))
        evidence = [
            f"Crash ID: {crash_id}",
            f"Signal: {crash.get('signal', 'unknown')}",
            f"Classification: {crash.get('classification', 'unknown')}",
        ]
        if crash.get("stack_trace"):
            evidence.append("Stack trace captured in workspace crash records")
        notes.append(
            {
                "crash_id": crash_id,
                "rendered_text": _build_explanation(
                    "The crash evidence suggests a runtime failure that should be kept within the authorized lab workflow for follow-up.",
                    evidence,
                    ["No patched-build validation has been captured"],
                    "medium",
                    ["Review the stack trace", "Keep any reproduction steps local and authorized"],
                ),
            }
        )
    return {"items": notes, "warnings": list(crashes.get("warnings", []))}


def _tool_generate_report(settings: Settings, plan: AgentPlan, step: AgentStep, context: dict[str, Any]) -> dict[str, Any]:
    crashes = context.get("crashes")
    crash_id = None
    if isinstance(crashes, dict):
        crash_items = [item for item in crashes.get("crashes", []) if isinstance(item, dict)]
        if crash_items:
            crash_id = crash_items[0].get("id")
    report = generate_report(
        settings,
        artifact_id=plan.artifact_id if crash_id is None else None,
        crash_id=str(crash_id) if crash_id else None,
    )
    report_data = _json_value(report)
    context["report"] = report_data
    return {"report": report_data}


AGENT_TOOL_REGISTRY: dict[str, AgentTool] = {
    "profile_artifact": AgentTool("profile_artifact", "Profile the artifact and workspace metadata.", False, _tool_profile_artifact),
    "run_static_analysis": AgentTool("run_static_analysis", "Run static analysis for the artifact.", False, _tool_run_static_analysis),
    "extract_signals": AgentTool("extract_signals", "Extract suspicious APIs and interesting strings.", False, _tool_extract_signals),
    "explain_artifact": AgentTool("explain_artifact", "Render an evidence-first artifact explanation.", False, _tool_explain_artifact),
    "list_functions": AgentTool("list_functions", "List high-risk functions.", False, _tool_list_functions),
    "explain_top_functions": AgentTool("explain_top_functions", "Explain the top-risk functions.", False, _tool_explain_top_functions),
    "suggest_harness_type": AgentTool("suggest_harness_type", "Suggest a safe harness type.", False, _tool_suggest_harness_type),
    "generate_harness": AgentTool("generate_harness", "Generate a harness for the artifact.", True, _tool_generate_harness),
    "create_fuzz_campaign": AgentTool("create_fuzz_campaign", "Create an AFL++ fuzz campaign.", True, _tool_create_fuzz_campaign),
    "run_fuzz_campaign": AgentTool("run_fuzz_campaign", "Start the fuzz campaign.", True, _tool_run_fuzz_campaign),
    "list_crashes": AgentTool("list_crashes", "List crashes found by the campaign.", False, _tool_list_crashes),
    "explain_crashes": AgentTool("explain_crashes", "Summarize crash evidence.", False, _tool_explain_crashes),
    "generate_report": AgentTool("generate_report", "Generate a Markdown report.", True, _tool_generate_report),
}


def _build_plan_bundle(session, plan: AgentPlan) -> AgentPlanBundle:
    statement = select(AgentStep).where(AgentStep.plan_id == plan.id).order_by(AgentStep.order.asc())
    steps = list(session.exec(statement).all())
    return AgentPlanBundle(plan=plan, steps=steps)


def _count_steps(steps: list[AgentStep]) -> tuple[int, int, int, int]:
    completed = sum(1 for step in steps if step.status == "completed")
    waiting = sum(1 for step in steps if step.status == "waiting_approval")
    blocked = sum(1 for step in steps if step.status == "blocked")
    return len(steps), completed, waiting, blocked


def _plan_bundle_to_read(bundle: AgentPlanBundle) -> AgentPlanRead:
    total, completed, waiting, blocked = _count_steps(bundle.steps)
    return AgentPlanRead(
        id=bundle.plan.id,
        artifact_id=bundle.plan.artifact_id,
        status=bundle.plan.status,  # type: ignore[arg-type]
        objective=bundle.plan.objective,
        summary=bundle.plan.summary,
        created_at=bundle.plan.created_at,
        updated_at=bundle.plan.updated_at,
        step_count=total,
        completed_step_count=completed,
        waiting_step_count=waiting,
        blocked_step_count=blocked,
        steps=[_step_to_read(step) for step in bundle.steps],
    )


def _plan_to_list_item(bundle: AgentPlanBundle) -> AgentPlanListItemRead:
    total, completed, waiting, blocked = _count_steps(bundle.steps)
    return AgentPlanListItemRead(
        id=bundle.plan.id,
        artifact_id=bundle.plan.artifact_id,
        status=bundle.plan.status,  # type: ignore[arg-type]
        objective=bundle.plan.objective,
        summary=bundle.plan.summary,
        created_at=bundle.plan.created_at,
        updated_at=bundle.plan.updated_at,
        step_count=total,
        completed_step_count=completed,
        waiting_step_count=waiting,
        blocked_step_count=blocked,
    )


def _step_to_read(step: AgentStep) -> AgentStepRead:
    return AgentStepRead(
        id=step.id,
        plan_id=step.plan_id,
        order=step.order,
        tool_name=step.tool_name,
        description=step.description,
        status=step.status,  # type: ignore[arg-type]
        requires_approval=step.requires_approval,
        approval_state=step.approval_state,  # type: ignore[arg-type]
        input=step.input,
        output=step.output,
        error=step.error,
        log_entries=step.log_entries,
        created_at=step.created_at,
        updated_at=step.updated_at,
    )


def create_agent_plan(settings: Settings, artifact_id: str, objective: str | None = None) -> AgentPlanBundle:
    artifact = get_artifact(settings, artifact_id)
    if artifact is None:
        raise LookupError(f"Artifact not found: {artifact_id}")

    plan = AgentPlan(
        artifact_id=artifact.id,
        status="created",
        objective=objective or "Understand the artifact and suggest safe next research steps.",
        summary="Plan created and awaiting execution.",
    )
    steps = _build_default_steps(artifact.id)
    for step in steps:
        step.plan_id = plan.id

    with session_for(settings) as session:
        session.add(plan)
        session.add_all(steps)
        session.commit()
        session.refresh(plan)
        for step in steps:
            session.refresh(step)

    logger.info("agent.plan.create plan_id=%s artifact_id=%s steps=%s", plan.id, plan.artifact_id, len(steps))

    return AgentPlanBundle(plan=plan, steps=steps)


def list_agent_plans(settings: Settings) -> list[AgentPlanBundle]:
    with session_for(settings) as session:
        statement = select(AgentPlan).order_by(AgentPlan.created_at.desc())
        plans = list(session.exec(statement).all())
        return [_build_plan_bundle(session, plan) for plan in plans]


def get_agent_plan(settings: Settings, plan_id: str) -> AgentPlanBundle:
    with session_for(settings) as session:
        statement = select(AgentPlan).where(AgentPlan.id == plan_id)
        plan = session.exec(statement).first()
        if plan is None:
            raise LookupError(f"Agent plan not found: {plan_id}")
        return _build_plan_bundle(session, plan)


def _find_step_bundle(settings: Settings, step_id: str) -> tuple[AgentPlan, AgentStep, list[AgentStep]]:
    with session_for(settings) as session:
        step_statement = select(AgentStep).where(AgentStep.id == step_id)
        step = session.exec(step_statement).first()
        if step is None:
            raise LookupError(f"Agent step not found: {step_id}")
        plan_statement = select(AgentPlan).where(AgentPlan.id == step.plan_id)
        plan = session.exec(plan_statement).first()
        if plan is None:
            raise LookupError(f"Agent plan not found: {step.plan_id}")
        bundle = _build_plan_bundle(session, plan)
        for bundled_step in bundle.steps:
            if bundled_step.id == step.id:
                step = bundled_step
                break
        return plan, step, bundle.steps


def _persist_plan_state(settings: Settings, plan: AgentPlan, steps: list[AgentStep]) -> AgentPlanBundle:
    with session_for(settings) as session:
        statement = select(AgentPlan).where(AgentPlan.id == plan.id)
        stored_plan = session.exec(statement).first()
        if stored_plan is None:
            raise LookupError(f"Agent plan not found: {plan.id}")
        stored_plan.status = plan.status
        stored_plan.objective = plan.objective
        stored_plan.summary = plan.summary
        stored_plan.updated_at = plan.updated_at
        session.add(stored_plan)

        for step in steps:
            step_statement = select(AgentStep).where(AgentStep.id == step.id)
            stored_step = session.exec(step_statement).first()
            if stored_step is None:
                raise LookupError(f"Agent step not found: {step.id}")
            stored_step.status = step.status
            stored_step.approval_state = step.approval_state
            stored_step.input = step.input
            stored_step.output = step.output
            stored_step.error = step.error
            stored_step.log_entries = step.log_entries
            stored_step.updated_at = step.updated_at
            session.add(stored_step)

        session.commit()
        session.refresh(stored_plan)
        refreshed_steps = list(session.exec(select(AgentStep).where(AgentStep.plan_id == plan.id).order_by(AgentStep.order.asc())).all())
        return AgentPlanBundle(plan=stored_plan, steps=refreshed_steps)


def _step_context(steps: list[AgentStep]) -> dict[str, Any]:
    context: dict[str, Any] = {}
    for step in steps:
        if step.status == "completed" and step.output:
            context[step.tool_name] = step.output
    return context


def _build_summary_for_plan(plan: AgentPlan, steps: list[AgentStep], context: dict[str, Any]) -> str:
    artifact = context.get("profile_artifact", {}).get("artifact") if isinstance(context.get("profile_artifact"), dict) else None
    evidence: list[str] = []
    if isinstance(artifact, dict):
        filename = artifact.get("filename") or plan.artifact_id
        evidence.append(f"Artifact: {filename}")
    else:
        evidence.append(f"Artifact ID: {plan.artifact_id}")

    analysis = context.get("run_static_analysis") or context.get("extract_signals")
    if isinstance(analysis, dict):
        suspicious = [str(item) for item in analysis.get("analysis", {}).get("suspicious_apis", [])] if "analysis" in analysis else [str(item) for item in analysis.get("suspicious_apis", [])]
        interesting = [str(item) for item in analysis.get("analysis", {}).get("interesting_strings", [])] if "analysis" in analysis else [str(item) for item in analysis.get("interesting_strings", [])]
        if suspicious:
            evidence.append("Suspicious APIs: " + ", ".join(suspicious[:4]))
        if interesting:
            evidence.append("Interesting strings: " + ", ".join(interesting[:4]))

    functions = context.get("list_functions")
    if isinstance(functions, dict):
        listed = [item for item in functions.get("functions", []) if isinstance(item, dict)]
        if listed:
            top = listed[0]
            evidence.append(f"Top function: {top.get('name', top.get('id', 'unknown'))}")

    harness = context.get("generate_harness")
    if isinstance(harness, dict) and harness.get("harness"):
        evidence.append(f"Harness type: {harness['harness'].get('harness_type', 'unknown')}")

    crashes = context.get("list_crashes")
    if isinstance(crashes, dict):
        crash_count = len([item for item in crashes.get("crashes", []) if isinstance(item, dict)])
        evidence.append(f"Crash records: {crash_count}")

    report = context.get("generate_report")
    if isinstance(report, dict) and report.get("report"):
        evidence.append(f"Report title: {report['report'].get('title', 'report')}")

    missing = [
        "No debugger-backed local reproduction has been validated yet",
        "No patched-build comparison has been recorded in this plan",
    ]

    if plan.status == "completed":
        next_steps = ["Review the generated report and keep all follow-up work confined to the authorized workspace"]
        confidence = "medium"
    elif plan.status == "blocked":
        next_steps = ["Inspect the blocked step, fix the prerequisite, and restart the plan only when authorized"]
        confidence = "low"
    else:
        next_steps = ["Approve the next gated step only when the isolated lab workflow is authorized"]
        confidence = "medium"

    hypothesis = (
        f"The agent plan for {plan.objective or plan.artifact_id} supports a conservative defensive workflow: static evidence first, "
        "then explicit approval before any harness or fuzzing work."
    )
    return _build_explanation(hypothesis, evidence, missing, confidence, next_steps)


def run_agent_plan(settings: Settings, plan_id: str) -> AgentPlanBundle:
    with session_for(settings) as session:
        plan_statement = select(AgentPlan).where(AgentPlan.id == plan_id)
        plan = session.exec(plan_statement).first()
        if plan is None:
            raise LookupError(f"Agent plan not found: {plan_id}")
        step_statement = select(AgentStep).where(AgentStep.plan_id == plan.id).order_by(AgentStep.order.asc())
        steps = list(session.exec(step_statement).all())
        context = _step_context(steps)
        plan.status = "running"
        plan.updated_at = utc_now()

        for index, step in enumerate(steps):
            if step.status in {"completed", "skipped"}:
                continue

            if step.status == "blocked":
                plan.status = "blocked"
                _append_step_log(step, "Step is blocked and cannot continue.")
                logger.info("agent.step.blocked plan_id=%s step_id=%s tool=%s", plan.id, step.id, step.tool_name)
                break

            tool = AGENT_TOOL_REGISTRY.get(step.tool_name)
            if tool is None:
                step.status = "blocked"
                step.error = f"Unsupported agent tool: {step.tool_name}"
                _append_step_log(step, step.error)
                plan.status = "blocked"
                logger.info("agent.step.unsupported plan_id=%s step_id=%s tool=%s", plan.id, step.id, step.tool_name)
                break

            if step.requires_approval and step.approval_state != "approved":
                step.status = "waiting_approval"
                step.approval_state = "pending"
                _append_step_log(step, "Approval required before execution can continue.")
                plan.status = "waiting_approval"
                _touch_step(step)
                logger.info("agent.step.waiting_approval plan_id=%s step_id=%s tool=%s", plan.id, step.id, step.tool_name)
                break

            step.status = "running"
            _append_step_log(step, f"Starting {step.tool_name}.")
            _touch_step(step)
            logger.info("agent.step.start plan_id=%s step_id=%s tool=%s", plan.id, step.id, step.tool_name)

            try:
                result = tool.executor(settings, plan, step, context)
                output = _json_value(result)
                step.output = output if isinstance(output, dict) else {"result": output}
                step.error = ""
                step.status = "completed"
                context[step.tool_name] = step.output
                _append_step_log(step, f"Completed {step.tool_name}.")
                _touch_step(step)
                logger.info("agent.step.complete plan_id=%s step_id=%s tool=%s", plan.id, step.id, step.tool_name)
            except Exception as error:  # noqa: BLE001
                step.status = "failed"
                step.error = str(error)
                _append_step_log(step, f"Failed {step.tool_name}: {error}")
                plan.status = "failed"
                logger.info("agent.step.failed plan_id=%s step_id=%s tool=%s error=%s", plan.id, step.id, step.tool_name, error)
                break

            if step.requires_approval and step.approval_state == "approved" and step.status == "completed":
                _append_step_log(step, "Approval gate satisfied and step executed.")

        plan.status = _plan_status_from_steps(steps, plan.status)
        plan.summary = _build_summary_for_plan(plan, steps, context)
        _touch_plan(plan)

        session.add(plan)
        for step in steps:
            session.add(step)
        session.commit()
        session.refresh(plan)
        refreshed_steps = list(session.exec(select(AgentStep).where(AgentStep.plan_id == plan.id).order_by(AgentStep.order.asc())).all())
        logger.info("agent.plan.run plan_id=%s status=%s", plan.id, plan.status)
        return AgentPlanBundle(plan=plan, steps=refreshed_steps)


def approve_agent_step(settings: Settings, step_id: str) -> AgentPlanBundle:
    with session_for(settings) as session:
        step_statement = select(AgentStep).where(AgentStep.id == step_id)
        step = session.exec(step_statement).first()
        if step is None:
            raise LookupError(f"Agent step not found: {step_id}")
        if not step.requires_approval:
            raise ValueError("This step does not require approval.")
        if step.approval_state == "rejected":
            raise ValueError("This step was rejected and cannot be approved again.")

        plan_statement = select(AgentPlan).where(AgentPlan.id == step.plan_id)
        plan = session.exec(plan_statement).first()
        if plan is None:
            raise LookupError(f"Agent plan not found: {step.plan_id}")

        step.approval_state = "approved"
        if step.status == "waiting_approval":
            step.status = "pending"
        _append_step_log(step, "Step approved.")
        plan.updated_at = utc_now()
        session.add(step)
        session.add(plan)
        session.commit()

        refreshed_plan = session.exec(plan_statement).first()
        if refreshed_plan is None:
            raise LookupError(f"Agent plan not found: {step.plan_id}")
        refreshed_steps = list(session.exec(select(AgentStep).where(AgentStep.plan_id == refreshed_plan.id).order_by(AgentStep.order.asc())).all())
        logger.info("agent.step.approve plan_id=%s step_id=%s", refreshed_plan.id, step.id)
        return AgentPlanBundle(plan=refreshed_plan, steps=refreshed_steps)


def reject_agent_step(settings: Settings, step_id: str) -> AgentPlanBundle:
    with session_for(settings) as session:
        step_statement = select(AgentStep).where(AgentStep.id == step_id)
        step = session.exec(step_statement).first()
        if step is None:
            raise LookupError(f"Agent step not found: {step_id}")
        if not step.requires_approval:
            raise ValueError("This step does not require approval.")

        plan_statement = select(AgentPlan).where(AgentPlan.id == step.plan_id)
        plan = session.exec(plan_statement).first()
        if plan is None:
            raise LookupError(f"Agent plan not found: {step.plan_id}")

        step.approval_state = "rejected"
        step.status = "blocked"
        _append_step_log(step, "Step rejected.")
        plan.status = "blocked"
        plan.summary = _build_summary_for_plan(plan, [step], {})
        plan.updated_at = utc_now()
        session.add(step)
        session.add(plan)
        session.commit()

        refreshed_plan = session.exec(plan_statement).first()
        if refreshed_plan is None:
            raise LookupError(f"Agent plan not found: {step.plan_id}")
        refreshed_steps = list(session.exec(select(AgentStep).where(AgentStep.plan_id == refreshed_plan.id).order_by(AgentStep.order.asc())).all())
        logger.info("agent.step.reject plan_id=%s step_id=%s", refreshed_plan.id, step.id)
        return AgentPlanBundle(plan=refreshed_plan, steps=refreshed_steps)


def plan_bundle_to_read(bundle: AgentPlanBundle) -> AgentPlanRead:
    return _plan_bundle_to_read(bundle)


def plan_bundle_to_list_item(bundle: AgentPlanBundle) -> AgentPlanListItemRead:
    return _plan_to_list_item(bundle)


def step_to_read(step: AgentStep) -> AgentStepRead:
    return _step_to_read(step)
