from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from typing import Any, Callable

from cancer.core.analysis import run_analysis
from cancer.core.artifacts import get_artifact, ingest_artifact
from cancer.core.config import Settings
from cancer.core.crashes import get_crash, import_crashes, list_crashes
from cancer.core.database import fetch_projects, load_project
from cancer.core.findings import get_finding
from cancer.core.fuzzing import create_campaign, get_campaign
from cancer.core.functions import list_functions
from cancer.core.harnesses import generate_harness
from cancer.core.ghidra import GhidraHeadlessRunner, check as ghidra_check, read_decompiled_function
from cancer.core.reports import generate_report
from cancer.core.logging import get_logger
from cancer.llm.explain import explain_artifact, explain_crash, explain_function, note_to_read

logger = get_logger(__name__)

SAFE_TOOL_NAMES = {
    "cancer_project_list",
    "cancer_artifact_profile",
    "cancer_list_functions",
    "cancer_explain_artifact",
    "cancer_explain_function",
    "cancer_ghidra_check",
    "cancer_get_decompiled_function",
    "cancer_get_fuzz_status",
    "cancer_list_crashes",
    "cancer_explain_crash",
    "cancer_diff_show",
    "cancer_diff_list",
    "cancer_diff_explain",
    "cancer_diff_functions",
}

APPROVAL_REQUIRED_TOOL_NAMES = {
    "cancer_artifact_ingest",
    "cancer_analyze_static",
    "cancer_generate_harness",
    "cancer_create_fuzz_campaign",
    "cancer_generate_report",
    "cancer_ghidra_analyze",
    "cancer_diff_create",
    "cancer_diff_run",
}


def _response(tool: str, ok: bool, data: dict[str, Any] | list[Any] | None = None, warnings: list[str] | None = None, safe_next_steps: list[str] | None = None, approval_required: bool = False, blocked: bool = False, reason: str | None = None, metadata: dict[str, Any] | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "ok": ok,
        "tool": tool,
        "approval_required": approval_required,
        "data": data or {},
        "warnings": warnings or [],
        "safe_next_steps": safe_next_steps or [],
    }
    if blocked:
        payload["blocked"] = True
        payload["reason"] = reason or "Unsupported or blocked request."
        payload["safe_alternative"] = "Use Cancer to analyze local authorized artifacts and generate evidence-first reports."
    if metadata:
        payload["metadata"] = metadata
    return payload


def _tool_metadata(name: str, description: str, input_schema: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "inputSchema": input_schema,
        "annotations": {
            "approvalRequired": name in APPROVAL_REQUIRED_TOOL_NAMES,
            "readOnlyHint": name in SAFE_TOOL_NAMES,
        },
    }


def _settings() -> Settings:
    return Settings()


def _project_list(_: dict[str, Any]) -> dict[str, Any]:
    settings = _settings()
    project = load_project(settings)
    projects = fetch_projects(settings)
    return _response(
        "cancer_project_list",
        True,
        data={
            "current_project": None if project is None else project.model_dump(),
            "projects": [item.model_dump() for item in projects],
        },
        safe_next_steps=["Review the active workspace project metadata."] if project is not None else ["Initialize a workspace with `cancer init <project-name>`."],
    )


def _artifact_ingest(arguments: dict[str, Any]) -> dict[str, Any]:
    settings = _settings()
    path = arguments.get("path")
    if not path:
        return _response(
            "cancer_artifact_ingest",
            False,
            approval_required=True,
            blocked=True,
            reason="The `path` argument is required for artifact ingestion.",
        )
    artifact = ingest_artifact(settings, path)
    return _response(
        "cancer_artifact_ingest",
        True,
        data=artifact.model_dump(),
        approval_required=True,
        safe_next_steps=["Run `cancer_analyze_static` or review the artifact profile."] ,
    )


def _artifact_profile(arguments: dict[str, Any]) -> dict[str, Any]:
    settings = _settings()
    artifact_id = arguments.get("artifact_id")
    if not artifact_id:
        return _response(
            "cancer_artifact_profile",
            False,
            blocked=True,
            reason="The `artifact_id` argument is required.",
        )
    artifact = get_artifact(settings, artifact_id)
    if artifact is None:
        return _response("cancer_artifact_profile", False, blocked=True, reason=f"Artifact not found: {artifact_id}")
    data = artifact.model_dump()
    try:
        analysis = run_analysis(settings, artifact_id)
        data["analysis_summary"] = analysis.model_dump()
    except Exception as error:
        data["analysis_summary"] = None
        return _response("cancer_artifact_profile", True, data=data, warnings=[str(error)], safe_next_steps=["Run static analysis when you are ready."])
    return _response("cancer_artifact_profile", True, data=data, safe_next_steps=["Inspect the analysis summary or use the explanation tools."])


def _analyze_static(arguments: dict[str, Any]) -> dict[str, Any]:
    settings = _settings()
    artifact_id = arguments.get("artifact_id")
    if not artifact_id:
        return _response("cancer_analyze_static", False, approval_required=True, blocked=True, reason="The `artifact_id` argument is required.")
    analysis = run_analysis(settings, artifact_id)
    return _response("cancer_analyze_static", True, data=analysis.model_dump(), approval_required=True, safe_next_steps=["Review functions, strings, and hardening indicators."])


def _list_functions(arguments: dict[str, Any]) -> dict[str, Any]:
    settings = _settings()
    artifact_id = arguments.get("artifact_id")
    if not artifact_id:
        return _response("cancer_list_functions", False, blocked=True, reason="The `artifact_id` argument is required.")
    risk = arguments.get("risk")
    sort_by = "risk_desc"
    if isinstance(risk, str) and risk.lower() == "asc":
        sort_by = "risk_asc"
    result = list_functions(settings, artifact_id, sort_by=sort_by)
    return _response(
        "cancer_list_functions",
        True,
        data={"artifact_id": artifact_id, "items": [item.model_dump() for item in result.functions], "warnings": result.warnings},
        safe_next_steps=["Inspect a specific function with the explain function tool."],
    )


def _explain_artifact(arguments: dict[str, Any]) -> dict[str, Any]:
    settings = _settings()
    artifact_id = arguments.get("artifact_id")
    if not artifact_id:
        return _response("cancer_explain_artifact", False, blocked=True, reason="The `artifact_id` argument is required.")
    note = explain_artifact(settings, artifact_id, prompt_type="artifact")
    return _response("cancer_explain_artifact", True, data=note_to_read(note), safe_next_steps=["Review the evidence-first note and compare it with static analysis."])


def _explain_function(arguments: dict[str, Any]) -> dict[str, Any]:
    settings = _settings()
    function_id = arguments.get("function_id")
    if not function_id:
        return _response("cancer_explain_function", False, blocked=True, reason="The `function_id` argument is required.")
    note = explain_function(settings, function_id, prompt_type="function")
    return _response("cancer_explain_function", True, data=note_to_read(note), safe_next_steps=["Review the function note alongside the artifact profile."])


def _ghidra_check(arguments: dict[str, Any]) -> dict[str, Any]:
    settings = _settings()
    status = ghidra_check(settings)
    return _response("cancer_ghidra_check", True, data=status.__dict__, safe_next_steps=["Configure optional Ghidra headless enrichment if you want richer binaries metadata."])


def _ghidra_analyze(arguments: dict[str, Any]) -> dict[str, Any]:
    settings = _settings()
    artifact_id = arguments.get("artifact_id")
    if not artifact_id:
        return _response("cancer_ghidra_analyze", False, approval_required=True, blocked=True, reason="The `artifact_id` argument is required.")
    runner = GhidraHeadlessRunner()
    result = runner.analyze(settings, artifact_id)
    return _response("cancer_ghidra_analyze", result.ok, data=result.__dict__, warnings=result.warnings, approval_required=True, safe_next_steps=["Review the Ghidra logs and enriched function data."])


def _get_decompiled_function(arguments: dict[str, Any]) -> dict[str, Any]:
    settings = _settings()
    function_id = arguments.get("function_id")
    if not function_id:
        return _response("cancer_get_decompiled_function", False, blocked=True, reason="The `function_id` argument is required.")
    payload = read_decompiled_function(settings, function_id)
    if payload is None:
        return _response("cancer_get_decompiled_function", False, blocked=True, reason=f"Function not found: {function_id}")
    return _response("cancer_get_decompiled_function", True, data=payload, safe_next_steps=["Use the decompiled text as evidence in a function explanation."])


def _generate_harness(arguments: dict[str, Any]) -> dict[str, Any]:
    settings = _settings()
    artifact_id = arguments.get("artifact_id")
    harness_type = arguments.get("type")
    if not artifact_id or not harness_type:
        return _response("cancer_generate_harness", False, approval_required=True, blocked=True, reason="Both `artifact_id` and `type` are required.")
    result = generate_harness(settings, artifact_id, harness_type)
    return _response("cancer_generate_harness", True, data=result.model_dump(), approval_required=True, safe_next_steps=["Customize the harness for an authorized local or lab workflow before use."])


def _create_fuzz_campaign(arguments: dict[str, Any]) -> dict[str, Any]:
    settings = _settings()
    artifact_id = arguments.get("artifact_id")
    harness_id = arguments.get("harness_id")
    engine = arguments.get("engine", "afl++")
    if not artifact_id or not harness_id:
        return _response("cancer_create_fuzz_campaign", False, approval_required=True, blocked=True, reason="Both `artifact_id` and `harness_id` are required.")
    campaign = create_campaign(settings, artifact_id, harness_id, engine=engine)
    return _response("cancer_create_fuzz_campaign", True, data=campaign.model_dump(), approval_required=True, safe_next_steps=["Start the campaign only after explicit local approval."])


def _get_fuzz_status(arguments: dict[str, Any]) -> dict[str, Any]:
    settings = _settings()
    campaign_id = arguments.get("campaign_id")
    if not campaign_id:
        return _response("cancer_get_fuzz_status", False, blocked=True, reason="The `campaign_id` argument is required.")
    campaign = get_campaign(settings, campaign_id)
    if campaign is None:
        return _response("cancer_get_fuzz_status", False, blocked=True, reason=f"Fuzz campaign not found: {campaign_id}")
    return _response("cancer_get_fuzz_status", True, data=campaign.model_dump(), safe_next_steps=["Review crash and hang counts before importing crash candidates."])


def _list_crashes(arguments: dict[str, Any]) -> dict[str, Any]:
    settings = _settings()
    campaign_id = arguments.get("campaign_id")
    result = list_crashes(settings, campaign_id=campaign_id)
    return _response("cancer_list_crashes", True, data={"campaign_id": campaign_id, "items": [item.model_dump() for item in result.items], "warnings": result.warnings}, safe_next_steps=["Open a crash explanation for the most interesting grouped record."])


def _explain_crash(arguments: dict[str, Any]) -> dict[str, Any]:
    settings = _settings()
    crash_id = arguments.get("crash_id")
    if not crash_id:
        return _response("cancer_explain_crash", False, blocked=True, reason="The `crash_id` argument is required.")
    note = explain_crash(settings, crash_id, prompt_type="crash")
    return _response("cancer_explain_crash", True, data=note_to_read(note), safe_next_steps=["Use the crash note as evidence for a report or remediation review."])


def _generate_report(arguments: dict[str, Any]) -> dict[str, Any]:
    settings = _settings()
    artifact_id = arguments.get("artifact_id")
    crash_id = arguments.get("crash_id")
    finding_id = arguments.get("finding_id")
    if sum(1 for item in (artifact_id, crash_id, finding_id) if item is not None) != 1:
        return _response("cancer_generate_report", False, approval_required=True, blocked=True, reason="Provide exactly one of `artifact_id`, `crash_id`, or `finding_id`.")
    report = generate_report(settings, artifact_id=artifact_id, crash_id=crash_id, finding_id=finding_id)
    return _response("cancer_generate_report", True, data=report.model_dump(), approval_required=True, safe_next_steps=["Review the Markdown report and edit it before sharing."])


def _diff_create(arguments: dict[str, Any]) -> dict[str, Any]:
    from cancer.core.diff import create_diff

    settings = _settings()
    old_id = arguments.get("old_artifact_id")
    new_id = arguments.get("new_artifact_id")
    if not old_id or not new_id:
        return _response("cancer_diff_create", False, approval_required=True, blocked=True, reason="Both `old_artifact_id` and `new_artifact_id` are required.")
    try:
        diff = create_diff(settings, old_id, new_id)
    except LookupError as exc:
        return _response("cancer_diff_create", False, approval_required=True, blocked=True, reason=str(exc))
    return _response("cancer_diff_create", True, data=diff.model_dump(), approval_required=True, safe_next_steps=["Call `cancer_diff_run` with the returned diff id to execute the analysis."])


def _diff_run(arguments: dict[str, Any]) -> dict[str, Any]:
    from cancer.core.diff import run_diff

    settings = _settings()
    diff_id = arguments.get("diff_id")
    if not diff_id:
        return _response("cancer_diff_run", False, approval_required=True, blocked=True, reason="The `diff_id` argument is required.")
    try:
        diff = run_diff(settings, diff_id)
    except (LookupError, ValueError, RuntimeError) as exc:
        return _response("cancer_diff_run", False, approval_required=True, blocked=True, reason=str(exc))
    return _response(
        "cancer_diff_run",
        True,
        data=diff.model_dump(),
        approval_required=True,
        safe_next_steps=[
            "Call `cancer_diff_explain` for an LLM analysis of changed functions.",
            "Review root_cause_candidates — they are hypotheses requiring manual validation.",
        ],
    )


def _diff_show(arguments: dict[str, Any]) -> dict[str, Any]:
    from cancer.core.diff import get_diff

    settings = _settings()
    diff_id = arguments.get("diff_id")
    if not diff_id:
        return _response("cancer_diff_show", False, blocked=True, reason="The `diff_id` argument is required.")
    diff = get_diff(settings, diff_id)
    if diff is None:
        return _response("cancer_diff_show", False, blocked=True, reason=f"Diff not found: {diff_id}")
    return _response("cancer_diff_show", True, data=diff.model_dump())


def _diff_list(arguments: dict[str, Any]) -> dict[str, Any]:
    from cancer.core.diff import list_diffs

    settings = _settings()
    diffs = list_diffs(settings)
    return _response("cancer_diff_list", True, data=[d.model_dump() for d in diffs])


def _diff_explain(arguments: dict[str, Any]) -> dict[str, Any]:
    from cancer.llm.explain import explain_diff, note_to_read

    settings = _settings()
    diff_id = arguments.get("diff_id")
    if not diff_id:
        return _response("cancer_diff_explain", False, blocked=True, reason="The `diff_id` argument is required.")
    try:
        note = explain_diff(settings, diff_id)
    except (LookupError, ValueError, RuntimeError) as exc:
        return _response("cancer_diff_explain", False, blocked=True, reason=str(exc))
    return _response(
        "cancer_diff_explain",
        True,
        data=note_to_read(note),
        safe_next_steps=note.safe_next_steps or [],
        warnings=note.missing_evidence or [],
    )


def _diff_functions(arguments: dict[str, Any]) -> dict[str, Any]:
    from cancer.core.diff import get_diff_functions

    settings = _settings()
    diff_id = arguments.get("diff_id")
    if not diff_id:
        return _response("cancer_diff_functions", False, blocked=True, reason="The `diff_id` argument is required.")
    try:
        funcs = get_diff_functions(settings, diff_id)
    except LookupError as exc:
        return _response("cancer_diff_functions", False, blocked=True, reason=str(exc))
    return _response("cancer_diff_functions", True, data=funcs)


TOOL_HANDLERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "cancer_project_list": _project_list,
    "cancer_artifact_ingest": _artifact_ingest,
    "cancer_artifact_profile": _artifact_profile,
    "cancer_analyze_static": _analyze_static,
    "cancer_list_functions": _list_functions,
    "cancer_explain_artifact": _explain_artifact,
    "cancer_explain_function": _explain_function,
    "cancer_ghidra_check": _ghidra_check,
    "cancer_ghidra_analyze": _ghidra_analyze,
    "cancer_get_decompiled_function": _get_decompiled_function,
    "cancer_generate_harness": _generate_harness,
    "cancer_create_fuzz_campaign": _create_fuzz_campaign,
    "cancer_get_fuzz_status": _get_fuzz_status,
    "cancer_list_crashes": _list_crashes,
    "cancer_explain_crash": _explain_crash,
    "cancer_generate_report": _generate_report,
    "cancer_diff_create": _diff_create,
    "cancer_diff_run": _diff_run,
    "cancer_diff_show": _diff_show,
    "cancer_diff_list": _diff_list,
    "cancer_diff_explain": _diff_explain,
    "cancer_diff_functions": _diff_functions,
}


TOOL_DESCRIPTIONS: dict[str, str] = {
    "cancer_project_list": "List the current workspace project metadata.",
    "cancer_artifact_ingest": "Ingest a local artifact into the workspace.",
    "cancer_artifact_profile": "Return artifact metadata and analysis summary if available.",
    "cancer_analyze_static": "Run static analysis for an artifact.",
    "cancer_list_functions": "List extracted functions sorted by risk.",
    "cancer_explain_artifact": "Generate an evidence-first artifact explanation.",
    "cancer_explain_function": "Generate an evidence-first function explanation.",
    "cancer_ghidra_check": "Report optional Ghidra configuration status.",
    "cancer_ghidra_analyze": "Run optional Ghidra headless enrichment for an artifact.",
    "cancer_get_decompiled_function": "Return stored decompiled function text when available.",
    "cancer_generate_harness": "Generate a harness template for a local artifact.",
    "cancer_create_fuzz_campaign": "Create a local fuzz campaign for a harness and artifact.",
    "cancer_get_fuzz_status": "Return the current status of a local fuzz campaign.",
    "cancer_list_crashes": "List imported crash and hang candidates.",
    "cancer_explain_crash": "Generate an evidence-first crash explanation.",
    "cancer_generate_report": "Generate an evidence-first report from an artifact, crash, or finding.",
    "cancer_diff_create": "Create a patch diff between two ingested artifacts.",
    "cancer_diff_run": "Execute a patch diff analysis (runs function matching, risk scoring).",
    "cancer_diff_show": "Return the current state of a patch diff.",
    "cancer_diff_list": "List all patch diffs in the workspace.",
    "cancer_diff_explain": "Generate an evidence-first LLM explanation for a completed patch diff.",
    "cancer_diff_functions": "Return the changed-function list for a completed patch diff.",
}


TOOL_INPUT_SCHEMAS: dict[str, dict[str, Any]] = {
    "cancer_project_list": {"type": "object", "properties": {}, "additionalProperties": False},
    "cancer_artifact_ingest": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"], "additionalProperties": False},
    "cancer_artifact_profile": {"type": "object", "properties": {"artifact_id": {"type": "string"}}, "required": ["artifact_id"], "additionalProperties": False},
    "cancer_analyze_static": {"type": "object", "properties": {"artifact_id": {"type": "string"}}, "required": ["artifact_id"], "additionalProperties": False},
    "cancer_list_functions": {"type": "object", "properties": {"artifact_id": {"type": "string"}, "risk": {"type": "string"}}, "required": ["artifact_id"], "additionalProperties": False},
    "cancer_explain_artifact": {"type": "object", "properties": {"artifact_id": {"type": "string"}}, "required": ["artifact_id"], "additionalProperties": False},
    "cancer_explain_function": {"type": "object", "properties": {"function_id": {"type": "string"}}, "required": ["function_id"], "additionalProperties": False},
    "cancer_ghidra_check": {"type": "object", "properties": {}, "additionalProperties": False},
    "cancer_ghidra_analyze": {"type": "object", "properties": {"artifact_id": {"type": "string"}}, "required": ["artifact_id"], "additionalProperties": False},
    "cancer_get_decompiled_function": {"type": "object", "properties": {"function_id": {"type": "string"}}, "required": ["function_id"], "additionalProperties": False},
    "cancer_generate_harness": {"type": "object", "properties": {"artifact_id": {"type": "string"}, "type": {"type": "string", "enum": ["file", "stdin", "afl", "libfuzzer", "boofuzz"]}}, "required": ["artifact_id", "type"], "additionalProperties": False},
    "cancer_create_fuzz_campaign": {"type": "object", "properties": {"artifact_id": {"type": "string"}, "harness_id": {"type": "string"}, "engine": {"type": "string", "enum": ["afl++"]}}, "required": ["artifact_id", "harness_id"], "additionalProperties": False},
    "cancer_get_fuzz_status": {"type": "object", "properties": {"campaign_id": {"type": "string"}}, "required": ["campaign_id"], "additionalProperties": False},
    "cancer_list_crashes": {"type": "object", "properties": {"campaign_id": {"type": "string"}}, "additionalProperties": False},
    "cancer_explain_crash": {"type": "object", "properties": {"crash_id": {"type": "string"}}, "required": ["crash_id"], "additionalProperties": False},
    "cancer_generate_report": {"type": "object", "properties": {"artifact_id": {"type": "string"}, "crash_id": {"type": "string"}, "finding_id": {"type": "string"}}, "additionalProperties": False},
    "cancer_diff_create": {"type": "object", "properties": {"old_artifact_id": {"type": "string"}, "new_artifact_id": {"type": "string"}}, "required": ["old_artifact_id", "new_artifact_id"], "additionalProperties": False},
    "cancer_diff_run": {"type": "object", "properties": {"diff_id": {"type": "string"}}, "required": ["diff_id"], "additionalProperties": False},
    "cancer_diff_show": {"type": "object", "properties": {"diff_id": {"type": "string"}}, "required": ["diff_id"], "additionalProperties": False},
    "cancer_diff_list": {"type": "object", "properties": {}, "additionalProperties": False},
    "cancer_diff_explain": {"type": "object", "properties": {"diff_id": {"type": "string"}}, "required": ["diff_id"], "additionalProperties": False},
    "cancer_diff_functions": {"type": "object", "properties": {"diff_id": {"type": "string"}}, "required": ["diff_id"], "additionalProperties": False},
}


def list_tools() -> list[dict[str, Any]]:
    return [
        _tool_metadata(name, TOOL_DESCRIPTIONS[name], TOOL_INPUT_SCHEMAS[name])
        for name in TOOL_HANDLERS
    ]


def call_tool(name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    handler = TOOL_HANDLERS.get(name)
    if handler is None:
        return _response(
            "unknown_or_blocked",
            False,
            blocked=True,
            reason="Cancer does not support unsupported or unsafe MCP requests.",
        )
    try:
        return handler(arguments or {})
    except (LookupError, ValueError, FileNotFoundError, RuntimeError) as error:
        return _response(name, False, approval_required=name in APPROVAL_REQUIRED_TOOL_NAMES, reason=str(error))


def _jsonrpc_result(request_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _jsonrpc_error(request_id: Any, code: int, message: str, data: Any | None = None) -> dict[str, Any]:
    payload = {"code": code, "message": message}
    if data is not None:
        payload["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": payload}


def handle_jsonrpc_message(message: dict[str, Any]) -> dict[str, Any]:
    request_id = message.get("id")
    method = message.get("method")
    logger.info("mcp.request method=%s id=%s", method, request_id)
    if method == "initialize":
        return _jsonrpc_result(
            request_id,
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "Cancer MCP Server", "version": _settings().app_version},
            },
        )
    if method == "tools/list":
        return _jsonrpc_result(request_id, {"tools": list_tools()})
    if method == "tools/call":
        params = message.get("params") or {}
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        if not tool_name:
            return _jsonrpc_error(request_id, -32602, "Missing tool name.")
        logger.info("mcp.tool_call tool=%s", tool_name)
        result = call_tool(tool_name, arguments)
        return _jsonrpc_result(request_id, result)
    return _jsonrpc_error(request_id, -32601, f"Unsupported method: {method}")


def serve_stdio() -> None:
    for line in sys.stdin:
        text = line.strip()
        if not text:
            continue
        try:
            message = json.loads(text)
        except json.JSONDecodeError:
            response = _jsonrpc_error(None, -32700, "Invalid JSON")
        else:
            response = handle_jsonrpc_message(message)
        sys.stdout.write(json.dumps(response) + "\n")
        sys.stdout.flush()


def main() -> None:
    serve_stdio()


if __name__ == "__main__":
    main()
