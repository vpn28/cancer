from __future__ import annotations

import json

from cancer.core.artifacts import get_artifact
from cancer.core.models import AnalysisResult, Artifact, Crash, Finding, Function, Harness


SYSTEM_PROMPT = """You are Cancer, an AI assistant for authorized defensive binary vulnerability research.

You help the researcher understand evidence. You do not generate weaponized exploits.

Analyze the artifact metadata and static analysis results.

Return JSON with exactly these keys:
- hypothesis
- evidence
- missing_evidence
- confidence
- safe_next_steps

Rules:
- Do not generate exploit code.
- Do not provide payloads for public targets.
- Do not claim RCE unless the evidence supports it.
- If evidence is weak, say so clearly.
"""


def _trim_list(values: list[str], limit: int = 20) -> list[str]:
    return values[:limit]


def build_artifact_context(artifact: Artifact, analysis: AnalysisResult, prompt_type: str) -> dict[str, object]:
    context = {
        "prompt_type": prompt_type,
        "artifact": {
            "id": artifact.id,
            "filename": artifact.filename,
            "detected_type": artifact.detected_type,
            "size_bytes": artifact.size_bytes,
            "sha256": artifact.sha256,
            "workspace_path": artifact.workspace_path,
        },
        "analysis": {
            "file_format": analysis.file_format,
            "architecture": analysis.architecture,
            "platform": analysis.platform,
            "hardening": analysis.hardening,
            "imports": _trim_list(analysis.imports, 15),
            "strings": _trim_list(analysis.strings, 25),
            "suspicious_apis": _trim_list(analysis.suspicious_apis, 20),
            "interesting_strings": _trim_list(analysis.interesting_strings, 20),
            "warnings": _trim_list(analysis.warnings, 20),
        },
    }
    return context


def build_artifact_messages(artifact: Artifact, analysis: AnalysisResult, prompt_type: str) -> tuple[str, str]:
    context = build_artifact_context(artifact, analysis, prompt_type)
    if prompt_type == "risk":
        user_prompt = (
            "Focus on risk indicators from the analysis. Explain what evidence suggests review priority, "
            "what remains unconfirmed, and what safe next steps a defensive researcher should take.\n\n"
        )
    else:
        user_prompt = (
            "Explain what this artifact may be doing based on the available metadata and static analysis. "
            "Keep the answer evidence-first and defensive.\n\n"
        )

    user_prompt += json.dumps(context, indent=2, sort_keys=True)
    return SYSTEM_PROMPT, user_prompt


def build_function_context(
    artifact: Artifact,
    analysis: AnalysisResult,
    function: Function,
    prompt_type: str,
) -> dict[str, object]:
    return {
        "prompt_type": prompt_type,
        "artifact": {
            "id": artifact.id,
            "filename": artifact.filename,
            "detected_type": artifact.detected_type,
            "size_bytes": artifact.size_bytes,
            "sha256": artifact.sha256,
            "workspace_path": artifact.workspace_path,
        },
        "analysis": {
            "file_format": analysis.file_format,
            "architecture": analysis.architecture,
            "platform": analysis.platform,
            "hardening": analysis.hardening,
            "imports": _trim_list(analysis.imports, 15),
            "strings": _trim_list(analysis.strings, 25),
            "suspicious_apis": _trim_list(analysis.suspicious_apis, 20),
            "interesting_strings": _trim_list(analysis.interesting_strings, 20),
            "warnings": _trim_list(analysis.warnings, 20),
        },
        "function": {
            "id": function.id,
            "name": function.name,
            "address": function.address,
            "size_bytes": function.size_bytes,
            "calls": _trim_list(function.calls, 20),
            "referenced_strings": _trim_list(function.referenced_strings, 20),
            "suspicious_indicators": _trim_list(function.suspicious_indicators, 20),
            "risk_score": function.risk_score,
            "source": function.source,
            "decompiled_path": function.decompiled_path,
            "decompiled_preview": function.decompiled_preview,
            "callers": _trim_list(function.callers, 20),
            "callees": _trim_list(function.callees, 20),
            "xrefs_from": _trim_list(function.xrefs_from, 20),
            "xrefs_to": _trim_list(function.xrefs_to, 20),
            "ghidra_status": function.ghidra_status,
            "ghidra_warnings": _trim_list(function.ghidra_warnings, 20),
        },
    }


def build_function_messages(
    artifact: Artifact,
    analysis: AnalysisResult,
    function: Function,
    prompt_type: str,
) -> tuple[str, str]:
    context = build_function_context(artifact, analysis, function, prompt_type)
    if prompt_type == "risk":
        user_prompt = (
            "Explain why this function may deserve review priority. Use only the observed evidence below, "
            "and keep the answer evidence-first and defensive.\n\n"
        )
    else:
        user_prompt = (
            "Explain what this function appears to do in the context of the artifact and static analysis. "
            "Keep the answer evidence-first and defensive.\n\n"
        )

    user_prompt += json.dumps(context, indent=2, sort_keys=True)
    return SYSTEM_PROMPT, user_prompt


def build_harness_context(
    artifact: Artifact,
    analysis: AnalysisResult,
    harness: Harness,
    source_text: str,
    readme_text: str,
    build_script_text: str,
    prompt_type: str,
) -> dict[str, object]:
    return {
        "prompt_type": prompt_type,
        "artifact": {
            "id": artifact.id,
            "filename": artifact.filename,
            "detected_type": artifact.detected_type,
            "size_bytes": artifact.size_bytes,
            "sha256": artifact.sha256,
            "workspace_path": artifact.workspace_path,
        },
        "analysis": {
            "file_format": analysis.file_format,
            "architecture": analysis.architecture,
            "platform": analysis.platform,
            "hardening": analysis.hardening,
            "imports": _trim_list(analysis.imports, 15),
            "strings": _trim_list(analysis.strings, 25),
            "suspicious_apis": _trim_list(analysis.suspicious_apis, 20),
            "interesting_strings": _trim_list(analysis.interesting_strings, 20),
            "warnings": _trim_list(analysis.warnings, 20),
        },
        "harness": {
            "id": harness.id,
            "harness_type": harness.harness_type,
            "path": harness.path,
            "readme_path": harness.readme_path,
            "status": harness.status,
            "source_text": source_text,
            "readme_text": readme_text,
            "build_script_text": build_script_text,
        },
    }


def build_harness_messages(
    artifact: Artifact,
    analysis: AnalysisResult,
    harness: Harness,
    source_text: str,
    readme_text: str,
    build_script_text: str,
    prompt_type: str,
) -> tuple[str, str]:
    context = build_harness_context(
        artifact,
        analysis,
        harness,
        source_text,
        readme_text,
        build_script_text,
        prompt_type,
    )
    user_prompt = (
        "Explain how this harness is meant to be adapted safely for authorized local or lab fuzzing. "
        "Focus on the current evidence, the missing customization steps, and safe next steps. Do not suggest "
        "exploit payloads or public targets.\n\n"
    )
    user_prompt += json.dumps(context, indent=2, sort_keys=True)
    return SYSTEM_PROMPT, user_prompt


def build_crash_context(
    artifact: Artifact,
    analysis: AnalysisResult,
    crash: Crash,
    campaign_id: str,
    harness_id: str,
    log_excerpt: str,
    prompt_type: str,
) -> dict[str, object]:
    return {
        "prompt_type": prompt_type,
        "artifact": {
            "id": artifact.id,
            "filename": artifact.filename,
            "detected_type": artifact.detected_type,
            "size_bytes": artifact.size_bytes,
            "sha256": artifact.sha256,
            "workspace_path": artifact.workspace_path,
        },
        "analysis": {
            "file_format": analysis.file_format,
            "architecture": analysis.architecture,
            "platform": analysis.platform,
            "hardening": analysis.hardening,
            "imports": _trim_list(analysis.imports, 15),
            "strings": _trim_list(analysis.strings, 25),
            "suspicious_apis": _trim_list(analysis.suspicious_apis, 20),
            "interesting_strings": _trim_list(analysis.interesting_strings, 20),
            "warnings": _trim_list(analysis.warnings, 20),
        },
        "campaign": {
            "id": campaign_id,
            "harness_id": harness_id,
        },
        "crash": {
            "id": crash.id,
            "crash_kind": crash.crash_kind,
            "signal": crash.signal,
            "input_path": crash.input_path,
            "input_sha256": crash.input_sha256,
            "stack_trace": crash.stack_trace,
            "stack_hash": crash.stack_hash,
            "dedup_group": crash.dedup_group,
            "reproducible": crash.reproducible,
            "suspected_type": crash.suspected_type,
            "severity_hint": crash.severity_hint,
            "repro_command": crash.repro_command,
            "notes": crash.notes,
            "log_excerpt": log_excerpt,
        },
    }


def build_crash_messages(
    artifact: Artifact,
    analysis: AnalysisResult,
    crash: Crash,
    campaign_id: str,
    harness_id: str,
    log_excerpt: str,
    prompt_type: str,
) -> tuple[str, str]:
    context = build_crash_context(artifact, analysis, crash, campaign_id, harness_id, log_excerpt, prompt_type)
    user_prompt = (
        "Explain this crash using only the available evidence. Keep the answer cautious, use impact hypothesis language, "
        "do not claim exploitability without evidence, and do not provide exploit steps or payloads.\n\n"
    )
    user_prompt += json.dumps(context, indent=2, sort_keys=True)
    return SYSTEM_PROMPT, user_prompt


def build_report_context(
    artifact: Artifact,
    analysis: AnalysisResult,
    title: str,
    scope: str,
    finding: Finding,
    crash: Crash | None,
    prompt_type: str,
) -> dict[str, object]:
    return {
        "prompt_type": prompt_type,
        "title": title,
        "scope": scope,
        "artifact": {
            "id": artifact.id,
            "filename": artifact.filename,
            "detected_type": artifact.detected_type,
            "size_bytes": artifact.size_bytes,
            "sha256": artifact.sha256,
            "workspace_path": artifact.workspace_path,
        },
        "analysis": {
            "file_format": analysis.file_format,
            "architecture": analysis.architecture,
            "platform": analysis.platform,
            "hardening": analysis.hardening,
            "imports": _trim_list(analysis.imports, 20),
            "strings": _trim_list(analysis.strings, 25),
            "suspicious_apis": _trim_list(analysis.suspicious_apis, 20),
            "interesting_strings": _trim_list(analysis.interesting_strings, 20),
            "warnings": _trim_list(analysis.warnings, 20),
        },
        "finding": {
            "id": finding.id,
            "artifact_id": finding.artifact_id,
            "crash_id": finding.crash_id,
            "title": finding.title,
            "status": finding.status,
            "severity_hint": finding.severity_hint,
            "hypothesis": finding.hypothesis,
            "evidence": _trim_list(finding.evidence, 20),
            "missing_evidence": _trim_list(finding.missing_evidence, 20),
        },
        "crash": None
        if crash is None
        else {
            "id": crash.id,
            "campaign_id": crash.campaign_id,
            "input_path": crash.input_path,
            "input_sha256": crash.input_sha256,
            "crash_kind": crash.crash_kind,
            "signal": crash.signal,
            "stack_trace": crash.stack_trace,
            "stack_hash": crash.stack_hash,
            "dedup_group": crash.dedup_group,
            "reproducible": crash.reproducible,
            "suspected_type": crash.suspected_type,
            "severity_hint": crash.severity_hint,
            "repro_command": crash.repro_command,
            "notes": crash.notes,
        },
    }


def build_report_messages(
    artifact: Artifact,
    analysis: AnalysisResult,
    title: str,
    scope: str,
    finding: Finding,
    crash: Crash | None,
    prompt_type: str,
) -> tuple[str, str]:
    context = build_report_context(artifact, analysis, title, scope, finding, crash, prompt_type)
    user_prompt = (
        "Draft evidence-first report section wording from the context below. Use cautious language only, do not claim "
        "confirmed exploitability or RCE without explicit evidence, and return JSON matching the expected report draft schema.\n\n"
    )
    user_prompt += json.dumps(context, indent=2, sort_keys=True)
    return SYSTEM_PROMPT, user_prompt


def build_diff_context(
    old_artifact: Artifact,
    new_artifact: Artifact,
    diff: object,  # PatchDiff — avoid circular import
) -> dict[str, object]:
    """Build context dict for LLM patch diff explanation."""
    d = diff  # type: ignore[assignment]
    top_candidates = sorted(
        d.root_cause_candidates or [],
        key=lambda c: float(c.get("root_cause_candidate_score", 0.0)),
        reverse=True,
    )[:5]
    return {
        "prompt_type": "patch_diff",
        "safety_note": (
            "Identify what likely changed. Do NOT generate exploit code, payloads, or attack steps. "
            "Use cautious language: 'hypothesis', 'evidence suggests', 'requires manual validation'. "
            "Suggest only safe research actions: review changed function, compare input validation, "
            "build harness, run local fuzzing, generate report."
        ),
        "old_artifact": {
            "id": old_artifact.id,
            "filename": old_artifact.filename,
            "detected_type": old_artifact.detected_type,
            "sha256": old_artifact.sha256[:16],
        },
        "new_artifact": {
            "id": new_artifact.id,
            "filename": new_artifact.filename,
            "detected_type": new_artifact.detected_type,
            "sha256": new_artifact.sha256[:16],
        },
        "diff_summary": {
            "changed_functions": getattr(d, "changed_function_count", 0),
            "added_functions": getattr(d, "added_function_count", 0),
            "removed_functions": getattr(d, "removed_function_count", 0),
            "risk_delta": getattr(d, "risk_delta", 0),
            "changed_strings_count": len(getattr(d, "changed_strings", []) or []),
            "changed_imports_count": len(getattr(d, "changed_imports", []) or []),
        },
        "top_root_cause_candidates": top_candidates,
        "changed_strings_sample": _trim_list(list(getattr(d, "changed_strings", []) or []), 10),
        "changed_imports_sample": _trim_list(list(getattr(d, "changed_imports", []) or []), 10),
        "diff_text_summary": getattr(d, "summary", ""),
    }


def build_diff_messages(
    old_artifact: Artifact,
    new_artifact: Artifact,
    diff: object,
) -> tuple[str, str]:
    context = build_diff_context(old_artifact, new_artifact, diff)
    user_prompt = (
        "You are analyzing a patch diff between two binary versions. "
        "Identify what likely changed, rank root-cause hypotheses, and suggest safe validation steps. "
        "Do NOT generate exploit code or claim confirmed exploitability. "
        "Use language like: 'hypothesis', 'evidence suggests', 'root-cause candidate', 'requires manual validation'. "
        "Return JSON with exactly: hypothesis, evidence, missing_evidence, confidence, safe_next_steps.\n\n"
    )
    user_prompt += json.dumps(context, indent=2, sort_keys=True)
    return SYSTEM_PROMPT, user_prompt
