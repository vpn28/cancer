from __future__ import annotations

import hashlib
import json
from typing import Any

from pydantic import ValidationError
from sqlmodel import select

from cancer.core.analysis import get_analysis, run_analysis
from cancer.core.artifacts import get_artifact
from cancer.core.config import Settings
from cancer.core.crashes import crash_log_excerpt, get_crash
from cancer.core.harnesses import get_harness, load_harness_files
from cancer.core.database import session_for
from cancer.core.functions import get_function
from cancer.core.models import AnalysisResult, Artifact, Crash, Function, Harness, LLMNote, PatchDiff
from cancer.llm.formatting import render_explanation
from cancer.llm.gateway import LLMProviderError, get_llm_provider
from cancer.llm.prompts import build_artifact_messages, build_crash_messages, build_diff_messages, build_function_messages, build_harness_messages
from cancer.llm.schemas import LLMExplanationPayload, LLMMessage


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _compute_input_hash(context: dict[str, Any]) -> str:
    digest = hashlib.sha256(_canonical_json(context).encode("utf-8"))
    return digest.hexdigest()


def _strip_code_fences(content: str) -> str:
    stripped = content.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if len(lines) >= 2:
            body_lines = lines[1:]
            if body_lines and body_lines[-1].strip().startswith("```"):
                body_lines = body_lines[:-1]
            stripped = "\n".join(body_lines).strip()
    return stripped


def _parse_explanation(content: str) -> LLMExplanationPayload:
    candidate = _strip_code_fences(content)
    try:
        return LLMExplanationPayload.model_validate_json(candidate)
    except ValidationError as exc:
        if "{" in candidate and "}" in candidate:
            json_candidate = candidate[candidate.find("{"): candidate.rfind("}") + 1]
            return LLMExplanationPayload.model_validate_json(json_candidate)
        raise ValueError("LLM response did not match the expected explanation schema") from exc


def _ensure_analysis(settings: Settings, artifact_id: str) -> tuple[Artifact, AnalysisResult]:
    artifact = get_artifact(settings, artifact_id)
    if artifact is None:
        raise LookupError(f"Artifact not found: {artifact_id}")

    try:
        analysis = get_analysis(settings, artifact_id)
    except LookupError:
        analysis = run_analysis(settings, artifact_id)

    return artifact, analysis


def _ensure_function_context(settings: Settings, function_id: str) -> tuple[Artifact, AnalysisResult, Function]:
    function = get_function(settings, function_id)
    if function is None:
        raise LookupError(f"Function not found: {function_id}")

    artifact, analysis = _ensure_analysis(settings, function.artifact_id)
    return artifact, analysis, function


def _ensure_harness_context(settings: Settings, harness_id: str) -> tuple[Artifact, AnalysisResult, Harness, str, str, str]:
    harness = get_harness(settings, harness_id)
    if harness is None:
        raise LookupError(f"Harness not found: {harness_id}")

    artifact, analysis = _ensure_analysis(settings, harness.artifact_id)
    bundle = load_harness_files(settings, harness)
    return artifact, analysis, harness, bundle.source_text, bundle.readme_text, bundle.build_script_text


def _ensure_crash_context(settings: Settings, crash_id: str) -> tuple[Artifact, AnalysisResult, Crash, str, str]:
    crash = get_crash(settings, crash_id)
    if crash is None:
        raise LookupError(f"Crash not found: {crash_id}")

    from cancer.core.fuzzing import get_campaign

    campaign = get_campaign(settings, crash.campaign_id)
    if campaign is None:
        raise LookupError(f"Fuzz campaign not found for crash: {crash.campaign_id}")

    artifact, analysis = _ensure_analysis(settings, campaign.artifact_id)
    return artifact, analysis, crash, campaign.id, campaign.harness_id


def _find_cached_note(settings: Settings, object_type: str, object_id: str, prompt_type: str, input_hash: str) -> LLMNote | None:
    with session_for(settings) as session:
        statement = select(LLMNote).where(
            LLMNote.object_type == object_type,
            LLMNote.object_id == object_id,
            LLMNote.prompt_type == prompt_type,
            LLMNote.input_hash == input_hash,
        )
        return session.exec(statement).first()


def _serialize_note(note: LLMNote, rendered_text: str) -> dict[str, Any]:
    data = note.model_dump()
    data["rendered_text"] = rendered_text
    return data


def _persist_note(settings: Settings, note: LLMNote) -> LLMNote:
    with session_for(settings) as session:
        session.add(note)
        session.commit()
        session.refresh(note)
        return note


def _explain_with_context(
    settings: Settings,
    object_type: str,
    object_id: str,
    prompt_type: str,
    context: dict[str, Any],
    system_prompt: str,
    user_prompt: str,
) -> LLMNote:
    input_hash = _compute_input_hash(context)

    cached_note = _find_cached_note(settings, object_type, object_id, prompt_type, input_hash)
    if cached_note is not None:
        return cached_note

    provider = get_llm_provider(settings)
    try:
        raw_response = provider.complete(
            [
                LLMMessage(role="system", content=system_prompt),
                LLMMessage(role="user", content=user_prompt),
            ]
        )
    except LLMProviderError as exc:
        raise RuntimeError(f"LLM explanation failed: {exc}") from exc

    payload = _parse_explanation(raw_response)
    note = LLMNote(
        object_type=object_type,
        object_id=object_id,
        prompt_type=prompt_type,
        input_hash=input_hash,
        hypothesis=payload.hypothesis,
        evidence=payload.evidence,
        missing_evidence=payload.missing_evidence,
        confidence=payload.confidence,
        safe_next_steps=payload.safe_next_steps,
        raw_response=raw_response,
    )
    return _persist_note(settings, note)


def explain_artifact(settings: Settings, artifact_id: str, prompt_type: str = "artifact") -> LLMNote:
    artifact, analysis = _ensure_analysis(settings, artifact_id)
    system_prompt, user_prompt = build_artifact_messages(artifact, analysis, prompt_type)
    context = {
        "artifact_id": artifact.id,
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
            "imports": analysis.imports,
            "strings": analysis.strings,
            "suspicious_apis": analysis.suspicious_apis,
            "interesting_strings": analysis.interesting_strings,
            "warnings": analysis.warnings,
        },
    }
    return _explain_with_context(
        settings=settings,
        object_type="artifact",
        object_id=artifact.id,
        prompt_type=prompt_type,
        context=context,
        system_prompt=system_prompt,
        user_prompt=user_prompt,
    )


def explain_function(settings: Settings, function_id: str, prompt_type: str = "function") -> LLMNote:
    artifact, analysis, function = _ensure_function_context(settings, function_id)
    system_prompt, user_prompt = build_function_messages(artifact, analysis, function, prompt_type)
    context = {
        "function_id": function.id,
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
            "imports": analysis.imports,
            "strings": analysis.strings,
            "suspicious_apis": analysis.suspicious_apis,
            "interesting_strings": analysis.interesting_strings,
            "warnings": analysis.warnings,
        },
        "function": {
            "id": function.id,
            "name": function.name,
            "address": function.address,
            "size_bytes": function.size_bytes,
            "calls": function.calls,
            "referenced_strings": function.referenced_strings,
            "suspicious_indicators": function.suspicious_indicators,
            "risk_score": function.risk_score,
        },
    }
    return _explain_with_context(
        settings=settings,
        object_type="function",
        object_id=function.id,
        prompt_type=prompt_type,
        context=context,
        system_prompt=system_prompt,
        user_prompt=user_prompt,
    )


def explain_harness(settings: Settings, harness_id: str, prompt_type: str = "harness") -> LLMNote:
    artifact, analysis, harness, source_text, readme_text, build_script_text = _ensure_harness_context(settings, harness_id)
    system_prompt, user_prompt = build_harness_messages(
        artifact,
        analysis,
        harness,
        source_text,
        readme_text,
        build_script_text,
        prompt_type,
    )
    context = {
        "harness_id": harness.id,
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
            "imports": analysis.imports,
            "strings": analysis.strings,
            "suspicious_apis": analysis.suspicious_apis,
            "interesting_strings": analysis.interesting_strings,
            "warnings": analysis.warnings,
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
    return _explain_with_context(
        settings=settings,
        object_type="harness",
        object_id=harness.id,
        prompt_type=prompt_type,
        context=context,
        system_prompt=system_prompt,
        user_prompt=user_prompt,
    )


def explain_crash(settings: Settings, crash_id: str, prompt_type: str = "crash") -> LLMNote:
    artifact, analysis, crash, campaign_id, harness_id = _ensure_crash_context(settings, crash_id)
    log_excerpt = crash_log_excerpt(settings, crash)
    system_prompt, user_prompt = build_crash_messages(
        artifact,
        analysis,
        crash,
        campaign_id,
        harness_id,
        log_excerpt,
        prompt_type,
    )
    context = {
        "crash_id": crash.id,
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
            "imports": analysis.imports,
            "strings": analysis.strings,
            "suspicious_apis": analysis.suspicious_apis,
            "interesting_strings": analysis.interesting_strings,
            "warnings": analysis.warnings,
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
    return _explain_with_context(
        settings=settings,
        object_type="crash",
        object_id=crash.id,
        prompt_type=prompt_type,
        context=context,
        system_prompt=system_prompt,
        user_prompt=user_prompt,
    )


def list_notes(settings: Settings, object_type: str, object_id: str) -> list[LLMNote]:
    with session_for(settings) as session:
        statement = (
            select(LLMNote)
            .where(LLMNote.object_type == object_type, LLMNote.object_id == object_id)
            .order_by(LLMNote.created_at.desc())
        )
        return list(session.exec(statement).all())


def render_note(note: LLMNote) -> str:
    confidence = note.confidence if note.confidence in {"low", "medium", "high"} else "low"
    payload = LLMExplanationPayload(
        hypothesis=note.hypothesis,
        evidence=note.evidence,
        missing_evidence=note.missing_evidence,
        confidence=confidence,
        safe_next_steps=note.safe_next_steps,
    )
    return render_explanation(payload)


def note_to_read(note: LLMNote) -> dict[str, Any]:
    return _serialize_note(note, render_note(note))


# ---------------------------------------------------------------------------
# Diff explanation
# ---------------------------------------------------------------------------


def explain_diff(settings: Settings, diff_id: str) -> LLMNote:
    """Generate an evidence-first patch diff explanation and persist it."""
    from cancer.core.diff import get_diff, _persist_diff  # avoid circular import

    diff = get_diff(settings, diff_id)
    if diff is None:
        raise LookupError(f"Diff not found: {diff_id}")
    if diff.status not in ("completed",):
        raise ValueError(f"Diff must be in 'completed' status before explaining (current: {diff.status})")

    old_artifact = get_artifact(settings, diff.old_artifact_id)
    new_artifact = get_artifact(settings, diff.new_artifact_id)
    if old_artifact is None:
        raise LookupError(f"Old artifact not found: {diff.old_artifact_id}")
    if new_artifact is None:
        raise LookupError(f"New artifact not found: {diff.new_artifact_id}")

    context: dict[str, Any] = {
        "diff_id": diff.id,
        "old_artifact": old_artifact.filename,
        "new_artifact": new_artifact.filename,
        "changed_functions": diff.changed_function_count,
        "added_functions": diff.added_function_count,
        "removed_functions": diff.removed_function_count,
        "risk_delta": diff.risk_delta,
        "root_cause_candidates": diff.root_cause_candidates[:5],
        "changed_strings": diff.changed_strings[:20],
        "added_imports": diff.added_imports[:15],
        "removed_imports": diff.removed_imports[:15],
    }
    input_hash = _compute_input_hash(context)

    cached = _find_cached_note(settings, "diff", diff.id, "diff", input_hash)
    if cached is not None:
        return cached

    system_prompt, user_prompt = build_diff_messages(diff, old_artifact, new_artifact)

    # Try LLM; fall back gracefully
    provider = get_llm_provider(settings)
    try:
        raw_response = provider.complete(
            [
                LLMMessage(role="system", content=system_prompt),
                LLMMessage(role="user", content=user_prompt),
            ]
        )
        payload = _parse_explanation(raw_response)
    except (LLMProviderError, RuntimeError, ValueError):
        fallback = _fallback_diff_explanation(diff, old_artifact, new_artifact)
        raw_response = ""
        payload = fallback

    note = LLMNote(
        object_type="diff",
        object_id=diff.id,
        prompt_type="diff",
        input_hash=input_hash,
        hypothesis=payload.hypothesis,
        evidence=payload.evidence,
        missing_evidence=payload.missing_evidence,
        confidence=payload.confidence,
        safe_next_steps=payload.safe_next_steps,
        raw_response=raw_response,
    )
    note = _persist_note(settings, note)

    # Store llm_note_id back on the diff
    if diff.llm_note_id != note.id:
        diff.llm_note_id = note.id
        diff.touch()
        _persist_diff(settings, diff)

    return note


def _fallback_diff_explanation(diff: PatchDiff, old_artifact: Artifact, new_artifact: Artifact) -> LLMExplanationPayload:
    candidates = [c.get("name", "unknown") for c in diff.root_cause_candidates[:3]]
    evidence = [
        f"Old artifact: {old_artifact.filename}",
        f"New artifact: {new_artifact.filename}",
        f"Changed functions: {diff.changed_function_count}",
        f"Added functions: {diff.added_function_count}",
        f"Removed functions: {diff.removed_function_count}",
        f"Risk delta: {diff.risk_delta:+d}",
    ]
    if candidates:
        evidence.append(f"Top root-cause candidates: {', '.join(candidates)}")
    if diff.changed_strings:
        evidence.append(f"Changed strings (sample): {', '.join(diff.changed_strings[:3])}")
    if diff.added_imports:
        evidence.append(f"Added imports: {', '.join(diff.added_imports[:5])}")
    if diff.removed_imports:
        evidence.append(f"Removed imports: {', '.join(diff.removed_imports[:5])}")
    return LLMExplanationPayload(
        hypothesis=(
            f"The patch between {old_artifact.filename} and {new_artifact.filename} "
            f"likely addresses changes in {diff.changed_function_count} function(s). "
            f"Root-cause candidates (requires manual validation): {', '.join(candidates) if candidates else 'none identified'}."
        ),
        evidence=evidence,
        missing_evidence=[
            "LLM provider disabled; this is a deterministic fallback summary.",
            "Decompiled comparison not available without Ghidra.",
            "Exploit risk cannot be assessed from this evidence alone.",
        ],
        confidence="low",
        safe_next_steps=[
            "Review each root-cause candidate function manually.",
            "Run Ghidra analysis on both artifacts for decompiled diff.",
            "Build and run a harness against the patched version.",
            "Generate a report to document evidence.",
        ],
    )
