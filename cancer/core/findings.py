from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sqlmodel import select

from cancer.core.analysis import get_analysis, run_analysis
from cancer.core.artifacts import get_artifact
from cancer.core.config import Settings
from cancer.core.crashes import get_crash
from cancer.core.database import load_project, session_for
from cancer.core.fuzzing import get_campaign
from cancer.core.models import Artifact, Crash, Finding


FINDING_STATUSES = {"suspicious", "investigating", "root_cause_candidate", "confirmed", "report_ready", "archived"}


@dataclass(frozen=True)
class FindingCollectionResult:
    items: list[Finding]
    warnings: list[str]


def _require_project(settings: Settings) -> None:
    if load_project(settings) is None:
        raise ValueError("No Cancer project found in this workspace. Run `cancer init <project-name>` first.")


def _ensure_analysis(settings: Settings, artifact_id: str):
    artifact = get_artifact(settings, artifact_id)
    if artifact is None:
        raise LookupError(f"Artifact not found: {artifact_id}")
    try:
        analysis = get_analysis(settings, artifact_id)
    except LookupError:
        analysis = run_analysis(settings, artifact_id)
    return artifact, analysis


def _finding_query(settings: Settings, artifact_id: str, crash_id: str | None) -> Finding | None:
    with session_for(settings) as session:
        statement = select(Finding).where(Finding.artifact_id == artifact_id)
        if crash_id is None:
            statement = statement.where(Finding.crash_id.is_(None))
        else:
            statement = statement.where(Finding.crash_id == crash_id)
        return session.exec(statement).first()


def _persist_finding(settings: Settings, finding: Finding) -> Finding:
    with session_for(settings) as session:
        session.add(finding)
        session.commit()
        session.refresh(finding)
        return finding


def _artifact_evidence(artifact: Artifact, analysis) -> tuple[str, list[str], list[str], str, str]:
    evidence: list[str] = [
        f"Artifact: {artifact.filename}",
        f"Workspace path: {artifact.workspace_path}",
        f"File format: {analysis.file_format}",
        f"Architecture: {analysis.architecture}",
        f"Platform: {analysis.platform}",
    ]
    evidence.extend(f"Suspicious API: {item}" for item in analysis.suspicious_apis[:10])
    evidence.extend(f"Interesting string: {item}" for item in analysis.interesting_strings[:10])
    evidence.extend(f"Warning: {item}" for item in analysis.warnings[:10])
    title = f"Artifact review: {artifact.filename}"
    severity_hint = "high" if analysis.suspicious_apis else "medium" if analysis.interesting_strings else "unknown"
    hypothesis = (
        "The evidence suggests this artifact merits additional review as a potentially risky binary component, "
        "but the current analysis does not confirm exploitability or root cause."
    )
    missing_evidence = [
        "No crash reproduction has been linked yet.",
        "No function-level or manual debugger validation has confirmed the root cause.",
    ]
    return title, evidence, missing_evidence, hypothesis, severity_hint


def _crash_evidence(settings: Settings, crash: Crash, artifact: Artifact, analysis) -> tuple[str, list[str], list[str], str, str]:
    evidence: list[str] = [
        f"Crash input: {crash.input_path}",
        f"Crash kind: {crash.crash_kind}",
        f"Signal: {crash.signal or 'none'}",
        f"Dedup group: {crash.dedup_group}",
        f"Suspected type: {crash.suspected_type}",
        f"Severity hint: {crash.severity_hint}",
    ]
    if crash.stack_trace:
        evidence.append(f"Stack trace: {crash.stack_trace.splitlines()[0]}")
    if crash.repro_command:
        evidence.append(f"Repro command: {crash.repro_command}")
    if crash.notes:
        evidence.append(f"Import notes: {crash.notes}")
    title = f"Crash triage: {crash.suspected_type.replace('_', ' ')}"
    severity_hint = crash.severity_hint or "unknown"
    hypothesis = (
        "The crash evidence suggests a suspected memory corruption or parser handling issue, but the root cause remains "
        "a hypothesis until the crash is reproduced under debugger or sanitizer-backed validation."
    )
    missing_evidence = [
        "No confirmed root cause stack annotation is available.",
        "No patched-build validation has ruled out a false positive.",
    ]
    return title, evidence, missing_evidence, hypothesis, severity_hint


def _status_for_finding(severity_hint: str, crash: Crash | None) -> str:
    if crash is not None and crash.suspected_type in {"uaf_candidate", "oob_write_candidate", "heap_corruption_candidate"}:
        return "root_cause_candidate"
    if severity_hint in {"high", "medium"}:
        return "investigating"
    return "suspicious"


def create_finding_from_artifact(settings: Settings, artifact_id: str) -> Finding:
    _require_project(settings)
    artifact, analysis = _ensure_analysis(settings, artifact_id)
    existing = _finding_query(settings, artifact.id, None)
    if existing is not None:
        return existing

    title, evidence, missing_evidence, hypothesis, severity_hint = _artifact_evidence(artifact, analysis)
    finding = Finding(
        artifact_id=artifact.id,
        crash_id=None,
        title=title,
        status=_status_for_finding(severity_hint, None),
        severity_hint=severity_hint,
        hypothesis=hypothesis,
        evidence=evidence,
        missing_evidence=missing_evidence,
    )
    return _persist_finding(settings, finding)


def create_finding_from_crash(settings: Settings, crash_id: str) -> Finding:
    _require_project(settings)
    crash = get_crash(settings, crash_id)
    if crash is None:
        raise LookupError(f"Crash not found: {crash_id}")

    campaign = get_campaign(settings, crash.campaign_id)
    if campaign is None:
        raise LookupError(f"Fuzz campaign not found for crash: {crash.campaign_id}")

    artifact, analysis = _ensure_analysis(settings, campaign.artifact_id)
    existing = _finding_query(settings, artifact.id, crash.id)
    if existing is not None:
        return existing

    title, evidence, missing_evidence, hypothesis, severity_hint = _crash_evidence(settings, crash, artifact, analysis)
    finding = Finding(
        artifact_id=artifact.id,
        crash_id=crash.id,
        title=title,
        status=_status_for_finding(severity_hint, crash),
        severity_hint=severity_hint,
        hypothesis=hypothesis,
        evidence=evidence,
        missing_evidence=missing_evidence,
    )
    return _persist_finding(settings, finding)


def list_findings(settings: Settings) -> FindingCollectionResult:
    _require_project(settings)
    with session_for(settings) as session:
        statement = select(Finding).order_by(Finding.created_at.desc())
        items = list(session.exec(statement).all())
    return FindingCollectionResult(items=items, warnings=[])


def get_finding(settings: Settings, finding_id: str) -> Finding | None:
    _require_project(settings)
    with session_for(settings) as session:
        statement = select(Finding).where(Finding.id == finding_id)
        return session.exec(statement).first()


def finding_to_read(finding: Finding) -> dict[str, object]:
    return finding.model_dump()
