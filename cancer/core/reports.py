from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sqlmodel import select

from cancer.core.analysis import get_analysis, run_analysis
from cancer.core.artifacts import get_artifact
from cancer.core.config import Settings
from cancer.core.crashes import get_crash
from cancer.core.database import load_project, session_for
from cancer.core.logging import get_logger
from cancer.core.findings import create_finding_from_artifact, create_finding_from_crash, get_finding, list_findings
from cancer.core.models import Artifact, Crash, Finding, Report, utc_now
from cancer.core.fuzzing import get_campaign
from cancer.core.paths import cancer_path, cancer_record_path, cancer_record_relative_path
from cancer.llm.reports import draft_report

logger = get_logger(__name__)


@dataclass(frozen=True)
class ReportCollectionResult:
    items: list[Report]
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


def _report_dir(settings: Settings, report_id: str) -> Path:
    return cancer_path(settings, ".cancer", "reports", report_id)


def _report_markdown_path(settings: Settings, report_id: str) -> Path:
    return _report_dir(settings, report_id) / "report.md"


def _report_html_path(settings: Settings, report_id: str) -> Path:
    return _report_dir(settings, report_id) / "report.html"


def _relative_workspace_path(settings: Settings, path: Path) -> str:
    return cancer_record_relative_path(settings, path)


def _read_text(path: Path) -> str:
    if not path.exists():
        return ""
    return path.read_text(encoding="utf-8", errors="ignore")


def _find_report(settings: Settings, report_id: str) -> Report | None:
    with session_for(settings) as session:
        statement = select(Report).where(Report.id == report_id)
        return session.exec(statement).first()


def _persist_report(settings: Settings, report: Report) -> Report:
    with session_for(settings) as session:
        session.add(report)
        session.commit()
        session.refresh(report)
        return report


def _read_linked_crash(settings: Settings, finding: Finding) -> Crash | None:
    if finding.crash_id is None:
        return None
    return get_crash(settings, finding.crash_id)


def _mark_finding_report_ready(settings: Settings, finding: Finding) -> Finding:
    finding.status = "report_ready"
    finding.updated_at = utc_now()
    with session_for(settings) as session:
        session.add(finding)
        session.commit()
        session.refresh(finding)
        return finding


def _render_html(report_title: str, markdown_text: str) -> str:
    escaped = (
        markdown_text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8' />"
        f"<title>{report_title}</title></head><body><pre style='white-space: pre-wrap;'>"
        f"{escaped}</pre></body></html>"
    )


def _build_section_list(items: list[str], empty_message: str) -> str:
    if not items:
        return f"- {empty_message}"
    return "\n".join(f"- {item}" for item in items)


def _finding_for_artifact(settings: Settings, artifact: Artifact, analysis) -> Finding:
    finding = create_finding_from_artifact(settings, artifact.id)
    if not finding.hypothesis:
        finding.hypothesis = (
            "The evidence suggests this artifact deserves review, but the current analysis is not enough to confirm a root cause."
        )
    return finding


def _finding_for_crash(settings: Settings, crash: Crash, artifact: Artifact, analysis) -> Finding:
    return create_finding_from_crash(settings, crash.id)


def _source_from_inputs(settings: Settings, artifact_id: str | None, crash_id: str | None, finding_id: str | None) -> tuple[Artifact, object, Finding, Crash | None]:
    if sum(1 for item in (artifact_id, crash_id, finding_id) if item is not None) != 1:
        raise ValueError("Provide exactly one of artifact_id, crash_id, or finding_id")

    if finding_id is not None:
        finding = get_finding(settings, finding_id)
        if finding is None:
            raise LookupError(f"Finding not found: {finding_id}")
        artifact, analysis = _ensure_analysis(settings, finding.artifact_id)
        crash = _read_linked_crash(settings, finding)
        return artifact, analysis, finding, crash

    if crash_id is not None:
        crash = get_crash(settings, crash_id)
        if crash is None:
            raise LookupError(f"Crash not found: {crash_id}")
        campaign = get_campaign(settings, crash.campaign_id)
        if campaign is None:
            raise LookupError(f"Fuzz campaign not found for crash: {crash.campaign_id}")
        artifact, analysis = _ensure_analysis(settings, campaign.artifact_id)
        finding = _finding_for_crash(settings, crash, artifact, analysis)
        return artifact, analysis, finding, crash

    artifact, analysis = _ensure_analysis(settings, artifact_id or "")
    finding = _finding_for_artifact(settings, artifact, analysis)
    return artifact, analysis, finding, None


def _build_scope_text(artifact: Artifact, finding: Finding, crash: Crash | None) -> str:
    parts = [f"Artifact {artifact.filename} ({artifact.id})", f"Finding {finding.id}"]
    if crash is not None:
        parts.append(f"Crash {crash.id}")
    return "; ".join(parts)


def _build_timeline(artifact: Artifact, finding: Finding, crash: Crash | None) -> list[str]:
    timeline = [f"{artifact.created_at.isoformat()} - Artifact ingested or selected for review."]
    if crash is not None:
        timeline.append(f"{crash.created_at.isoformat()} - Crash imported from campaign {crash.campaign_id}.")
    timeline.append(f"{finding.created_at.isoformat()} - Finding created or reused for report generation.")
    timeline.append("Report generated after evidence review.")
    return timeline


def _build_reproduction_notes(crash: Crash | None) -> str:
    if crash is None:
        return "No confirmed reproduction command is available. Recreate the issue only in an authorized local or lab environment."
    if crash.repro_command:
        return f"Observed repro command hint: {crash.repro_command}. Validate only in the authorized workspace environment."
    return "No confirmed reproduction command is available. Re-run the fuzz campaign and debugger-backed triage only in the authorized workspace environment."


def _build_report_markdown(
    title: str,
    summary: str,
    scope: str,
    artifact: Artifact,
    finding: Finding,
    crash: Crash | None,
    evidence: list[str],
    root_cause_hypothesis: str,
    impact_hypothesis: str,
    missing_evidence: list[str],
    reproduction_notes: str,
    mitigation: str,
    timeline: list[str],
    appendix: list[str],
) -> str:
    artifact_lines = [
        f"- Artifact ID: {artifact.id}",
        f"- Filename: {artifact.filename}",
        f"- Workspace Path: {artifact.workspace_path}",
        f"- SHA256: {artifact.sha256}",
    ]
    if crash is not None:
        artifact_lines.extend(
            [
                f"- Crash ID: {crash.id}",
                f"- Crash Kind: {crash.crash_kind}",
                f"- Signal: {crash.signal or 'none'}",
                f"- Dedup Group: {crash.dedup_group}",
            ]
        )
    return (
        f"# {title}\n\n"
        f"## Summary\n\n{summary}\n\n"
        f"## Scope\n\n{scope}\n\n"
        f"## Affected Artifact\n\n{chr(10).join(artifact_lines)}\n\n"
        f"## Evidence\n\n{_build_section_list(evidence, 'No evidence recorded.') }\n\n"
        f"## Root Cause Hypothesis\n\n{root_cause_hypothesis}\n\n"
        f"## Impact Hypothesis\n\n{impact_hypothesis}\n\n"
        f"## Missing Evidence\n\n{_build_section_list(missing_evidence, 'No missing evidence recorded.') }\n\n"
        f"## Reproduction Notes\n\n{reproduction_notes}\n\n"
        f"## Mitigation\n\n{mitigation}\n\n"
        f"## Timeline\n\n{_build_section_list(timeline, 'No timeline events recorded.') }\n\n"
        f"## Appendix\n\n{_build_section_list(appendix, 'No appendix items recorded.') }\n"
    )


def _deterministic_report(
    artifact: Artifact,
    analysis,
    finding: Finding,
    crash: Crash | None,
) -> tuple[str, str, str, list[str], str, str, list[str], str, str, list[str], str, str, list[str]]:
    title = finding.title
    summary = (
        f"Evidence suggests a {finding.severity_hint} severity issue for {artifact.filename}. "
        "The report is intentionally cautious and does not claim exploitability without more validation."
    )
    scope = _build_scope_text(artifact, finding, crash)
    evidence = list(finding.evidence)
    if crash is not None:
        evidence.extend(
            [
                f"Crash input: {crash.input_path}",
                f"Crash type: {crash.crash_kind}",
                f"Crash signal: {crash.signal or 'none'}",
            ]
        )
        if crash.stack_trace:
            evidence.append(f"Stack trace excerpt: {crash.stack_trace.splitlines()[0]}")
    root_cause_hypothesis = finding.hypothesis or "The evidence suggests a suspected parser or memory-safety issue that requires further validation."
    if crash is not None:
        root_cause_hypothesis = (
            f"{root_cause_hypothesis} The linked crash evidence suggests a root cause candidate, but it remains unconfirmed."
        )
    impact_hypothesis = (
        "The issue may cause process failure, denial of service, or memory corruption symptoms. "
        "No confirmed exploitability is claimed in this report."
    )
    if crash is not None and crash.severity_hint == "high":
        impact_hypothesis = (
            "The crash pattern suggests a potentially serious memory safety problem that could affect stability or, in some cases, security posture. "
            "This remains a hypothesis pending further validation."
        )
    missing_evidence = list(finding.missing_evidence)
    if crash is not None:
        missing_evidence.extend(
            [
                "No fully controlled debugger session is attached to the report yet.",
                "No patched-build regression has ruled out alternate root causes.",
            ]
        )
    reproduction_notes = _build_reproduction_notes(crash)
    mitigation = (
        "Review the parser or input-handling path, add bounds and error-path validation, and re-test the affected workflow "
        "in the authorized workspace before making any external-facing claims."
    )
    timeline = _build_timeline(artifact, finding, crash)
    appendix = [
        f"Finding ID: {finding.id}",
        f"Artifact ID: {artifact.id}",
        f"Finding status: {finding.status}",
    ]
    if crash is not None:
        appendix.append(f"Crash ID: {crash.id}")
    appendix.extend(
        [
            f"Analysis file format: {analysis.file_format}",
            f"Analysis architecture: {analysis.architecture}",
        ]
    )
    return (
        title,
        summary,
        scope,
        evidence,
        root_cause_hypothesis,
        impact_hypothesis,
        missing_evidence,
        reproduction_notes,
        mitigation,
        timeline,
        appendix,
    )


def _save_report_files(
    settings: Settings,
    report_id: str,
    markdown_text: str,
    html_text: str | None,
) -> tuple[str, str | None]:
    report_dir = _report_dir(settings, report_id)
    report_dir.mkdir(parents=True, exist_ok=True)
    markdown_path = _report_markdown_path(settings, report_id)
    markdown_path.write_text(markdown_text, encoding="utf-8")
    html_path_text = None
    if html_text is not None:
        html_path = _report_html_path(settings, report_id)
        html_path.write_text(html_text, encoding="utf-8")
        html_path_text = _relative_workspace_path(settings, html_path)
    return _relative_workspace_path(settings, markdown_path), html_path_text


def _load_report_text(settings: Settings, report: Report) -> tuple[str, str | None]:
    markdown_text = _read_text(cancer_record_path(settings, report.path))
    html_path = _report_html_path(settings, report.id)
    html_text = _read_text(html_path) if html_path.exists() else None
    return markdown_text, html_text


def _generate_diff_report(settings: Settings, diff_id: str, report_format: str) -> Report:
    """Build a minimal markdown report summarising a patch diff result."""
    from cancer.core.diff import get_diff

    diff = get_diff(settings, diff_id)
    if diff is None:
        raise LookupError(f"Diff not found: {diff_id}")
    if diff.status != "completed":
        raise ValueError(f"Diff must be completed before generating a report (status={diff.status})")

    old_artifact = get_artifact(settings, diff.old_artifact_id)
    new_artifact = get_artifact(settings, diff.new_artifact_id)
    old_name = old_artifact.filename if old_artifact else diff.old_artifact_id
    new_name = new_artifact.filename if new_artifact else diff.new_artifact_id

    candidates_md = ""
    if diff.root_cause_candidates:
        rows = []
        for c in diff.root_cause_candidates[:10]:
            rows.append(
                f"| `{c.get('name', 'unknown')}` | {c.get('rcc_score', 0):.2f} | "
                f"{c.get('similarity', 1.0):.2f} | {c.get('risk_old', 0)} → {c.get('risk_new', 0)} |"
            )
        candidates_md = (
            "\n## Root-Cause Candidates\n\n"
            "| Function | RCC Score | Similarity | Risk Change |\n"
            "|---|---|---|---|\n"
            + "\n".join(rows)
            + "\n\n> Hypothesis only — requires manual validation. Does not confirm exploitability.\n"
        )

    changed_strings_md = ""
    if diff.changed_strings:
        items = "\n".join(f"- `{s}`" for s in diff.changed_strings[:20])
        changed_strings_md = f"\n## Changed Strings\n\n{items}\n"

    imports_md = ""
    if diff.added_imports or diff.removed_imports:
        added = "\n".join(f"- `{i}` (added)" for i in diff.added_imports[:15])
        removed = "\n".join(f"- `{i}` (removed)" for i in diff.removed_imports[:15])
        imports_md = f"\n## Import Changes\n\n{added}\n{removed}\n"

    title = f"Patch Diff Report: {old_name} → {new_name}"
    markdown_text = f"""# {title}

> **Safety notice**: This report summarises evidence from automated static analysis.
> All findings are hypotheses and require manual validation.
> This report does not confirm exploitability or vulnerability severity.

## Summary

| Metric | Value |
|---|---|
| Old artifact | `{old_name}` |
| New artifact | `{new_name}` |
| Status | {diff.status} |
| Changed functions | {diff.changed_function_count} |
| Added functions | {diff.added_function_count} |
| Removed functions | {diff.removed_function_count} |
| Unchanged functions | {diff.unchanged_function_count} |
| Risk delta | {diff.risk_delta:+d} |
| Created | {diff.created_at.isoformat()} |
| Updated | {diff.updated_at.isoformat()} |

{candidates_md}
{changed_strings_md}
{imports_md}

---
*Generated by Cancer patch-diff engine. Evidence suggests, does not confirm.*
"""
    html_text = _render_html(title, markdown_text) if report_format == "html" else None

    report = Report(
        finding_id=None,
        artifact_id=diff.old_artifact_id,
        crash_id=None,
        format=report_format,
        path="",
        title=title,
    )
    report.path, _ = _save_report_files(settings, report.id, markdown_text, html_text)
    saved = _persist_report(settings, report)
    logger.info(
        "report.generate_diff report_id=%s diff_id=%s format=%s",
        saved.id,
        diff_id,
        report_format,
    )

    # Link report to diff
    diff.report_id = saved.id
    diff.touch()
    from cancer.core.diff import _persist_diff
    _persist_diff(settings, diff)

    return saved


def generate_report(
    settings: Settings,
    artifact_id: str | None = None,
    crash_id: str | None = None,
    finding_id: str | None = None,
    diff_id: str | None = None,
    report_format: str = "markdown",
) -> Report:
    _require_project(settings)

    if diff_id is not None:
        return _generate_diff_report(settings, diff_id, report_format)

    artifact, analysis, finding, crash = _source_from_inputs(settings, artifact_id, crash_id, finding_id)

    if finding.status != "report_ready":
        finding = _mark_finding_report_ready(settings, finding)

    draft = None
    try:
        draft = draft_report(settings, artifact, analysis, finding.title, _build_scope_text(artifact, finding, crash), finding, crash, prompt_type="report")
    except Exception:
        draft = None

    if draft is not None:
        title = draft.title or finding.title
        summary = draft.summary
        scope = draft.scope
        evidence = draft.evidence or finding.evidence
        root_cause_hypothesis = draft.root_cause_hypothesis
        impact_hypothesis = draft.impact_hypothesis
        missing_evidence = draft.missing_evidence or finding.missing_evidence
        reproduction_notes = draft.reproduction_notes
        mitigation = draft.mitigation
        timeline = draft.timeline or _build_timeline(artifact, finding, crash)
        appendix = draft.appendix
    else:
        title, summary, scope, evidence, root_cause_hypothesis, impact_hypothesis, missing_evidence, reproduction_notes, mitigation, timeline, appendix = _deterministic_report(artifact, analysis, finding, crash)

    markdown_text = _build_report_markdown(
        title,
        summary,
        scope,
        artifact,
        finding,
        crash,
        evidence,
        root_cause_hypothesis,
        impact_hypothesis,
        missing_evidence,
        reproduction_notes,
        mitigation,
        timeline,
        appendix,
    )
    html_text = _render_html(title, markdown_text) if report_format == "html" else None

    report = Report(
        finding_id=finding.id,
        artifact_id=artifact.id,
        crash_id=crash.id if crash is not None else None,
        format=report_format,
        path="",
        title=title,
    )
    report.path, _ = _save_report_files(settings, report.id, markdown_text, html_text)
    saved = _persist_report(settings, report)
    logger.info("report.generate report_id=%s artifact_id=%s crash_id=%s finding_id=%s format=%s", saved.id, saved.artifact_id, saved.crash_id, saved.finding_id, saved.format)
    return saved


def list_reports(settings: Settings) -> ReportCollectionResult:
    _require_project(settings)
    with session_for(settings) as session:
        statement = select(Report).order_by(Report.created_at.desc())
        items = list(session.exec(statement).all())
    return ReportCollectionResult(items=items, warnings=[])


def get_report(settings: Settings, report_id: str) -> dict[str, object] | None:
    _require_project(settings)
    report = _find_report(settings, report_id)
    if report is None:
        return None
    markdown_text, html_text = _load_report_text(settings, report)
    report_dict = report.model_dump()
    report_dict["markdown_text"] = markdown_text
    report_dict["html_text"] = html_text
    return report_dict


def report_to_read(settings: Settings, report: Report) -> dict[str, object]:
    markdown_text, html_text = _load_report_text(settings, report)
    data = report.model_dump()
    data["markdown_text"] = markdown_text
    data["html_text"] = html_text
    return data
