"""cancer.core.diff — patch diffing for authorized defensive research.

This module implements a layered best-effort function-matching strategy without
requiring BinDiff, Diaphora, or any external diffing tool.

Matching layers (applied in order):
  1. Exact normalised function name
  2. Identical entry address (same architecture/layout)
  3. Shared referenced-strings overlap (Jaccard ≥ 0.30)
  4. Shared callee/caller overlap (Jaccard ≥ 0.30)
  5. Decompiled-preview text similarity (SequenceMatcher ≥ 0.50)
  6. Fuzzy name similarity (SequenceMatcher ≥ 0.70)

Safety note: This module identifies changed code areas only. It does not
generate exploit code, weaponized payloads, or public-target attack steps.
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from typing import Literal
from uuid import uuid4

from sqlmodel import select

from cancer.core.analysis import get_analysis, run_analysis
from cancer.core.artifacts import get_artifact
from cancer.core.config import Settings
from cancer.core.database import load_project, session_for
from cancer.core.functions import list_functions
from cancer.core.logging import get_logger
from cancer.core.models import AnalysisResult, Artifact, Function, PatchDiff, utc_now
from cancer.core.paths import cancer_path

logger = get_logger(__name__)

ChangeType = Literal["added", "removed", "modified", "renamed", "unchanged"]


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


@dataclass
class ChangedFunction:
    old_function_id: str | None
    new_function_id: str | None
    old_name: str
    new_name: str
    old_address: str
    new_address: str
    similarity_score: float
    change_type: ChangeType
    old_risk_score: int
    new_risk_score: int
    risk_delta: int
    changed_calls: list[str]
    changed_strings: list[str]
    old_decompiled_preview: str | None
    new_decompiled_preview: str | None
    evidence: list[str]
    root_cause_candidate_score: float = 0.0

    def to_dict(self) -> dict[str, object]:
        return {
            "old_function_id": self.old_function_id,
            "new_function_id": self.new_function_id,
            "old_name": self.old_name,
            "new_name": self.new_name,
            "old_address": self.old_address,
            "new_address": self.new_address,
            "similarity_score": round(self.similarity_score, 4),
            "change_type": self.change_type,
            "old_risk_score": self.old_risk_score,
            "new_risk_score": self.new_risk_score,
            "risk_delta": self.risk_delta,
            "changed_calls": self.changed_calls,
            "changed_strings": self.changed_strings,
            "old_decompiled_preview": self.old_decompiled_preview,
            "new_decompiled_preview": self.new_decompiled_preview,
            "evidence": self.evidence,
            "root_cause_candidate_score": round(self.root_cause_candidate_score, 4),
        }

    @classmethod
    def from_dict(cls, d: dict[str, object]) -> "ChangedFunction":
        return cls(
            old_function_id=d.get("old_function_id"),  # type: ignore[arg-type]
            new_function_id=d.get("new_function_id"),  # type: ignore[arg-type]
            old_name=str(d.get("old_name", "")),
            new_name=str(d.get("new_name", "")),
            old_address=str(d.get("old_address", "")),
            new_address=str(d.get("new_address", "")),
            similarity_score=float(d.get("similarity_score", 0.0)),
            change_type=str(d.get("change_type", "modified")),  # type: ignore[arg-type]
            old_risk_score=int(d.get("old_risk_score", 0)),
            new_risk_score=int(d.get("new_risk_score", 0)),
            risk_delta=int(d.get("risk_delta", 0)),
            changed_calls=list(d.get("changed_calls", [])),  # type: ignore[arg-type]
            changed_strings=list(d.get("changed_strings", [])),  # type: ignore[arg-type]
            old_decompiled_preview=d.get("old_decompiled_preview"),  # type: ignore[arg-type]
            new_decompiled_preview=d.get("new_decompiled_preview"),  # type: ignore[arg-type]
            evidence=list(d.get("evidence", [])),  # type: ignore[arg-type]
            root_cause_candidate_score=float(d.get("root_cause_candidate_score", 0.0)),
        )


@dataclass
class DiffResult:
    diff_id: str
    old_artifact_id: str
    new_artifact_id: str
    changed_functions: list[ChangedFunction]
    changed_strings: list[str]
    added_strings: list[str]
    removed_strings: list[str]
    changed_imports: list[str]
    added_imports: list[str]
    removed_imports: list[str]
    risk_delta: int
    root_cause_candidates: list[dict[str, object]]
    summary: str
    warnings: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Helper utilities
# ---------------------------------------------------------------------------


def _normalise_name(name: str) -> str:
    """Remove common compiler suffixes for name matching."""
    name = name.strip()
    # Strip thunk_ / sub_ prefix + hex suffix
    name = re.sub(r"^(thunk_|sub_|_?nullsub_?|j_)([0-9a-fA-F]+)$", r"\2", name)
    return name.lower()


def _jaccard(a: list[str] | set[str], b: list[str] | set[str]) -> float:
    sa, sb = set(a), set(b)
    if not sa and not sb:
        return 1.0
    intersection = sa & sb
    union = sa | sb
    return len(intersection) / len(union) if union else 0.0


def _text_similarity(a: str | None, b: str | None) -> float:
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a, b).ratio()


def _name_similarity(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, _normalise_name(a), _normalise_name(b)).ratio()


def _list_delta(old: list[str], new: list[str]) -> tuple[list[str], list[str], list[str]]:
    """Return (added, removed, changed) where 'changed' = still present but different ordering."""
    old_set, new_set = set(old), set(new)
    added = sorted(new_set - old_set)
    removed = sorted(old_set - new_set)
    # "changed" here = items that appear in both but may vary; for display
    # we just return empty (callers decide what counts as changed).
    return added, removed, []


# ---------------------------------------------------------------------------
# Matching engine
# ---------------------------------------------------------------------------


def _match_functions(
    old_fns: list[Function], new_fns: list[Function]
) -> list[ChangedFunction]:
    """Return a best-effort matched list of ChangedFunction records."""
    old_remaining = list(old_fns)
    new_remaining = list(new_fns)
    matches: list[ChangedFunction] = []

    # ------------------------------------------------------------------
    # Layer 1: Exact normalised name match
    # ------------------------------------------------------------------
    old_by_name: dict[str, Function] = {}
    for fn in old_remaining:
        key = _normalise_name(fn.name)
        if key and key not in old_by_name:
            old_by_name[key] = fn

    new_by_name: dict[str, Function] = {}
    for fn in new_remaining:
        key = _normalise_name(fn.name)
        if key and key not in new_by_name:
            new_by_name[key] = fn

    exact_keys = set(old_by_name) & set(new_by_name)
    matched_old_ids: set[str] = set()
    matched_new_ids: set[str] = set()

    for key in exact_keys:
        old_fn = old_by_name[key]
        new_fn = new_by_name[key]
        cf = _build_changed_function(old_fn, new_fn, similarity_score=1.0)
        if cf.change_type != "unchanged":
            matches.append(cf)
        else:
            matches.append(cf)
        matched_old_ids.add(old_fn.id)
        matched_new_ids.add(new_fn.id)

    old_remaining = [f for f in old_remaining if f.id not in matched_old_ids]
    new_remaining = [f for f in new_remaining if f.id not in matched_new_ids]

    # ------------------------------------------------------------------
    # Layer 2: Address match
    # ------------------------------------------------------------------
    old_by_addr = {fn.address: fn for fn in old_remaining if fn.address}
    new_by_addr = {fn.address: fn for fn in new_remaining if fn.address}
    addr_keys = set(old_by_addr) & set(new_by_addr)

    for key in addr_keys:
        old_fn = old_by_addr[key]
        new_fn = new_by_addr[key]
        # Only accept if names are also somewhat similar (avoid false matches)
        name_sim = _name_similarity(old_fn.name, new_fn.name)
        if name_sim < 0.5:
            continue
        cf = _build_changed_function(old_fn, new_fn, similarity_score=0.9)
        matches.append(cf)
        matched_old_ids.add(old_fn.id)
        matched_new_ids.add(new_fn.id)

    old_remaining = [f for f in old_remaining if f.id not in matched_old_ids]
    new_remaining = [f for f in new_remaining if f.id not in matched_new_ids]

    # ------------------------------------------------------------------
    # Layers 3-6: Fuzzy pairwise matching on remaining functions
    # (O(m*n) but input sizes are bounded by the artifact function count)
    # ------------------------------------------------------------------
    for old_fn in old_remaining:
        best_new: Function | None = None
        best_score = 0.0

        for new_fn in new_remaining:
            if new_fn.id in matched_new_ids:
                continue

            # Layer 3: Shared strings Jaccard
            str_sim = _jaccard(old_fn.referenced_strings, new_fn.referenced_strings)
            if str_sim >= 0.30 and str_sim > best_score:
                best_score = str_sim
                best_new = new_fn

            # Layer 4: Callee overlap
            callee_sim = _jaccard(old_fn.callees or old_fn.calls, new_fn.callees or new_fn.calls)
            if callee_sim >= 0.30 and callee_sim > best_score:
                best_score = callee_sim
                best_new = new_fn

            # Layer 5: Decompiled text
            text_sim = _text_similarity(old_fn.decompiled_preview, new_fn.decompiled_preview)
            if text_sim >= 0.50 and text_sim > best_score:
                best_score = text_sim
                best_new = new_fn

            # Layer 6: Fuzzy name
            name_sim = _name_similarity(old_fn.name, new_fn.name)
            if name_sim >= 0.70 and name_sim > best_score:
                best_score = name_sim
                best_new = new_fn

        if best_new is not None and best_score > 0:
            cf = _build_changed_function(old_fn, best_new, similarity_score=best_score)
            # If names differ but functions matched, mark as renamed
            if cf.change_type == "modified" and _normalise_name(old_fn.name) != _normalise_name(best_new.name):
                cf = ChangedFunction(**{**cf.__dict__, "change_type": "renamed"})
            matches.append(cf)
            matched_old_ids.add(old_fn.id)
            matched_new_ids.add(best_new.id)

    # ------------------------------------------------------------------
    # Remaining = added / removed
    # ------------------------------------------------------------------
    for fn in old_fns:
        if fn.id not in matched_old_ids:
            matches.append(_removed_function(fn))

    for fn in new_fns:
        if fn.id not in matched_new_ids:
            matches.append(_added_function(fn))

    return matches


def _build_changed_function(old_fn: Function, new_fn: Function, similarity_score: float) -> ChangedFunction:
    old_calls = set(old_fn.calls or [])
    new_calls = set(new_fn.calls or [])
    changed_calls = sorted((old_calls ^ new_calls))

    old_strings = set(old_fn.referenced_strings or [])
    new_strings = set(new_fn.referenced_strings or [])
    changed_strings = sorted((old_strings ^ new_strings))

    risk_delta = new_fn.risk_score - old_fn.risk_score

    # Determine change type
    if similarity_score == 1.0 and not changed_calls and not changed_strings and risk_delta == 0:
        change_type: ChangeType = "unchanged"
    else:
        change_type = "modified"

    evidence: list[str] = []
    if changed_calls:
        evidence.append(f"{len(changed_calls)} call(s) changed: {', '.join(changed_calls[:5])}")
    if changed_strings:
        evidence.append(f"{len(changed_strings)} referenced string(s) changed")
    if risk_delta != 0:
        evidence.append(f"Risk score changed by {risk_delta:+d} ({old_fn.risk_score} → {new_fn.risk_score})")
    if similarity_score < 0.90:
        evidence.append(f"Similarity score: {similarity_score:.2f} (matched via fuzzy heuristics)")
    if old_fn.decompiled_preview and new_fn.decompiled_preview:
        text_sim = _text_similarity(old_fn.decompiled_preview, new_fn.decompiled_preview)
        if text_sim < 0.90:
            evidence.append(f"Decompiled preview text similarity: {text_sim:.2f}")

    return ChangedFunction(
        old_function_id=old_fn.id,
        new_function_id=new_fn.id,
        old_name=old_fn.name,
        new_name=new_fn.name,
        old_address=old_fn.address,
        new_address=new_fn.address,
        similarity_score=similarity_score,
        change_type=change_type,
        old_risk_score=old_fn.risk_score,
        new_risk_score=new_fn.risk_score,
        risk_delta=risk_delta,
        changed_calls=changed_calls,
        changed_strings=changed_strings,
        old_decompiled_preview=old_fn.decompiled_preview,
        new_decompiled_preview=new_fn.decompiled_preview,
        evidence=evidence,
    )


def _removed_function(fn: Function) -> ChangedFunction:
    return ChangedFunction(
        old_function_id=fn.id,
        new_function_id=None,
        old_name=fn.name,
        new_name="",
        old_address=fn.address,
        new_address="",
        similarity_score=0.0,
        change_type="removed",
        old_risk_score=fn.risk_score,
        new_risk_score=0,
        risk_delta=-fn.risk_score,
        changed_calls=[],
        changed_strings=[],
        old_decompiled_preview=fn.decompiled_preview,
        new_decompiled_preview=None,
        evidence=[f"Function removed from patched artifact: {fn.name}"],
    )


def _added_function(fn: Function) -> ChangedFunction:
    return ChangedFunction(
        old_function_id=None,
        new_function_id=fn.id,
        old_name="",
        new_name=fn.name,
        old_address="",
        new_address=fn.address,
        similarity_score=0.0,
        change_type="added",
        old_risk_score=0,
        new_risk_score=fn.risk_score,
        risk_delta=fn.risk_score,
        changed_calls=[],
        changed_strings=[],
        old_decompiled_preview=None,
        new_decompiled_preview=fn.decompiled_preview,
        evidence=[f"Function added in patched artifact: {fn.name}"],
    )


# ---------------------------------------------------------------------------
# Root-cause candidate scoring
# ---------------------------------------------------------------------------


def _score_root_cause_candidates(changed_functions: list[ChangedFunction]) -> list[ChangedFunction]:
    """Assign a root_cause_candidate_score to each changed function."""
    scored: list[ChangedFunction] = []
    for cf in changed_functions:
        score = 0.0
        if cf.change_type == "unchanged":
            scored.append(cf)
            continue
        # Significant risk increase
        if cf.risk_delta >= 20:
            score += 0.4
        elif cf.risk_delta >= 10:
            score += 0.2
        elif cf.risk_delta >= 5:
            score += 0.1
        # Has changed strings (often where bug class lives)
        if cf.changed_strings:
            score += min(0.3, 0.05 * len(cf.changed_strings))
        # Has changed calls (control-flow change)
        if cf.changed_calls:
            score += min(0.2, 0.04 * len(cf.changed_calls))
        # Low similarity = more changed
        if cf.similarity_score < 0.5:
            score += 0.2
        elif cf.similarity_score < 0.8:
            score += 0.1
        # Added/removed gets moderate score
        if cf.change_type in ("added", "removed"):
            score += 0.1
        # Renamed functions may hide bugfixes
        if cf.change_type == "renamed":
            score += 0.1
        # Decompiled text similarity
        if cf.old_decompiled_preview and cf.new_decompiled_preview:
            text_sim = _text_similarity(cf.old_decompiled_preview, cf.new_decompiled_preview)
            if text_sim < 0.70:
                score += 0.15
        scored.append(ChangedFunction(**{**cf.__dict__, "root_cause_candidate_score": min(1.0, score)}))
    return scored


# ---------------------------------------------------------------------------
# CRUD helpers
# ---------------------------------------------------------------------------


def _require_project(settings: Settings) -> None:
    if load_project(settings) is None:
        raise ValueError("No Cancer project found in this workspace. Run `cancer init <project-name>` first.")


def _persist_diff(settings: Settings, diff: PatchDiff) -> PatchDiff:
    with session_for(settings) as session:
        session.add(diff)
        session.commit()
        session.refresh(diff)
        return diff


def get_diff(settings: Settings, diff_id: str) -> PatchDiff | None:
    with session_for(settings) as session:
        statement = select(PatchDiff).where(PatchDiff.id == diff_id)
        return session.exec(statement).first()


def list_diffs(settings: Settings) -> list[PatchDiff]:
    with session_for(settings) as session:
        statement = select(PatchDiff).order_by(PatchDiff.created_at.desc())
        return list(session.exec(statement).all())


def get_diff_functions(settings: Settings, diff_id: str) -> list[dict]:
    """Return the list of changed-function dicts stored on the diff."""
    diff = get_diff(settings, diff_id)
    if diff is None:
        raise LookupError(f"Diff not found: {diff_id}")
    return list(diff.changed_functions or [])


def create_diff(settings: Settings, old_artifact_id: str, new_artifact_id: str) -> PatchDiff:
    _require_project(settings)

    old_artifact = get_artifact(settings, old_artifact_id)
    if old_artifact is None:
        raise LookupError(f"Old artifact not found: {old_artifact_id}")

    new_artifact = get_artifact(settings, new_artifact_id)
    if new_artifact is None:
        raise LookupError(f"New artifact not found: {new_artifact_id}")

    if old_artifact_id == new_artifact_id:
        raise ValueError("Old and new artifacts must be different.")

    diff = PatchDiff(
        old_artifact_id=old_artifact_id,
        new_artifact_id=new_artifact_id,
        status="created",
    )
    return _persist_diff(settings, diff)


def run_diff(settings: Settings, diff_id: str) -> PatchDiff:
    _require_project(settings)

    diff = get_diff(settings, diff_id)
    if diff is None:
        raise LookupError(f"Diff not found: {diff_id}")

    if diff.status == "running":
        raise ValueError("Diff is already running.")

    # Mark running
    diff.status = "running"
    diff.touch()
    diff = _persist_diff(settings, diff)

    try:
        result = _compute_diff(settings, diff)
        _apply_result(diff, result)
        diff.status = "completed"
    except Exception as exc:
        logger.error("diff.run failed diff_id=%s error=%s", diff_id, exc, exc_info=True)
        diff.status = "failed"
        diff.summary = f"Diff failed: {exc}"

    diff.touch()
    return _persist_diff(settings, diff)


def _compute_diff(settings: Settings, diff: PatchDiff) -> DiffResult:
    """Run all diff layers and produce a DiffResult."""
    # Ensure both artifacts have been analysed
    try:
        old_analysis = get_analysis(settings, diff.old_artifact_id)
    except LookupError:
        old_analysis = run_analysis(settings, diff.old_artifact_id)

    try:
        new_analysis = get_analysis(settings, diff.new_artifact_id)
    except LookupError:
        new_analysis = run_analysis(settings, diff.new_artifact_id)

    # Load functions (will extract if not done yet)
    from cancer.core.functions import extract_functions

    old_fns_result = list_functions(settings, diff.old_artifact_id, sort_by="risk_desc")
    if not old_fns_result.functions:
        extract_functions(settings, diff.old_artifact_id)
        old_fns_result = list_functions(settings, diff.old_artifact_id, sort_by="risk_desc")

    new_fns_result = list_functions(settings, diff.new_artifact_id, sort_by="risk_desc")
    if not new_fns_result.functions:
        extract_functions(settings, diff.new_artifact_id)
        new_fns_result = list_functions(settings, diff.new_artifact_id, sort_by="risk_desc")

    old_fns = old_fns_result.functions
    new_fns = new_fns_result.functions

    logger.info(
        "diff.compute diff_id=%s old_fns=%d new_fns=%d",
        diff.id,
        len(old_fns),
        len(new_fns),
    )

    # Match functions
    matched = _match_functions(old_fns, new_fns)
    scored = _score_root_cause_candidates(matched)

    # String/import deltas
    old_strings = list(old_analysis.interesting_strings) + list(old_analysis.strings[:50])
    new_strings = list(new_analysis.interesting_strings) + list(new_analysis.strings[:50])
    added_strings, removed_strings, _ = _list_delta(old_strings, new_strings)
    # "changed_strings" is the symmetric difference (deduped with added/removed context)
    changed_strings = sorted(set(added_strings) | set(removed_strings))

    old_imports = list(old_analysis.imports)
    new_imports = list(new_analysis.imports)
    added_imports, removed_imports, _ = _list_delta(old_imports, new_imports)
    changed_imports = sorted(set(added_imports) | set(removed_imports))

    # Risk delta = sum of all function risk deltas for modified/added/removed
    risk_delta = sum(
        cf.risk_delta
        for cf in scored
        if cf.change_type not in ("unchanged",)
    )

    # Root-cause candidates = top modified/renamed/added/removed by candidate score
    candidates = [
        cf.to_dict()
        for cf in sorted(scored, key=lambda c: c.root_cause_candidate_score, reverse=True)
        if cf.change_type != "unchanged" and cf.root_cause_candidate_score > 0.0
    ][:10]

    changed_count = sum(1 for c in scored if c.change_type in ("modified", "renamed"))
    added_count = sum(1 for c in scored if c.change_type == "added")
    removed_count = sum(1 for c in scored if c.change_type == "removed")
    unchanged_count = sum(1 for c in scored if c.change_type == "unchanged")

    summary = (
        f"{changed_count} changed, {added_count} added, {removed_count} removed, "
        f"{unchanged_count} unchanged function(s). "
        f"String delta: +{len(added_strings)}/-{len(removed_strings)}. "
        f"Import delta: +{len(added_imports)}/-{len(removed_imports)}. "
        f"Overall risk delta: {risk_delta:+d}."
    )

    warnings = old_fns_result.warnings + new_fns_result.warnings

    return DiffResult(
        diff_id=diff.id,
        old_artifact_id=diff.old_artifact_id,
        new_artifact_id=diff.new_artifact_id,
        changed_functions=scored,
        changed_strings=changed_strings,
        added_strings=added_strings,
        removed_strings=removed_strings,
        changed_imports=changed_imports,
        added_imports=added_imports,
        removed_imports=removed_imports,
        risk_delta=risk_delta,
        root_cause_candidates=candidates,
        summary=summary,
        warnings=warnings,
    )


def _apply_result(diff: PatchDiff, result: DiffResult) -> None:
    changed_fns = [cf for cf in result.changed_functions if cf.change_type != "unchanged"]
    diff.changed_functions = [cf.to_dict() for cf in changed_fns]
    diff.changed_strings = result.changed_strings
    diff.added_strings = result.added_strings
    diff.removed_strings = result.removed_strings
    diff.changed_imports = result.changed_imports
    diff.added_imports = result.added_imports
    diff.removed_imports = result.removed_imports
    diff.risk_delta = result.risk_delta
    diff.root_cause_candidates = result.root_cause_candidates
    diff.summary = result.summary
    diff.changed_function_count = sum(1 for cf in result.changed_functions if cf.change_type in ("modified", "renamed"))
    diff.added_function_count = sum(1 for cf in result.changed_functions if cf.change_type == "added")
    diff.removed_function_count = sum(1 for cf in result.changed_functions if cf.change_type == "removed")
    diff.unchanged_function_count = sum(1 for cf in result.changed_functions if cf.change_type == "unchanged")


def get_analysis(settings: Settings, artifact_id: str) -> AnalysisResult:
    """Import here to avoid circular; re-export for convenience."""
    from cancer.core.analysis import get_analysis as _get  # noqa: PLC0415
    result = _get(settings, artifact_id)
    if result is None:
        raise LookupError(f"No analysis for artifact {artifact_id}")
    return result


def run_analysis(settings: Settings, artifact_id: str) -> AnalysisResult:
    from cancer.core.analysis import run_analysis as _run  # noqa: PLC0415
    return _run(settings, artifact_id)
