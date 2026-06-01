from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from sqlmodel import select

from cancer.core.config import Settings
from cancer.core.database import load_project, session_for
from cancer.core.logging import get_logger
from cancer.core.fuzzing import get_campaign
from cancer.core.models import Crash
from cancer.core.paths import cancer_record_path, cancer_record_relative_path

logger = get_logger(__name__)

CRASH_DIR_NAMES = {"crashes", "hangs"}
TEXT_LOG_NAME_PATTERNS = (
    "log",
    "asan",
    "ubsan",
    "sanitizer",
    "gdb",
    "lldb",
    "trace",
    "stderr",
    "stdout",
    "report",
)

SIGNAL_NAME_MAP = {
    "4": "SIGILL",
    "6": "SIGABRT",
    "7": "SIGBUS",
    "8": "SIGFPE",
    "11": "SIGSEGV",
    "SIGILL": "SIGILL",
    "SIGABRT": "SIGABRT",
    "SIGBUS": "SIGBUS",
    "SIGFPE": "SIGFPE",
    "SIGSEGV": "SIGSEGV",
    "SIGTRAP": "SIGTRAP",
}

LOW_TYPES = {"null_dereference", "assertion_failure", "clean_abort"}
MEDIUM_TYPES = {"oob_read_candidate", "timeout_or_hang"}
HIGH_TYPES = {"oob_write_candidate", "heap_corruption_candidate", "uaf_candidate"}


@dataclass(frozen=True)
class CrashImportResult:
    campaign_id: str
    items: list[Crash]
    warnings: list[str]
    imported_count: int


@dataclass(frozen=True)
class CrashCollectionResult:
    items: list[Crash]
    warnings: list[str]


def _require_project(settings: Settings) -> None:
    if load_project(settings) is None:
        raise ValueError("No Cancer project found in this workspace. Run `cancer init <project-name>` first.")


def _workspace_path(settings: Settings, relative_path: str | Path) -> Path:
    return cancer_record_path(settings, relative_path)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _normalize_filename_pattern(filename: str) -> str:
    normalized = re.sub(r"0x[0-9a-fA-F]+", "0x*", filename)
    normalized = re.sub(r"\d+", "#", normalized)
    return normalized.lower()


def _dedup_key(input_sha256: str, stack_hash: str, signal: str, filename: str, crash_kind: str) -> str:
    basis = stack_hash or input_sha256 or signal or _normalize_filename_pattern(filename)
    return hashlib.sha256(f"{crash_kind}:{basis}".encode("utf-8")).hexdigest()


def _file_is_text(path: Path) -> bool:
    try:
        sample = path.read_bytes()[:4096]
    except OSError:
        return False
    return b"\x00" not in sample


def _collect_candidate_logs(root_paths: list[Path]) -> list[tuple[Path, str]]:
    log_candidates: list[tuple[Path, str]] = []
    seen: set[Path] = set()

    for root in root_paths:
        if not root.exists():
            continue
        for path in root.rglob("*"):
            if not path.is_file() or path in seen:
                continue
            name_lower = path.name.lower()
            if path.suffix.lower() not in {".log", ".txt", ".stderr", ".stdout"} and not any(pattern in name_lower for pattern in TEXT_LOG_NAME_PATTERNS):
                continue
            if not _file_is_text(path):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            seen.add(path)
            log_candidates.append((path, text))

    return log_candidates


def _find_crash_files(output_root: Path) -> list[tuple[Path, str]]:
    candidates: list[tuple[Path, str]] = []
    if not output_root.exists():
        return candidates

    for path in output_root.rglob("*"):
        if not path.is_file():
            continue
        parents = {parent.name.lower() for parent in path.parents}
        if not parents.intersection(CRASH_DIR_NAMES):
            continue
        crash_kind = "hang" if "hangs" in parents else "crash"
        candidates.append((path, crash_kind))

    return candidates


def _parse_signal(log_text: str, filename: str) -> str:
    patterns = [
        r"\b(SIGSEGV|SIGABRT|SIGBUS|SIGFPE|SIGILL|SIGTRAP)\b",
        r"signal[:\s]+(\d+)",
        r"sig[:=](\d+)",
    ]
    for pattern in patterns:
        match = re.search(pattern, log_text, re.IGNORECASE)
        if match:
            token = match.group(1).upper()
            return SIGNAL_NAME_MAP.get(token, token)

    filename_match = re.search(r"sig:(\d+)", filename, re.IGNORECASE)
    if filename_match:
        return SIGNAL_NAME_MAP.get(filename_match.group(1), filename_match.group(1))

    if "timeout" in filename.lower() or "hang" in filename.lower():
        return ""

    return ""


def _extract_stack_trace(log_text: str) -> str:
    stack_lines: list[str] = []
    capturing = False
    for line in log_text.splitlines():
        stripped = line.strip()
        if not stripped:
            if capturing:
                break
            continue

        if re.search(r"(AddressSanitizer|UndefinedBehaviorSanitizer|gdb|lldb|backtrace|stack trace|traceback|frame #\d+|^#\d+)", stripped, re.IGNORECASE):
            capturing = True

        if capturing and (
            re.search(r"^#\d+", stripped)
            or re.search(r"^frame #\d+", stripped, re.IGNORECASE)
            or re.search(r"\bin\b", stripped)
            or re.search(r"\bat\b", stripped)
            or re.search(r"(AddressSanitizer|UndefinedBehaviorSanitizer|heap-buffer-overflow|heap-use-after-free|stack-buffer-overflow|global-buffer-overflow|double free|invalid free|corrupted|assert)", stripped, re.IGNORECASE)
        ):
            stack_lines.append(stripped)

    return "\n".join(stack_lines)


def _normalize_stack_for_hash(stack_trace: str) -> str:
    normalized_lines = []
    for line in stack_trace.splitlines():
        line = re.sub(r"0x[0-9a-fA-F]+", "0x*", line)
        line = re.sub(r":\d+", ":#", line)
        normalized_lines.append(line.strip())
    return "\n".join(normalized_lines)


def _stack_hash(stack_trace: str) -> str:
    if not stack_trace:
        return ""
    digest = hashlib.sha256(_normalize_stack_for_hash(stack_trace).encode("utf-8"))
    return digest.hexdigest()


def _parse_repro_command(log_text: str, input_path: Path) -> str | None:
    patterns = [
        r"reproduce(?: with)?[:\s]+(.+)",
        r"run command[:\s]+(.+)",
        r"command[:\s]+(.+)",
    ]
    for pattern in patterns:
        match = re.search(pattern, log_text, re.IGNORECASE)
        if match:
            command = match.group(1).strip()
            if command:
                return command
    return None


def _classify_crash(crash_kind: str, signal: str, log_text: str, stack_trace: str) -> tuple[str, str]:
    combined = f"{signal}\n{log_text}\n{stack_trace}".lower()

    if crash_kind == "hang":
        return "timeout_or_hang", "medium"

    if any(token in combined for token in ("use-after-free", "uaf")):
        return "uaf_candidate", "high"

    if any(token in combined for token in ("heap-buffer-overflow", "global-buffer-overflow", "stack-buffer-overflow")):
        if "read" in combined and "write" not in combined:
            return "oob_read_candidate", "medium"
        return "oob_write_candidate", "high"

    if any(token in combined for token in ("heap corruption", "corrupted", "double free", "invalid free", "malloc():", "free():")):
        return "heap_corruption_candidate", "high"

    if any(token in combined for token in ("assertion failed", "failed assertion", "assert(", "assertion")):
        return "assertion_failure", "low"

    if any(token in combined for token in ("null pointer", "null dereference", "segv on unknown address 0x0000000000000000", "address 0x0", "address 0x0000000000000000")):
        return "null_dereference", "low"

    if signal in {"SIGSEGV", "SIGBUS"} and ("0x0" in combined or "unknown address" in combined):
        return "null_dereference", "low"

    if signal == "SIGABRT" and "assert" in combined:
        return "assertion_failure", "low"

    if signal == "SIGABRT":
        return "clean_abort", "low"

    return "unknown", "unknown"


def _build_notes(
    crash_kind: str,
    dedup_reason: str,
    parsed_from_log: bool,
    log_sources: list[str],
    stack_trace: str,
) -> str:
    notes = [f"Imported from {crash_kind} directory.", f"Dedup basis: {dedup_reason}."]
    if parsed_from_log:
        notes.append("Sanitizer or debugger evidence was parsed from workspace logs.")
    if log_sources:
        notes.append(f"Log sources: {', '.join(log_sources[:3])}.")
    if stack_trace:
        notes.append("Stack trace evidence captured.")
    return " ".join(notes)


def _candidate_log_text(log_candidates: list[tuple[Path, str]], crash_file: Path, campaign_log: str) -> tuple[str, list[str]]:
    texts: list[str] = [campaign_log]
    sources: list[str] = []

    parent_names = {parent.name.lower() for parent in crash_file.parents}
    stem = crash_file.stem.lower()
    for path, text in log_candidates:
        path_lower = path.name.lower()
        if path_lower == "campaign.log" or path.suffix.lower() in {".log", ".txt", ".stderr", ".stdout"}:
            texts.append(text)
            sources.append(path.as_posix())
            continue
        if stem and stem in path_lower:
            texts.append(text)
            sources.append(path.as_posix())
            continue
        if any(part in path_lower for part in ("asan", "ubsan", "sanitizer", "gdb", "lldb", "trace")):
            texts.append(text)
            sources.append(path.as_posix())

    combined = "\n".join(texts)
    if parent_names.intersection({"crashes", "hangs"}) and not sources and campaign_log:
        sources.append("campaign.log")
    return combined, sources


def _existing_crash(settings: Settings, campaign_id: str, dedup_group: str) -> Crash | None:
    with session_for(settings) as session:
        statement = select(Crash).where(Crash.campaign_id == campaign_id, Crash.dedup_group == dedup_group)
        return session.exec(statement).first()


def _persist_crash(settings: Settings, crash: Crash) -> Crash:
    with session_for(settings) as session:
        session.add(crash)
        session.commit()
        session.refresh(crash)
        return crash


def _upsert_crash(settings: Settings, crash: Crash) -> tuple[Crash, bool]:
    existing = _existing_crash(settings, crash.campaign_id, crash.dedup_group)
    if existing is None:
        return _persist_crash(settings, crash), True

    changed = False
    for field in ("input_path", "input_sha256", "crash_kind", "signal", "stack_trace", "stack_hash", "reproducible", "suspected_type", "severity_hint", "repro_command", "notes"):
        new_value = getattr(crash, field)
        if new_value and not getattr(existing, field):
            setattr(existing, field, new_value)
            changed = True
    if crash.notes and crash.notes not in existing.notes:
        existing.notes = f"{existing.notes} {crash.notes}".strip()
        changed = True
    existing.updated_at = crash.updated_at
    if changed:
        return _persist_crash(settings, existing), False
    return existing, False


def _campaign_log_text(settings: Settings, campaign_id: str) -> tuple[str, list[str]]:
    campaign_root = settings.cancer_dir / "fuzz" / campaign_id
    log_file = campaign_root / "logs" / "campaign.log"
    text = ""
    sources: list[str] = []
    if log_file.exists():
        try:
            text = log_file.read_text(encoding="utf-8", errors="ignore")
            sources.append(log_file.as_posix())
        except OSError:
            pass
    return text, sources


def _import_candidate(settings: Settings, crash_file: Path, crash_kind: str, campaign_log_text: str, log_candidates: list[tuple[Path, str]], campaign_id: str) -> tuple[Crash, bool]:
    input_sha256 = _sha256_file(crash_file)
    combined_log_text, log_sources = _candidate_log_text(log_candidates, crash_file, campaign_log_text)
    signal = _parse_signal(combined_log_text, crash_file.name)
    stack_trace = _extract_stack_trace(combined_log_text)
    stack_hash = _stack_hash(stack_trace)
    suspected_type, severity_hint = _classify_crash(crash_kind, signal, combined_log_text, stack_trace)
    repro_command = _parse_repro_command(combined_log_text, crash_file)
    reproducible = bool(stack_trace or signal or combined_log_text)

    dedup_reason = (
        f"stack hash {stack_hash}"
        if stack_hash
        else f"input hash {input_sha256}"
        if input_sha256
        else f"signal {signal}"
        if signal
        else f"filename pattern {_normalize_filename_pattern(crash_file.name)}"
    )
    dedup_group = _dedup_key(input_sha256, stack_hash, signal, crash_file.name, crash_kind)
    notes = _build_notes(crash_kind, dedup_reason, bool(combined_log_text.strip()), log_sources, stack_trace)
    crash = Crash(
        campaign_id=campaign_id,
        input_path=cancer_record_relative_path(settings, crash_file),
        input_sha256=input_sha256,
        crash_kind=crash_kind,
        signal=signal,
        stack_trace=stack_trace,
        stack_hash=stack_hash,
        dedup_group=dedup_group,
        reproducible=reproducible,
        suspected_type=suspected_type,
        severity_hint=severity_hint,
        repro_command=repro_command,
        notes=notes,
    )
    return _upsert_crash(settings, crash)


def import_crashes(settings: Settings, campaign_id: str) -> CrashImportResult:
    _require_project(settings)
    campaign = get_campaign(settings, campaign_id)
    if campaign is None:
        raise LookupError(f"Fuzz campaign not found: {campaign_id}")

    output_root = cancer_record_path(settings, campaign.output_path)
    log_path = cancer_record_path(settings, campaign.log_path)
    log_root = log_path.parent

    crash_candidates = _find_crash_files(output_root)
    if not crash_candidates:
        return CrashImportResult(campaign_id=campaign_id, items=[], warnings=["No crash or hang inputs found in the campaign output folders."], imported_count=0)

    campaign_log_text, campaign_log_sources = _campaign_log_text(settings, campaign_id)
    log_candidates = _collect_candidate_logs([output_root, log_root])
    if campaign_log_text and campaign_log_sources:
        log_candidates.insert(0, (Path(campaign_log_sources[0]), campaign_log_text))

    imported: list[Crash] = []
    warnings: list[str] = []
    for crash_file, crash_kind in crash_candidates:
        try:
            crash, created = _import_candidate(settings, crash_file, crash_kind, campaign_log_text, log_candidates, campaign.id)
            if created:
                imported.append(crash)
        except OSError as error:
            warnings.append(f"Failed to import {crash_file.name}: {error}")

    result = CrashImportResult(campaign_id=campaign.id, items=imported, warnings=warnings, imported_count=len(imported))
    logger.info("crash.import campaign_id=%s imported=%s warnings=%s", campaign.id, result.imported_count, len(result.warnings))
    return result


def list_crashes(settings: Settings, campaign_id: str | None = None) -> CrashCollectionResult:
    _require_project(settings)
    with session_for(settings) as session:
        statement = select(Crash).order_by(Crash.created_at.desc())
        if campaign_id:
            statement = statement.where(Crash.campaign_id == campaign_id)
        items = list(session.exec(statement).all())
    return CrashCollectionResult(items=items, warnings=[])


def get_crash(settings: Settings, crash_id: str) -> Crash | None:
    _require_project(settings)
    with session_for(settings) as session:
        statement = select(Crash).where(Crash.id == crash_id)
        return session.exec(statement).first()


def crash_log_excerpt(settings: Settings, crash: Crash, limit: int = 20) -> str:
    lines: list[str] = []
    if crash.stack_trace:
        lines.extend(crash.stack_trace.splitlines())
    if crash.notes:
        lines.append(crash.notes)
    return "\n".join(lines[:limit])


def crash_to_read(settings: Settings, crash: Crash) -> dict[str, object]:
    data = crash.model_dump()
    data["log_excerpt"] = crash_log_excerpt(settings, crash)
    return data
