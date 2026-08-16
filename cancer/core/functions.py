from __future__ import annotations

import json
import re
import shutil
import subprocess
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import delete
from sqlmodel import select

from cancer.core.analysis import get_analysis, run_analysis
from cancer.core.artifacts import get_artifact
from cancer.core.config import Settings
from cancer.core.database import load_project, session_for
from cancer.core.ghidra import GhidraFunctionCandidate, load_exports
from cancer.core.models import AnalysisResult, Artifact, Function
from cancer.core.paths import cancer_record_path

NETWORK_STRING_PATTERNS = [
    "http",
    "https",
    "content-length",
    "authorization",
    "bearer",
    "socket",
    "bind",
    "listen",
    "accept",
    "connect",
    "recv",
    "send",
    "recvfrom",
    "sendto",
]

PARSER_STRING_PATTERNS = [
    "/api/",
    "upload",
    "download",
    "admin",
    "debug",
    "json",
    "xml",
    "parser",
    "request",
    "response",
]

M_MEMORY_API_PATTERNS = [
    "strcpy",
    "strcat",
    "sprintf",
    "vsprintf",
    "gets",
    "memcpy",
    "memmove",
]

COMMAND_API_PATTERNS = [
    "system",
    "popen",
    "execve",
    "CreateProcess",
    "ShellExecute",
]


@dataclass(frozen=True)
class FunctionExtractionResult:
    artifact_id: str
    functions: list[Function]
    warnings: list[str]


@dataclass(frozen=True)
class FunctionCandidate:
    name: str
    address: str
    size_bytes: int
    calls: list[str]
    referenced_strings: list[str]
    source: str = "basic"
    callers: list[str] = field(default_factory=list)
    callees: list[str] = field(default_factory=list)
    xrefs_from: list[str] = field(default_factory=list)
    xrefs_to: list[str] = field(default_factory=list)
    decompiled_path: str | None = None
    decompiled_preview: str | None = None
    ghidra_status: str = "not_run"
    ghidra_warnings: list[str] = field(default_factory=list)


def _unique_preserve_order(values: list[str]) -> list[str]:
    seen: set[str] = set()
    unique: list[str] = []
    for value in values:
        normalized = value.strip()
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        unique.append(normalized)
    return unique


def _run_tool(tool: str, args: list[str], timeout: int = 5) -> str | None:
    if shutil.which(tool) is None:
        return None

    try:
        result = subprocess.run(
            [tool, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None

    output = "\n".join(part.strip() for part in (result.stdout, result.stderr) if part and part.strip())
    return output or None


def _read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(errors="ignore").splitlines()
    except OSError:
        return []


def _artifact_path(settings: Settings, artifact: Artifact) -> Path:
    return cancer_record_path(settings, artifact.workspace_path)


def _require_project(settings: Settings) -> None:
    if load_project(settings) is None:
        raise ValueError("No Cancer project found in this workspace. Run `cancer init <project-name>` first.")


def _load_artifact_and_analysis(settings: Settings, artifact_id: str) -> tuple[Artifact, AnalysisResult]:
    _require_project(settings)
    artifact = get_artifact(settings, artifact_id)
    if artifact is None:
        raise LookupError(f"Artifact not found: {artifact_id}")

    try:
        analysis = get_analysis(settings, artifact_id)
    except LookupError:
        analysis = run_analysis(settings, artifact_id)

    return artifact, analysis


def _normalize_string_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return _unique_preserve_order([str(item) for item in value if str(item).strip()])
    return []


def _coerce_int(value: object, default: int = 0) -> int:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default


def _candidate_from_mapping(mapping: dict[str, object], source: str = "basic") -> FunctionCandidate | None:
    name = str(mapping.get("name") or mapping.get("sym") or mapping.get("function") or mapping.get("signature") or "").strip()
    address = str(
        mapping.get("address")
        or mapping.get("offset")
        or mapping.get("addr")
        or mapping.get("vaddr")
        or mapping.get("location")
        or ""
    ).strip()
    size_bytes = _coerce_int(mapping.get("size") or mapping.get("length") or mapping.get("bytes") or 0)
    calls = _normalize_string_list(mapping.get("calls") or mapping.get("callees") or mapping.get("xrefs") or [])
    referenced_strings = _normalize_string_list(
        mapping.get("referenced_strings") or mapping.get("strings") or mapping.get("refs_str") or mapping.get("refs") or []
    )

    if not name and not address:
        return None

    if not address:
        address = f"0x{uuid.uuid4().hex[:8]}"

    return FunctionCandidate(
        name=name or address,
        address=address,
        size_bytes=size_bytes,
        calls=_unique_preserve_order(calls),
        referenced_strings=_unique_preserve_order(referenced_strings),
        source=source,
        callers=_normalize_string_list(mapping.get("callers") or []),
        callees=_normalize_string_list(mapping.get("callees") or mapping.get("calls") or []),
        xrefs_from=_normalize_string_list(mapping.get("xrefs_from") or []),
        xrefs_to=_normalize_string_list(mapping.get("xrefs_to") or []),
        decompiled_path=str(mapping.get("decompiled_path") or "").strip() or None,
        decompiled_preview=str(mapping.get("decompiled_preview") or "").strip() or None,
        ghidra_status=str(mapping.get("ghidra_status") or "not_run"),
        ghidra_warnings=_normalize_string_list(mapping.get("ghidra_warnings") or mapping.get("warnings") or []),
    )


def _parse_json_candidates(output: str, source: str = "basic") -> list[FunctionCandidate]:
    try:
        payload = json.loads(output)
    except json.JSONDecodeError:
        return []

    if isinstance(payload, dict):
        for key in ("functions", "items", "symbols", "result", "entries"):
            if isinstance(payload.get(key), list):
                payload = payload[key]
                break

    if not isinstance(payload, list):
        return []

    candidates: list[FunctionCandidate] = []
    for item in payload:
        if isinstance(item, dict):
            candidate = _candidate_from_mapping(item, source=source)
            if candidate is not None:
                candidates.append(candidate)
    return candidates


def _parse_text_candidates(output: str, source: str = "basic") -> list[FunctionCandidate]:
    candidates: list[FunctionCandidate] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        tokens = stripped.split()
        if len(tokens) < 2:
            continue

        address = next((token for token in tokens if re.fullmatch(r"0x[0-9a-fA-F]+", token)), tokens[0])
        size_token = next((token for token in tokens if token.isdigit()), "0")
        size_bytes = _coerce_int(size_token)
        name = tokens[-1]
        candidates.append(
            FunctionCandidate(
                name=name,
                address=address,
                size_bytes=size_bytes,
                calls=[],
                referenced_strings=[],
                source=source,
            )
        )
    return candidates


def _parse_functions_from_output(output: str | None, source: str = "basic") -> list[FunctionCandidate]:
    if not output:
        return []

    candidates = _parse_json_candidates(output, source=source)
    if candidates:
        return candidates
    return _parse_text_candidates(output, source=source)


def _extract_with_rabin2(path: Path) -> tuple[list[FunctionCandidate], list[str]]:
    warnings: list[str] = []
    candidates: list[FunctionCandidate] = []

    for args in (["-qj", str(path)], ["-q", str(path)]):
        output = _run_tool("rabin2", args)
        if output is None:
            warnings.append(f"rabin2 {' '.join(args)} unavailable")
            continue
        parsed = _parse_functions_from_output(output, source="rabin2")
        candidates.extend(parsed)
        if candidates:
            break

    return candidates, warnings


def _extract_with_readelf(path: Path) -> tuple[list[FunctionCandidate], list[str]]:
    warnings: list[str] = []
    candidates: list[FunctionCandidate] = []
    output = _run_tool("readelf", ["-s", str(path)])
    if output is None:
        warnings.append("readelf command unavailable for function extraction")
        return candidates, warnings

    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or " FUNC " not in f" {stripped} ":
            continue

        tokens = stripped.split()
        name = tokens[-1].split("@", 1)[0]
        size_token = next((token for token in tokens if token.isdigit()), "0")
        address = next((token for token in tokens if re.fullmatch(r"[0-9a-fA-F]+", token) or re.fullmatch(r"0x[0-9a-fA-F]+", token)), "0x0")
        candidates.append(
            FunctionCandidate(
                name=name,
                address=address,
                size_bytes=_coerce_int(size_token),
                calls=[],
                referenced_strings=[],
                source="basic",
            )
        )

    return candidates, warnings


def _extract_with_objdump(path: Path) -> tuple[list[FunctionCandidate], list[str]]:
    warnings: list[str] = []
    candidates: list[FunctionCandidate] = []
    output = _run_tool("objdump", ["-t", str(path)])
    if output is None:
        warnings.append("objdump command unavailable for function extraction")
        return candidates, warnings

    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        tokens = stripped.split()
        if len(tokens) < 6:
            continue
        name = tokens[-1]
        address = tokens[0]
        size_bytes = _coerce_int(tokens[4]) if tokens[4].isdigit() else 0
        candidates.append(
            FunctionCandidate(
                name=name,
                address=address,
                size_bytes=size_bytes,
                calls=[],
                referenced_strings=[],
                source="basic",
            )
        )

    return candidates, warnings


def _extract_with_r2pipe(path: Path) -> tuple[list[FunctionCandidate], list[str]]:
    warnings: list[str] = []
    try:
        import r2pipe  # type: ignore
    except Exception:
        return [], ["r2pipe not installed; using external tool fallbacks"]

    try:
        pipe = r2pipe.open(str(path))
        output = pipe.cmdj("aflj") or []
    except Exception as exc:
        warnings.append(f"r2pipe extraction failed: {exc}")
        return [], warnings

    candidates: list[FunctionCandidate] = []
    if isinstance(output, list):
        for item in output:
            if isinstance(item, dict):
                candidate = _candidate_from_mapping(item, source="rabin2")
                if candidate is not None:
                    candidates.append(candidate)

    return candidates, warnings


def _extract_with_ghidra_exports(settings: Settings, artifact_id: str) -> tuple[list[FunctionCandidate], list[str]]:
    bundle = load_exports(settings, artifact_id)
    candidates = [
        FunctionCandidate(
            name=item.name,
            address=item.address,
            size_bytes=item.size_bytes,
            calls=_unique_preserve_order(item.calls),
            referenced_strings=_unique_preserve_order(item.referenced_strings),
            source=item.source,
            callers=_unique_preserve_order(item.callers),
            callees=_unique_preserve_order(item.callees),
            xrefs_from=_unique_preserve_order(item.xrefs_from),
            xrefs_to=_unique_preserve_order(item.xrefs_to),
            decompiled_path=item.decompiled_path,
            decompiled_preview=item.decompiled_preview,
            ghidra_status=item.ghidra_status,
            ghidra_warnings=_unique_preserve_order(item.ghidra_warnings),
        )
        for item in bundle.functions
    ]
    warnings = list(bundle.warnings)
    if bundle.functions:
        warnings.append(f"Loaded {len(bundle.functions)} Ghidra function export(s)")
    return candidates, warnings


def _infer_referenced_strings(function_name: str, analysis_strings: list[str], existing: list[str]) -> list[str]:
    inferred = list(existing)
    lowered_name = function_name.lower()
    tokens = [token for token in re.split(r"[^A-Za-z0-9]+", function_name) if len(token) >= 4]
    for candidate in analysis_strings:
        lowered_candidate = candidate.lower()
        if lowered_candidate in lowered_name or lowered_name in lowered_candidate:
            inferred.append(candidate)
            continue
        if any(token.lower() in lowered_candidate for token in tokens):
            inferred.append(candidate)
    return _unique_preserve_order(inferred)


def _match_any(values: list[str], patterns: list[str]) -> bool:
    lowered_values = [value.lower() for value in values]
    return any(any(pattern.lower() in value for value in lowered_values) for pattern in patterns)


def _score_function(function: FunctionCandidate, analysis: AnalysisResult) -> tuple[int, list[str]]:
    score = 0
    indicators: list[str] = []

    if _match_any(function.referenced_strings, NETWORK_STRING_PATTERNS):
        score += 25
        indicators.append("network-related strings")

    if _match_any(function.calls, M_MEMORY_API_PATTERNS):
        score += 25
        indicators.append("memory-related API calls")

    if _match_any(function.referenced_strings, PARSER_STRING_PATTERNS):
        score += 20
        indicators.append("parser-related strings")

    if _match_any(function.calls, COMMAND_API_PATTERNS):
        score += 20
        indicators.append("command execution API calls")

    if function.size_bytes >= 1024:
        score += 15
        indicators.append("large function")

    if len(function.calls) >= 5:
        score += 10
        indicators.append("many calls")

    if analysis.hardening.get("canary") == "no":
        score += 10
        indicators.append("artifact lacks stack canary")

    if analysis.hardening.get("pie") == "no":
        score += 10
        indicators.append("artifact lacks PIE")

    return score, _unique_preserve_order(indicators)


def _function_id(artifact_id: str, address: str, name: str) -> str:
    namespace = uuid.uuid5(uuid.NAMESPACE_URL, f"cancer:function:{artifact_id}")
    return str(uuid.uuid5(namespace, f"{address}:{name}"))


def _persist_functions(settings: Settings, artifact_id: str, functions: list[Function]) -> None:
    with session_for(settings) as session:
        session.exec(delete(Function).where(Function.artifact_id == artifact_id))
        for function in functions:
            session.add(function)
        session.commit()


def _load_existing_functions(settings: Settings, artifact_id: str) -> dict[str, Function]:
    with session_for(settings) as session:
        statement = select(Function).where(Function.artifact_id == artifact_id)
        return {function.address.lower(): function for function in session.exec(statement).all()}


def _merge_function_candidate(candidate: FunctionCandidate, existing: Function | None) -> FunctionCandidate:
    if existing is None:
        return candidate

    source = candidate.source
    if existing.source != "basic" and candidate.source == "basic":
        source = existing.source

    merged_warnings = _unique_preserve_order([*existing.ghidra_warnings, *candidate.ghidra_warnings])
    return FunctionCandidate(
        name=candidate.name,
        address=candidate.address,
        size_bytes=max(candidate.size_bytes, existing.size_bytes),
        calls=_unique_preserve_order([*existing.calls, *candidate.calls]),
        referenced_strings=_unique_preserve_order([*existing.referenced_strings, *candidate.referenced_strings]),
        source=source,
        callers=_unique_preserve_order([*existing.callers, *candidate.callers]),
        callees=_unique_preserve_order([*existing.callees, *candidate.callees]),
        xrefs_from=_unique_preserve_order([*existing.xrefs_from, *candidate.xrefs_from]),
        xrefs_to=_unique_preserve_order([*existing.xrefs_to, *candidate.xrefs_to]),
        decompiled_path=candidate.decompiled_path or existing.decompiled_path,
        decompiled_preview=candidate.decompiled_preview or existing.decompiled_preview,
        ghidra_status=candidate.ghidra_status if candidate.ghidra_status != "not_run" else existing.ghidra_status,
        ghidra_warnings=merged_warnings,
    )


def extract_functions(settings: Settings, artifact_id: str) -> FunctionExtractionResult:
    artifact, analysis = _load_artifact_and_analysis(settings, artifact_id)
    artifact_path = _artifact_path(settings, artifact)
    if not artifact_path.exists():
        raise FileNotFoundError(f"Artifact file missing from workspace: {artifact_path}")

    warnings: list[str] = []
    candidates: list[FunctionCandidate] = []

    for extractor in (_extract_with_rabin2, _extract_with_r2pipe, _extract_with_readelf, _extract_with_objdump):
        extracted, extractor_warnings = extractor(artifact_path)
        warnings.extend(extractor_warnings)
        candidates.extend(extracted)
        if candidates:
            break

    ghidra_candidates, ghidra_warnings = _extract_with_ghidra_exports(settings, artifact.id)
    if ghidra_candidates:
        warnings.extend(ghidra_warnings)
        candidates.extend(ghidra_candidates)
    elif ghidra_warnings:
        warnings.extend(ghidra_warnings)

    if not candidates:
        warnings.append("No function extraction data was available")

    unique_candidates: dict[str, FunctionCandidate] = {}
    for candidate in candidates:
        existing_candidate = unique_candidates.get(candidate.address.lower())
        if existing_candidate is not None:
            candidate = _merge_function_candidate(existing_candidate, candidate)
        unique_candidates[candidate.address.lower()] = candidate

    existing_functions = _load_existing_functions(settings, artifact.id)

    merged_candidates: list[FunctionCandidate] = []
    for candidate in unique_candidates.values():
        referenced_strings = _infer_referenced_strings(candidate.name, analysis.strings, candidate.referenced_strings)
        source = candidate.source
        if candidate.decompiled_path or candidate.decompiled_preview or candidate.ghidra_status != "not_run" or candidate.ghidra_warnings:
            source = "ghidra"
        candidate = FunctionCandidate(
            name=candidate.name,
            address=candidate.address,
            size_bytes=candidate.size_bytes,
            calls=_unique_preserve_order(candidate.calls),
            referenced_strings=referenced_strings,
            source=source,
            callers=_unique_preserve_order(candidate.callers),
            callees=_unique_preserve_order(candidate.callees),
            xrefs_from=_unique_preserve_order(candidate.xrefs_from),
            xrefs_to=_unique_preserve_order(candidate.xrefs_to),
            decompiled_path=candidate.decompiled_path,
            decompiled_preview=candidate.decompiled_preview,
            ghidra_status=candidate.ghidra_status,
            ghidra_warnings=_unique_preserve_order(candidate.ghidra_warnings),
        )
        merged_candidates.append(_merge_function_candidate(candidate, existing_functions.get(candidate.address.lower())))

    functions: list[Function] = []
    for candidate in merged_candidates:
        risk_score, indicators = _score_function(candidate, analysis)
        functions.append(
            Function(
                id=_function_id(artifact.id, candidate.address, candidate.name),
                artifact_id=artifact.id,
                name=candidate.name,
                address=candidate.address,
                size_bytes=candidate.size_bytes,
                calls=candidate.calls,
                referenced_strings=candidate.referenced_strings,
                suspicious_indicators=indicators,
                risk_score=risk_score,
                source=candidate.source,
                decompiled_path=candidate.decompiled_path,
                decompiled_preview=candidate.decompiled_preview,
                callers=candidate.callers,
                callees=candidate.callees,
                xrefs_from=candidate.xrefs_from,
                xrefs_to=candidate.xrefs_to,
                ghidra_status=candidate.ghidra_status,
                ghidra_warnings=candidate.ghidra_warnings,
            )
        )

    _persist_functions(settings, artifact.id, functions)
    return FunctionExtractionResult(artifact_id=artifact.id, functions=functions, warnings=_unique_preserve_order(warnings))


def list_functions(
    settings: Settings,
    artifact_id: str,
    sort_by: str = "risk_desc",
    suspicious: str | None = None,
    interesting: str | None = None,
    min_risk: int = 0,
) -> FunctionExtractionResult:
    result = extract_functions(settings, artifact_id)
    functions = list(result.functions)

    if suspicious:
        needle = suspicious.lower()
        functions = [function for function in functions if any(needle in indicator.lower() for indicator in function.suspicious_indicators)]

    if interesting:
        needle = interesting.lower()
        functions = [
            function
            for function in functions
            if any(needle in value.lower() for value in function.referenced_strings)
        ]

    if min_risk:
        functions = [function for function in functions if function.risk_score >= min_risk]

    if sort_by == "risk_asc":
        functions.sort(key=lambda item: (item.risk_score, item.name.lower()))
    elif sort_by == "name_asc":
        functions.sort(key=lambda item: (item.name.lower(), item.risk_score))
    elif sort_by == "name_desc":
        functions.sort(key=lambda item: (item.name.lower(), item.risk_score), reverse=True)
    else:
        functions.sort(key=lambda item: (item.risk_score, item.name.lower()), reverse=True)

    return FunctionExtractionResult(artifact_id=artifact_id, functions=functions, warnings=result.warnings)


def get_function(settings: Settings, function_id: str) -> Function | None:
    _require_project(settings)
    with session_for(settings) as session:
        statement = select(Function).where(Function.id == function_id)
        return session.exec(statement).first()


def get_functions_for_artifact(settings: Settings, artifact_id: str) -> list[Function]:
    result = extract_functions(settings, artifact_id)
    return result.functions
