from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cancer.core.artifacts import get_artifact
from cancer.core.config import Settings
from cancer.core.database import load_project, session_for
from cancer.core.logging import get_logger
from cancer.core.models import Artifact, Function
from cancer.core.paths import cancer_path, cancer_record_path

logger = get_logger(__name__)


@dataclass(frozen=True)
class GhidraStatus:
    enabled: bool
    configured: bool
    available: bool
    ghidra_home: str | None
    headless_path: str | None
    timeout_seconds: int
    warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class GhidraFunctionCandidate:
    name: str
    address: str
    size_bytes: int = 0
    calls: list[str] = field(default_factory=list)
    referenced_strings: list[str] = field(default_factory=list)
    source: str = "ghidra"
    callers: list[str] = field(default_factory=list)
    callees: list[str] = field(default_factory=list)
    xrefs_from: list[str] = field(default_factory=list)
    xrefs_to: list[str] = field(default_factory=list)
    decompiled_path: str | None = None
    decompiled_preview: str | None = None
    ghidra_status: str = "completed"
    ghidra_warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class GhidraExportBundle:
    functions: list[GhidraFunctionCandidate]
    callgraph: dict[str, list[str]]
    xrefs: dict[str, list[str]]
    strings: list[str]
    decompiled_files: dict[str, str]
    warnings: list[str]


@dataclass(frozen=True)
class GhidraRunResult:
    ok: bool
    warnings: list[str]
    exports: dict[str, Any]
    command: list[str]
    stdout: str
    stderr: str
    log_path: str


def ghidra_root(settings: Settings, artifact_id: str) -> Path:
    return cancer_path(settings, ".cancer", "analysis", "ghidra", artifact_id)


def ghidra_project_root(settings: Settings, artifact_id: str) -> Path:
    return ghidra_root(settings, artifact_id) / "project"


def ghidra_exports_root(settings: Settings, artifact_id: str) -> Path:
    return ghidra_root(settings, artifact_id) / "exports"


def ghidra_decompiled_root(settings: Settings, artifact_id: str) -> Path:
    return ghidra_exports_root(settings, artifact_id) / "decompiled"


def ghidra_log_path(settings: Settings, artifact_id: str) -> Path:
    return ghidra_root(settings, artifact_id) / "logs" / "ghidra.log"


def _scripts_root() -> Path:
    return Path(__file__).resolve().parents[1] / "analyze" / "ghidra_scripts"


def _normalize_path(value: Path | str | None) -> Path | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return Path(text)


def _resolve_headless_path(settings: Settings) -> tuple[Path | None, list[str]]:
    warnings: list[str] = []
    explicit = _normalize_path(settings.ghidra_headless_path)
    if explicit is not None:
        if explicit.exists():
            return explicit, warnings
        warnings.append(f"Ghidra headless path not found: {explicit}")
        return None, warnings

    ghidra_home = _normalize_path(settings.ghidra_home)
    if ghidra_home is None:
        warnings.append("Ghidra home is not configured")
        return None, warnings

    candidate_names = ["analyzeHeadless.bat", "analyzeHeadless.exe", "analyzeHeadless"] if os.name == "nt" else ["analyzeHeadless"]
    for candidate_name in candidate_names:
        candidate = ghidra_home / "support" / candidate_name
        if candidate.exists():
            return candidate, warnings

    warnings.append(f"Could not find analyzeHeadless under {ghidra_home}")
    return None, warnings


def check(settings: Settings) -> GhidraStatus:
    warnings: list[str] = []
    headless_path, path_warnings = _resolve_headless_path(settings)
    warnings.extend(path_warnings)
    configured = bool(headless_path)
    available = configured and settings.ghidra_enabled
    if not settings.ghidra_enabled:
        warnings.append("Ghidra integration is disabled by configuration")
    return GhidraStatus(
        enabled=settings.ghidra_enabled,
        configured=configured,
        available=available,
        ghidra_home=str(_normalize_path(settings.ghidra_home) or "") or None,
        headless_path=str(headless_path) if headless_path is not None else None,
        timeout_seconds=settings.ghidra_timeout_seconds,
        warnings=warnings,
    )


def _read_json_file(path: Path) -> Any:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return None


def _read_text_file(path: Path) -> str:
    if not path.exists():
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return ""


def _to_string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


def _coerce_size(value: Any) -> int:
    try:
        return int(value)
    except Exception:
        return 0


def _candidate_key(address: str, name: str) -> tuple[str, str]:
    return (address.strip().lower(), name.strip().lower())


def _address_from_filename(path: Path) -> str:
    stem = path.stem
    if stem.startswith("fn_"):
        return stem[3:]
    return stem


def _parse_callgraph(payload: Any) -> tuple[dict[str, list[str]], list[str]]:
    warnings: list[str] = []
    callers: dict[str, list[str]] = {}
    callees: dict[str, list[str]] = {}

    if not payload:
        return {"callers": [], "callees": []}, warnings

    edges: list[tuple[str, str]] = []
    if isinstance(payload, dict):
        if isinstance(payload.get("edges"), list):
            items = payload["edges"]
            for item in items:
                if isinstance(item, dict):
                    source = str(item.get("source") or item.get("caller") or item.get("from") or "").strip()
                    target = str(item.get("target") or item.get("callee") or item.get("to") or "").strip()
                    if source and target:
                        edges.append((source, target))
        elif isinstance(payload.get("callgraph"), list):
            for item in payload["callgraph"]:
                if isinstance(item, dict):
                    source = str(item.get("name") or item.get("caller") or item.get("source") or "").strip()
                    for target in _to_string_list(item.get("callees") or item.get("calls") or item.get("targets")):
                        if source and target:
                            edges.append((source, target))
        else:
            warnings.append("callgraph.json did not contain a recognizable edge list")
    elif isinstance(payload, list):
        for item in payload:
            if isinstance(item, dict):
                source = str(item.get("source") or item.get("caller") or item.get("from") or "").strip()
                target = str(item.get("target") or item.get("callee") or item.get("to") or "").strip()
                if source and target:
                    edges.append((source, target))

    for source, target in edges:
        callers.setdefault(target, []).append(source)
        callees.setdefault(source, []).append(target)

    return {"callers": callers, "callees": callees}, warnings


def _parse_xrefs(payload: Any) -> tuple[dict[str, list[str]], list[str]]:
    warnings: list[str] = []
    xrefs_from: dict[str, list[str]] = {}
    xrefs_to: dict[str, list[str]] = {}

    if not payload:
        return {"xrefs_from": {}, "xrefs_to": {}}, warnings

    entries: list[dict[str, Any]] = []
    if isinstance(payload, dict):
        for key in ("xrefs", "entries", "items"):
            if isinstance(payload.get(key), list):
                entries = [item for item in payload[key] if isinstance(item, dict)]
                break
    elif isinstance(payload, list):
        entries = [item for item in payload if isinstance(item, dict)]

    if not entries:
        warnings.append("xrefs.json did not contain a recognizable entry list")

    for item in entries:
        source = str(item.get("source") or item.get("from") or item.get("xref_from") or "").strip()
        target = str(item.get("target") or item.get("to") or item.get("xref_to") or "").strip()
        if source and target:
            xrefs_from.setdefault(source, []).append(target)
            xrefs_to.setdefault(target, []).append(source)

    return {"xrefs_from": xrefs_from, "xrefs_to": xrefs_to}, warnings


def load_exports(settings: Settings, artifact_id: str) -> GhidraExportBundle:
    exports_root = ghidra_exports_root(settings, artifact_id)
    decompiled_root = ghidra_decompiled_root(settings, artifact_id)
    warnings: list[str] = []

    functions_payload = _read_json_file(exports_root / "functions.json")
    callgraph_payload = _read_json_file(exports_root / "callgraph.json")
    xrefs_payload = _read_json_file(exports_root / "xrefs.json")
    strings_payload = _read_json_file(exports_root / "strings.json")

    callgraph, callgraph_warnings = _parse_callgraph(callgraph_payload)
    xrefs, xrefs_warnings = _parse_xrefs(xrefs_payload)
    warnings.extend(callgraph_warnings)
    warnings.extend(xrefs_warnings)

    strings: list[str] = []
    if isinstance(strings_payload, dict):
        strings.extend(_to_string_list(strings_payload.get("strings") or strings_payload.get("items")))
    elif isinstance(strings_payload, list):
        strings.extend(_to_string_list(strings_payload))

    decompiled_files: dict[str, str] = {}
    if decompiled_root.exists():
        for path in sorted(decompiled_root.glob("**/*")):
            if not path.is_file():
                continue
            decompiled_files[_address_from_filename(path)] = _read_text_file(path)

    function_entries: list[dict[str, Any]] = []
    if isinstance(functions_payload, dict):
        for key in ("functions", "items", "entries"):
            if isinstance(functions_payload.get(key), list):
                function_entries = [item for item in functions_payload[key] if isinstance(item, dict)]
                break
    elif isinstance(functions_payload, list):
        function_entries = [item for item in functions_payload if isinstance(item, dict)]

    functions: list[GhidraFunctionCandidate] = []
    for item in function_entries:
        address = str(item.get("address") or item.get("offset") or item.get("vaddr") or item.get("addr") or "").strip()
        name = str(item.get("name") or item.get("function") or item.get("symbol") or address or "ghidra_function").strip()
        callers = _to_string_list(item.get("callers") or callgraph["callers"].get(name, []) or callgraph["callers"].get(address, []))
        callees = _to_string_list(item.get("callees") or item.get("calls") or callgraph["callees"].get(name, []) or callgraph["callees"].get(address, []))
        xrefs_from_values = _to_string_list(item.get("xrefs_from") or xrefs["xrefs_from"].get(name, []) or xrefs["xrefs_from"].get(address, []))
        xrefs_to_values = _to_string_list(item.get("xrefs_to") or xrefs["xrefs_to"].get(name, []) or xrefs["xrefs_to"].get(address, []))
        decompiled_path = str(item.get("decompiled_path") or item.get("decompiledFile") or "").strip() or None
        decompiled_preview = item.get("decompiled_preview") or item.get("preview")
        if not decompiled_preview:
            lookup_key = address or name
            decompiled_preview = decompiled_files.get(lookup_key)
            if decompiled_preview:
                fallback_path = decompiled_root / f"fn_{lookup_key}.c"
                decompiled_path = decompiled_path or str(fallback_path.relative_to(settings.workspace_root))
        functions.append(
            GhidraFunctionCandidate(
                name=name,
                address=address or name,
                size_bytes=_coerce_size(item.get("size_bytes") or item.get("size") or item.get("length")),
                calls=callees,
                referenced_strings=_to_string_list(item.get("referenced_strings") or item.get("strings")),
                source=str(item.get("source") or "ghidra"),
                callers=callers,
                callees=callees,
                xrefs_from=xrefs_from_values,
                xrefs_to=xrefs_to_values,
                decompiled_path=decompiled_path,
                decompiled_preview=str(decompiled_preview).strip() if decompiled_preview else None,
                ghidra_status=str(item.get("ghidra_status") or item.get("status") or "completed"),
                ghidra_warnings=_to_string_list(item.get("ghidra_warnings") or item.get("warnings")),
            )
        )

    if not functions and not decompiled_files and not strings and not callgraph["callers"] and not xrefs["xrefs_from"]:
        return GhidraExportBundle(functions=[], callgraph={}, xrefs={}, strings=[], decompiled_files={}, warnings=warnings)

    return GhidraExportBundle(functions=functions, callgraph=callgraph, xrefs=xrefs, strings=strings, decompiled_files=decompiled_files, warnings=warnings)


def _write_log(settings: Settings, artifact_id: str, command: list[str], stdout: str, stderr: str, returncode: int | None, extra_warnings: list[str]) -> Path:
    log_path = ghidra_log_path(settings, artifact_id)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        f"Command: {' '.join(command)}",
        f"Return code: {returncode if returncode is not None else 'n/a'}",
    ]
    if extra_warnings:
        lines.append("Warnings:")
        lines.extend(f"- {warning}" for warning in extra_warnings)
    if stdout:
        lines.append("STDOUT:")
        lines.append(stdout)
    if stderr:
        lines.append("STDERR:")
        lines.append(stderr)
    log_path.write_text("\n".join(lines), encoding="utf-8")
    return log_path


def build_command(settings: Settings, artifact: Artifact) -> tuple[list[str], list[str]]:
    status = check(settings)
    warnings = list(status.warnings)
    headless_path = status.headless_path
    if headless_path is None:
        return [], warnings

    project_root = ghidra_project_root(settings, artifact.id)
    project_root.mkdir(parents=True, exist_ok=True)
    exports_root = ghidra_exports_root(settings, artifact.id)
    exports_root.mkdir(parents=True, exist_ok=True)
    ghidra_decompiled_root(settings, artifact.id).mkdir(parents=True, exist_ok=True)
    ghidra_log_path(settings, artifact.id).parent.mkdir(parents=True, exist_ok=True)

    command = [
        str(headless_path),
        str(project_root),
        f"cancer_{artifact.id[:8]}",
        "-import",
        str(cancer_record_path(settings, artifact.workspace_path)),
        "-scriptPath",
        str(_scripts_root()),
        "-postScript",
        "export_functions.py",
        str(exports_root),
        "-postScript",
        "export_callgraph.py",
        str(exports_root),
        "-postScript",
        "export_xrefs.py",
        str(exports_root),
        "-postScript",
        "export_strings.py",
        str(exports_root),
        "-postScript",
        "export_decompiled.py",
        str(exports_root),
        "-overwrite",
    ]
    return command, warnings


def read_decompiled_function(settings: Settings, function_id: str) -> dict[str, Any] | None:
    with session_for(settings) as session:
        from sqlmodel import select

        statement = select(Function).where(Function.id == function_id)
        function = session.exec(statement).first()

    if function is None:
        return None

    decompiled_text = ""
    if function.decompiled_path:
        decompiled_path = cancer_record_path(settings, function.decompiled_path)
        if decompiled_path.exists():
            decompiled_text = _read_text_file(decompiled_path)

    preview = function.decompiled_preview or (decompiled_text[:1200] if decompiled_text else None)
    return {
        "function_id": function.id,
        "artifact_id": function.artifact_id,
        "decompiled_path": function.decompiled_path,
        "decompiled_preview": preview,
        "decompiled_text": decompiled_text or None,
        "source": function.source,
        "callers": list(function.callers),
        "callees": list(function.callees),
        "xrefs_from": list(function.xrefs_from),
        "xrefs_to": list(function.xrefs_to),
        "ghidra_status": function.ghidra_status,
        "ghidra_warnings": list(function.ghidra_warnings),
    }


def get_callgraph(settings: Settings, artifact_id: str) -> dict[str, Any]:
    """Build call graph data for an artifact.

    Uses Ghidra-enriched Function records when available, falls back to
    the lightweight extractor (callers/callees fields).  Returns a safe
    empty result if the artifact has no functions yet.
    """
    from cancer.core.functions import list_functions

    fn_result = list_functions(settings, artifact_id)
    functions = fn_result.functions
    warnings = list(fn_result.warnings)

    name_to_fn: dict[str, Any] = {fn.name: fn for fn in functions}
    id_to_fn: dict[str, Any] = {fn.id: fn for fn in functions}

    nodes = [
        {
            "id": fn.id,
            "name": fn.name,
            "address": fn.address or "",
            "risk_score": fn.risk_score,
            "source": fn.source,
            "has_decompiled": bool(fn.decompiled_path),
            "suspicious_indicators": list(fn.suspicious_indicators or []),
        }
        for fn in functions
    ]

    # Collect edges (deduplicated by (src_id, tgt_id))
    edge_set: set[tuple[str, str]] = set()
    for fn in functions:
        for callee_name in (fn.callees or []):
            callee_fn = name_to_fn.get(callee_name)
            if callee_fn and callee_fn.id != fn.id:
                edge_set.add((fn.id, callee_fn.id))

    edges = [{"source": src, "target": tgt, "kind": "call"} for src, tgt in sorted(edge_set)]

    data_source = "ghidra" if any(fn.source == "ghidra" for fn in functions) else "basic"
    return {
        "artifact_id": artifact_id,
        "nodes": nodes,
        "edges": edges,
        "warnings": warnings,
        "source": data_source,
    }


def get_xrefs(settings: Settings, artifact_id: str) -> dict[str, Any]:
    """Get cross-reference data for an artifact."""
    from cancer.core.functions import list_functions

    fn_result = list_functions(settings, artifact_id)
    functions = fn_result.functions
    warnings = list(fn_result.warnings)

    xrefs: list[dict[str, str]] = []
    for fn in functions:
        addr = fn.address or fn.name
        for src in (fn.xrefs_from or []):
            xrefs.append({"source": src, "target": addr, "kind": "xref"})
        for tgt in (fn.xrefs_to or []):
            xrefs.append({"source": addr, "target": tgt, "kind": "xref"})

    data_source = "ghidra" if any(fn.source == "ghidra" for fn in functions) else "basic"
    return {
        "artifact_id": artifact_id,
        "xrefs": xrefs,
        "warnings": warnings,
        "source": data_source,
    }


class GhidraHeadlessRunner:
    def check(self, settings: Settings) -> GhidraStatus:
        return check(settings)

    def analyze(self, settings: Settings, artifact_id: str) -> GhidraRunResult:
        artifact = get_artifact(settings, artifact_id)
        if artifact is None:
            warning = f"Artifact not found: {artifact_id}"
            log_path = _write_log(settings, artifact_id, [], "", warning, None, [warning])
            return GhidraRunResult(ok=False, warnings=[warning], exports={}, command=[], stdout="", stderr=warning, log_path=str(log_path))

        status = self.check(settings)
        warnings = list(status.warnings)
        if not settings.ghidra_enabled:
            warnings.append("Ghidra integration is disabled")
            log_path = _write_log(settings, artifact.id, [], "", "", None, warnings)
            return GhidraRunResult(ok=False, warnings=warnings, exports={}, command=[], stdout="", stderr="", log_path=str(log_path))

        command, command_warnings = build_command(settings, artifact)
        warnings.extend(command_warnings)
        if not command:
            log_path = _write_log(settings, artifact.id, [], "", "", None, warnings)
            return GhidraRunResult(ok=False, warnings=warnings, exports={}, command=[], stdout="", stderr="", log_path=str(log_path))

        project_root = ghidra_project_root(settings, artifact.id)
        project_root.mkdir(parents=True, exist_ok=True)
        log_path = ghidra_log_path(settings, artifact.id)
        log_path.parent.mkdir(parents=True, exist_ok=True)

        stdout = ""
        stderr = ""
        returncode: int | None = None
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=settings.ghidra_timeout_seconds,
                check=False,
            )
            stdout = completed.stdout or ""
            stderr = completed.stderr or ""
            returncode = completed.returncode
            if returncode != 0:
                warnings.append(f"Ghidra headless exited with code {returncode}")
        except subprocess.TimeoutExpired:
            warnings.append(f"Ghidra analysis timed out after {settings.ghidra_timeout_seconds} seconds")
            stderr = "Timed out"
        except FileNotFoundError:
            warnings.append("Ghidra headless executable was not found")
        except OSError as error:
            warnings.append(f"Failed to launch Ghidra headless: {error}")

        log_path = _write_log(settings, artifact.id, command, stdout, stderr, returncode, warnings)
        bundle = load_exports(settings, artifact.id)
        exports = {
            "functions": [candidate.__dict__ for candidate in bundle.functions],
            "callgraph": bundle.callgraph,
            "xrefs": bundle.xrefs,
            "strings": bundle.strings,
            "decompiled_files": bundle.decompiled_files,
        }

        if not bundle.functions and not bundle.decompiled_files and not bundle.strings:
            warnings.append("Ghidra completed but no exports were produced")

        if returncode == 0 or bundle.functions or bundle.decompiled_files:
            try:
                from cancer.core.functions import extract_functions

                extract_functions(settings, artifact.id)
            except Exception as error:
                warnings.append(f"Failed to refresh function records after Ghidra analysis: {error}")

        ok = (returncode == 0) and not any("timed out" in warning.lower() for warning in warnings)
        return GhidraRunResult(ok=ok, warnings=_unique_preserve_order(warnings), exports=exports, command=command, stdout=stdout, stderr=stderr, log_path=str(log_path))


def _unique_preserve_order(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        normalized = value.strip()
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        result.append(normalized)
    return result