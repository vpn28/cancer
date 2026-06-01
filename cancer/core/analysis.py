from __future__ import annotations

import re
import shutil
import subprocess
import struct
from pathlib import Path

from sqlmodel import select

from cancer.core.artifacts import get_artifact
from cancer.core.config import Settings
from cancer.core.database import load_project, session_for
from cancer.core.logging import get_logger
from cancer.core.models import AnalysisResult, Artifact
from cancer.core.paths import cancer_record_path

logger = get_logger(__name__)

ANALYZER_VERSION = "phase3-v1"

SUSPICIOUS_API_PATTERNS = [
    "strcpy",
    "strcat",
    "sprintf",
    "vsprintf",
    "gets",
    "memcpy",
    "memmove",
    "system",
    "popen",
    "execve",
    "CreateProcess",
    "ShellExecute",
    "dlopen",
    "dlsym",
    "LoadLibrary",
    "GetProcAddress",
    "socket",
    "bind",
    "listen",
    "accept",
    "connect",
    "recv",
    "send",
    "recvfrom",
    "sendto",
    "open",
    "fopen",
    "read",
    "fread",
    "CreateFile",
    "ReadFile",
]

INTERESTING_STRING_PATTERNS = [
    "http",
    "https",
    "content-length",
    "authorization",
    "bearer",
    "password",
    "passwd",
    "token",
    "secret",
    "/api/",
    "upload",
    "download",
    "admin",
    "debug",
    "shell",
    "cmd",
]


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


def _read_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError:
        return b""


def _extract_ascii_strings(path: Path) -> list[str]:
    data = _read_bytes(path)
    if not data:
        return []

    pattern = re.compile(rb"[ -~]{4,}")
    values = [match.decode("utf-8", errors="ignore") for match in pattern.findall(data)]
    return _unique_preserve_order(values)


def _extract_strings(path: Path) -> list[str]:
    values: list[str] = []
    tool_output = _run_tool("strings", ["-a", "-n", "4", str(path)])
    if tool_output:
        values.extend(line.strip() for line in tool_output.splitlines() if line.strip())
    values.extend(_extract_ascii_strings(path))
    return _unique_preserve_order(values)


def _format_from_magic(path: Path) -> str:
    data = _read_bytes(path)[:8]
    if data.startswith(b"\x7fELF"):
        return "ELF"
    if data.startswith(b"MZ"):
        return "PE"

    if len(data) >= 4:
        magic = struct.unpack(">I", data[:4])[0]
        if magic in {0xFEEDFACE, 0xFEEDFACF, 0xCAFEBABE, 0xCFFAEDFE}:
            return "Mach-O"

    return "Unknown"


def _format_from_text(output: str | None, path: Path) -> str:
    text = (output or "").lower()
    if "elf" in text:
        return "ELF"
    if "pe32" in text or "portable executable" in text or "ms windows" in text:
        return "PE"
    if "mach-o" in text or "macho" in text:
        return "Mach-O"

    return _format_from_magic(path)


def _architecture_from_text(output: str | None) -> str:
    text = (output or "").lower()
    patterns = [
        ("x86_64", ["x86-64", "x86_64", "amd64", "intel 80386", "x86-64"]),
        ("x86", ["i386", "80386", "ia-32", "x86"]),
        ("aarch64", ["aarch64", "arm64"]),
        ("arm", ["arm"]),
        ("mips", ["mips"]),
        ("risc-v", ["risc-v", "riscv"]),
        ("ppc64", ["powerpc64", "ppc64"]),
    ]

    for architecture, tokens in patterns:
        if any(token in text for token in tokens):
            return architecture
    return "unknown"


def _platform_from_text(output: str | None, file_format: str) -> str:
    text = (output or "").lower()
    if "linux" in text or file_format == "ELF":
        return "linux"
    if "windows" in text or file_format == "PE":
        return "windows"
    if "darwin" in text or "mac os" in text or file_format == "Mach-O":
        return "macos"
    return "unknown"


def _file_metadata(path: Path) -> tuple[str, str, str, list[str]]:
    warnings: list[str] = []
    file_output = _run_tool("file", ["-b", str(path)])
    if file_output is None:
        warnings.append("file command unavailable; using fallback detection")

    file_format = _format_from_text(file_output, path)
    architecture = _architecture_from_text(file_output)
    platform = _platform_from_text(file_output, file_format)

    if architecture == "unknown" and file_format == "ELF":
        header_output = _run_tool("readelf", ["-h", str(path)])
        if header_output:
            architecture = _architecture_from_text(header_output)
            if platform == "unknown":
                platform = _platform_from_text(header_output, file_format)

    return file_format, architecture, platform, warnings


def _parse_imports_from_text(output: str | None) -> list[str]:
    if not output:
        return []

    imports: list[str] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        candidate: str | None = None
        if " UND " in f" {stripped} ":
            tail = stripped.split("UND", 1)[1].strip()
            if tail:
                candidate = tail.split()[0]
        elif "dll name:" in stripped.lower():
            candidate = stripped.split(":", 1)[1].strip()
        elif stripped[0].isalnum() and len(stripped.split()) <= 5:
            candidate = stripped.split()[-1]

        if candidate:
            candidate = candidate.split("@", 1)[0].strip()
            candidate = candidate.strip("()[]<>,")
            if candidate:
                imports.append(candidate)

    return _unique_preserve_order(imports)


def _extract_imports(path: Path, file_format: str) -> tuple[list[str], list[str]]:
    warnings: list[str] = []
    imports: list[str] = []

    candidates: list[tuple[str, list[str]]] = []
    if file_format == "ELF":
        candidates.extend(
            [
                ("readelf", ["-Ws", str(path)]),
                ("objdump", ["-T", str(path)]),
            ]
        )
    else:
        candidates.extend(
            [
                ("rabin2", ["-i", str(path)]),
                ("objdump", ["-p", str(path)]),
                ("readelf", ["-Ws", str(path)]),
            ]
        )

    for tool, args in candidates:
        output = _run_tool(tool, args)
        if output is None:
            warnings.append(f"{tool} command unavailable for import extraction")
            continue

        imports.extend(_parse_imports_from_text(output))
        if imports:
            break

    return _unique_preserve_order(imports), warnings


def _extract_sections(path: Path, file_format: str) -> tuple[list[str], list[str]]:
    warnings: list[str] = []
    sections: list[str] = []

    if file_format == "ELF":
        output = _run_tool("readelf", ["-S", str(path)])
        if output is None:
            warnings.append("readelf command unavailable for section extraction")
        else:
            for line in output.splitlines():
                match = re.search(r"\[\s*\d+\]\s+([.A-Za-z0-9_\-]+)", line)
                if match:
                    sections.append(match.group(1))
    else:
        output = _run_tool("objdump", ["-h", str(path)])
        if output is None:
            warnings.append("objdump command unavailable for section extraction")
        else:
            for line in output.splitlines():
                match = re.match(r"\s*\d+\s+([.A-Za-z0-9_\-]+)\s", line)
                if match:
                    sections.append(match.group(1))

    return _unique_preserve_order(sections), warnings


def _parse_checksec_output(output: str) -> dict[str, str]:
    text = output.lower()
    hardening = {
        "pie": "unknown",
        "nx": "unknown",
        "relro": "unknown",
        "canary": "unknown",
        "stripped": "unknown",
    }

    if "canary found" in text:
        hardening["canary"] = "yes"
    elif "no canary" in text:
        hardening["canary"] = "no"

    if "nx enabled" in text:
        hardening["nx"] = "yes"
    elif "nx disabled" in text:
        hardening["nx"] = "no"

    if "full relro" in text:
        hardening["relro"] = "full"
    elif "partial relro" in text:
        hardening["relro"] = "partial"
    elif "no relro" in text:
        hardening["relro"] = "no"

    if "pie enabled" in text:
        hardening["pie"] = "yes"
    elif "no pie" in text:
        hardening["pie"] = "no"

    if "not stripped" in text:
        hardening["stripped"] = "no"
    elif "stripped" in text:
        hardening["stripped"] = "yes"

    return hardening


def _parse_hardening_from_text(file_output: str | None, imports: list[str], path: Path, file_format: str) -> tuple[dict[str, str], list[str]]:
    warnings: list[str] = []
    hardening = {
        "pie": "unknown",
        "nx": "unknown",
        "relro": "unknown",
        "canary": "unknown",
        "stripped": "unknown",
    }

    checksec_output = _run_tool("checksec", ["--file", str(path)])
    if checksec_output:
        hardening.update(_parse_checksec_output(checksec_output))
    else:
        warnings.append("checksec command unavailable; using best-effort heuristics")

    text = (file_output or "").lower()
    if hardening["pie"] == "unknown":
        if "pie executable" in text or (file_format == "ELF" and "type: dyna" in text):
            hardening["pie"] = "yes"
        elif "no pie" in text or "executable" in text:
            hardening["pie"] = "no"

    if hardening["stripped"] == "unknown":
        if "not stripped" in text:
            hardening["stripped"] = "no"
        elif "stripped" in text:
            hardening["stripped"] = "yes"

    if hardening["canary"] == "unknown" and any(symbol == "__stack_chk_fail" for symbol in imports):
        hardening["canary"] = "yes"

    if file_format == "ELF":
        header_output = _run_tool("readelf", ["-l", str(path)])
        if header_output:
            header_text = header_output.lower()
            if hardening["nx"] == "unknown":
                for line in header_output.splitlines():
                    if "gnu_stack" in line.lower():
                        hardening["nx"] = "no" if "e" in line.split()[-1].lower() else "yes"
                        break
            if hardening["relro"] == "unknown":
                if "gnu_relro" in header_text and "bind_now" in header_text:
                    hardening["relro"] = "full"
                elif "gnu_relro" in header_text:
                    hardening["relro"] = "partial"
                elif "relro" in header_text:
                    hardening["relro"] = "partial"

    return hardening, warnings


def _scan_matching_values(values: list[str], patterns: list[str]) -> list[str]:
    matches: list[str] = []
    for value in values:
        lowered_value = value.lower()
        if any(pattern.lower() in lowered_value for pattern in patterns):
            matches.append(value)
    return _unique_preserve_order(matches)


def _artifact_path(settings: Settings, artifact: Artifact) -> Path:
    return cancer_record_path(settings, artifact.workspace_path)


def _require_project(settings: Settings) -> None:
    if load_project(settings) is None:
        raise ValueError("No Cancer project found in this workspace. Run `cancer init <project-name>` first.")


def _load_artifact(settings: Settings, artifact_id: str) -> Artifact:
    _require_project(settings)
    artifact = get_artifact(settings, artifact_id)
    if artifact is None:
        raise LookupError(f"Artifact not found: {artifact_id}")
    return artifact


def _build_analysis(settings: Settings, artifact: Artifact) -> AnalysisResult:
    artifact_path = _artifact_path(settings, artifact)
    if not artifact_path.exists():
        raise FileNotFoundError(f"Artifact file missing from workspace: {artifact_path}")

    file_output = _run_tool("file", ["-b", str(artifact_path)])
    file_format, architecture, platform, warnings = _file_metadata(artifact_path)

    strings = _extract_strings(artifact_path)
    if _run_tool("strings", ["-a", "-n", "4", str(artifact_path)]) is None:
        warnings.append("strings command unavailable; using byte scan fallback")

    imports, import_warnings = _extract_imports(artifact_path, file_format)
    warnings.extend(import_warnings)

    sections, section_warnings = _extract_sections(artifact_path, file_format)
    warnings.extend(section_warnings)

    hardening, hardening_warnings = _parse_hardening_from_text(file_output, imports, artifact_path, file_format)
    warnings.extend(hardening_warnings)

    suspicious_apis = _scan_matching_values(imports + strings, SUSPICIOUS_API_PATTERNS)
    interesting_strings = _scan_matching_values(strings, INTERESTING_STRING_PATTERNS)

    return AnalysisResult(
        artifact_id=artifact.id,
        analyzer_version=ANALYZER_VERSION,
        status="completed",
        file_format=file_format,
        architecture=architecture,
        platform=platform,
        sections=sections,
        hardening=hardening,
        imports=imports,
        strings=strings,
        suspicious_apis=suspicious_apis,
        interesting_strings=interesting_strings,
        warnings=_unique_preserve_order(warnings),
    )


def run_analysis(settings: Settings, artifact_id: str) -> AnalysisResult:
    artifact = _load_artifact(settings, artifact_id)
    analysis = _build_analysis(settings, artifact)

    with session_for(settings) as session:
        statement = select(AnalysisResult).where(AnalysisResult.artifact_id == artifact.id)
        existing = session.exec(statement).first()
        if existing is None:
            session.add(analysis)
            session.commit()
            session.refresh(analysis)
            logger.info("analysis.run artifact_id=%s status=%s", artifact.id, analysis.status)
            return analysis

        for field_name in (
            "analyzer_version",
            "status",
            "file_format",
            "architecture",
            "platform",
            "sections",
            "hardening",
            "imports",
            "strings",
            "suspicious_apis",
            "interesting_strings",
            "warnings",
        ):
            setattr(existing, field_name, getattr(analysis, field_name))
        session.add(existing)
        session.commit()
        session.refresh(existing)
        logger.info("analysis.update artifact_id=%s status=%s", artifact.id, existing.status)
        return existing


def get_analysis(settings: Settings, artifact_id: str) -> AnalysisResult:
    _require_project(settings)
    with session_for(settings) as session:
        statement = select(AnalysisResult).where(AnalysisResult.artifact_id == artifact_id)
        analysis = session.exec(statement).first()
        if analysis is None:
            raise LookupError(f"No analysis found for artifact: {artifact_id}")
        return analysis


def get_analysis_strings(settings: Settings, artifact_id: str) -> tuple[list[str], list[str]]:
    analysis = get_analysis(settings, artifact_id)
    return analysis.strings, analysis.warnings


def get_analysis_imports(settings: Settings, artifact_id: str) -> tuple[list[str], list[str]]:
    analysis = get_analysis(settings, artifact_id)
    return analysis.imports, analysis.warnings
