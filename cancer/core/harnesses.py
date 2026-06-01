from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import delete
from sqlmodel import select

from cancer.core.analysis import get_analysis, run_analysis
from cancer.core.artifacts import get_artifact
from cancer.core.config import Settings
from cancer.core.database import load_project, session_for
from cancer.core.logging import get_logger
from cancer.core.models import Artifact, Harness
from cancer.core.paths import cancer_path, cancer_record_path, cancer_record_relative_path

logger = get_logger(__name__)

HARNESS_TYPES = ("file", "stdin", "afl", "libfuzzer", "boofuzz")


@dataclass(frozen=True)
class HarnessGenerationResult:
    harness: Harness
    warnings: list[str]


@dataclass(frozen=True)
class HarnessCollectionResult:
    artifact_id: str
    items: list[Harness]
    warnings: list[str]


@dataclass(frozen=True)
class HarnessFileBundle:
    source_text: str
    readme_text: str
    build_script_text: str


def _require_project(settings: Settings) -> None:
    if load_project(settings) is None:
        raise ValueError("No Cancer project found in this workspace. Run `cancer init <project-name>` first.")


def _load_artifact_and_analysis(settings: Settings, artifact_id: str) -> tuple[Artifact, object]:
    _require_project(settings)
    artifact = get_artifact(settings, artifact_id)
    if artifact is None:
        raise LookupError(f"Artifact not found: {artifact_id}")

    try:
        analysis = get_analysis(settings, artifact_id)
    except LookupError:
        analysis = run_analysis(settings, artifact_id)

    return artifact, analysis


def _harness_directory(settings: Settings, harness_id: str) -> Path:
    return cancer_path(settings, ".cancer", "harnesses", harness_id)


def _source_filename(harness_type: str) -> str:
    if harness_type == "libfuzzer":
        return "harness.cc"
    if harness_type == "boofuzz":
        return "harness.py"
    return "harness.c"


def _write_harness_files(settings: Settings, harness: Harness, bundle: HarnessFileBundle) -> None:
    harness_dir = _harness_directory(settings, harness.id)
    harness_dir.mkdir(parents=True, exist_ok=True)
    source_path = cancer_record_path(settings, harness.path)
    readme_path = cancer_record_path(settings, harness.readme_path)
    build_script_path = harness_dir / "build.sh"
    source_path.write_text(bundle.source_text, encoding="utf-8")
    readme_path.write_text(bundle.readme_text, encoding="utf-8")
    build_script_path.write_text(bundle.build_script_text, encoding="utf-8")


def _artifact_summary(artifact: Artifact, analysis: object) -> list[str]:
    warnings = getattr(analysis, "warnings", []) or []
    suspicious = getattr(analysis, "suspicious_apis", []) or []
    interesting = getattr(analysis, "interesting_strings", []) or []
    summary = [
        f"Artifact filename: {artifact.filename}",
        f"Detected type: {artifact.detected_type}",
        f"File format: {getattr(analysis, 'file_format', 'unknown')}",
        f"Architecture: {getattr(analysis, 'architecture', 'unknown')}",
        f"Platform: {getattr(analysis, 'platform', 'unknown')}",
    ]
    if suspicious:
        summary.append(f"Suspicious APIs: {', '.join(suspicious[:10])}")
    if interesting:
        summary.append(f"Interesting strings: {', '.join(interesting[:10])}")
    if warnings:
        summary.append(f"Analysis warnings: {', '.join(warnings[:5])}")
    return summary


def _build_c_harness_source(artifact: Artifact, harness_type: str) -> tuple[str, str]:
    lines = [
        "/*",
        " * Cancer harness template for authorized local/lab fuzzing only.",
        f" * Artifact: {artifact.filename}",
        f" * Mode: {harness_type}",
        " * Customize the parser entry point before using this against any target.",
        " */",
        "#include <errno.h>",
        "#include <stdint.h>",
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "#include <string.h>",
        "",
        "static int process_input(const uint8_t *data, size_t size) {",
        "    (void)data;",
        "    (void)size;",
        "    /* TODO: replace this stub with a local call into your parser or decoder. */",
        "    return 0;",
        "}",
        "",
    ]

    if harness_type == "file":
        lines.extend(
            [
                "int main(int argc, char **argv) {",
                "    if (argc < 2) {",
                "        fprintf(stderr, \"usage: %s <input-file>\\n\", argv[0]);",
                "        return 1;",
                "    }",
                "",
                "    FILE *file = fopen(argv[1], \"rb\");",
                "    if (file == NULL) {",
                "        perror(\"fopen\");",
                "        return 1;",
                "    }",
                "",
                "    if (fseek(file, 0, SEEK_END) != 0) {",
                "        perror(\"fseek\");",
                "        fclose(file);",
                "        return 1;",
                "    }",
                "",
                "    long file_size = ftell(file);",
                "    if (file_size < 0) {",
                "        perror(\"ftell\");",
                "        fclose(file);",
                "        return 1;",
                "    }",
                "",
                "    rewind(file);",
                "    uint8_t *buffer = (uint8_t *)malloc((size_t)file_size);",
                "    if (buffer == NULL) {",
                "        perror(\"malloc\");",
                "        fclose(file);",
                "        return 1;",
                "    }",
                "",
                "    size_t bytes_read = fread(buffer, 1, (size_t)file_size, file);",
                "    fclose(file);",
                "",
                "    int result = process_input(buffer, bytes_read);",
                "    free(buffer);",
                "    return result;",
                "}",
            ]
        )
    else:
        lines.extend(
            [
                "int main(void) {",
                "    uint8_t buffer[4096];",
                "    size_t bytes_read = fread(buffer, 1, sizeof(buffer), stdin);",
                "    return process_input(buffer, bytes_read);",
                "}",
            ]
        )

    return "\n".join(lines) + "\n", _build_script_for_type(harness_type, "harness.c")


def _build_afl_source(artifact: Artifact) -> tuple[str, str]:
    lines = [
        "/*",
        " * Cancer AFL++ harness template for authorized local/lab fuzzing only.",
        f" * Artifact: {artifact.filename}",
        " * Customize the parser entry point before fuzzing.",
        " */",
        "#include <stdint.h>",
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "#ifdef __AFL_HAVE_MANUAL_CONTROL",
        "#include <unistd.h>",
        "#endif",
        "",
        "static int process_input(const uint8_t *data, size_t size) {",
        "    (void)data;",
        "    (void)size;",
        "    return 0;",
        "}",
        "",
        "int main(void) {",
        "#ifdef __AFL_HAVE_MANUAL_CONTROL",
        "    __AFL_INIT();",
        "#endif",
        "",
        "    uint8_t buffer[4096];",
        "    while (1) {",
        "#ifdef __AFL_HAVE_MANUAL_CONTROL",
        "        ssize_t bytes_read = read(STDIN_FILENO, buffer, sizeof(buffer));",
        "        if (bytes_read <= 0) {",
        "            break;",
        "        }",
        "        process_input(buffer, (size_t)bytes_read);",
        "#else",
        "        size_t bytes_read = fread(buffer, 1, sizeof(buffer), stdin);",
        "        if (bytes_read == 0) {",
        "            break;",
        "        }",
        "        process_input(buffer, bytes_read);",
        "#endif",
        "    }",
        "",
        "    return 0;",
        "}",
    ]
    return "\n".join(lines) + "\n", _build_script_for_type("afl", "harness.c")


def _build_libfuzzer_source(artifact: Artifact) -> tuple[str, str]:
    lines = [
        "// Cancer libFuzzer harness template for authorized local/lab fuzzing only.",
        f"// Artifact: {artifact.filename}",
        "// Customize the parser entry point before using this against any target.",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
        "extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {",
        "    (void)data;",
        "    (void)size;",
        "    return 0;",
        "}",
    ]
    return "\n".join(lines) + "\n", _build_script_for_type("libfuzzer", "harness.cc")


def _build_boofuzz_source(artifact: Artifact) -> tuple[str, str]:
    lines = [
        '"""',
        "Cancer boofuzz harness template for authorized local/lab fuzzing only.",
        f"Artifact: {artifact.filename}",
        "Customize the target host, port, framing, and field lengths for your lab setup.",
        '"""',
        "",
        "from boofuzz import Session, SocketConnection, Target, s_block, s_get, s_initialize, s_string",
        "",
        "",
        "def build_session() -> Session:",
        '    session = Session(target=Target(connection=SocketConnection("127.0.0.1", 1337, proto="tcp")))',
        '    s_initialize("request")',
        '    with s_block("request"):',
        '        s_string("AAAA")',
        '    session.connect(s_get("request"))',
        "    return session",
        "",
        "",
        'if __name__ == "__main__":',
        "    build_session().fuzz()",
    ]
    return "\n".join(lines) + "\n", _build_script_for_type("boofuzz", "harness.py")


def _build_script_for_type(harness_type: str, source_name: str) -> str:
    if harness_type == "libfuzzer":
        return "\n".join(
            [
                "#!/usr/bin/env bash",
                "set -eu",
                "",
                "CXX=${CXX:-clang++}",
                f'"$CXX" -std=c++17 -O1 -g -fsanitize=fuzzer,address,undefined "{source_name}" -o harness',
                "",
            ]
        )

    if harness_type == "boofuzz":
        return "\n".join(
            [
                "#!/usr/bin/env bash",
                "set -eu",
                "",
                "python -m pip install -U boofuzz",
                f'python "{source_name}"',
                "",
            ]
        )

    if harness_type == "afl":
        return "\n".join(
            [
                "#!/usr/bin/env bash",
                "set -eu",
                "",
                "CC=${CC:-afl-clang-fast}",
                f'"$CC" -O1 -g -fsanitize=address -fno-omit-frame-pointer "{source_name}" -o harness',
                "",
            ]
        )

    return "\n".join(
        [
            "#!/usr/bin/env bash",
            "set -eu",
            "",
            "CC=${CC:-cc}",
            f'"$CC" -O2 -Wall -Wextra "{source_name}" -o harness',
            "",
        ]
    )


def _build_readme(artifact: Artifact, analysis: object, harness_type: str, source_name: str) -> str:
    purpose_map = {
        "file": "File-input C harness",
        "stdin": "Stdin C harness",
        "afl": "AFL++ harness template",
        "libfuzzer": "libFuzzer C++ harness template",
        "boofuzz": "boofuzz Python protocol template",
    }
    build_map = {
        "file": f"bash build.sh  # produces ./harness from {source_name}",
        "stdin": f"bash build.sh  # produces ./harness from {source_name}",
        "afl": f"bash build.sh  # compile with afl-clang-fast from {source_name}",
        "libfuzzer": f"bash build.sh  # compile with clang++ and libFuzzer flags from {source_name}",
        "boofuzz": f"bash build.sh  # installs boofuzz and runs {source_name}",
    }
    run_map = {
        "file": "./harness <sample-file>",
        "stdin": "cat <sample-file> | ./harness",
        "afl": "afl-fuzz -i corpus -o findings ./harness @@",
        "libfuzzer": "./harness -runs=1000 corpus",
        "boofuzz": "python harness.py",
    }
    lines = [
        f"# {purpose_map[harness_type]}",
        "",
        f"Artifact: {artifact.filename}",
        f"Format: {getattr(analysis, 'file_format', 'unknown')}",
        f"Architecture: {getattr(analysis, 'architecture', 'unknown')}",
        f"Platform: {getattr(analysis, 'platform', 'unknown')}",
        "",
        "## Purpose",
        "",
        "This harness is a generic starting point for authorized local or lab fuzzing only.",
        "",
        "## How to build",
        "",
        build_map[harness_type],
        "",
        "## How to run locally",
        "",
        run_map[harness_type],
        "",
        "## How to use with a fuzzing engine",
        "",
        _fuzzing_engine_hint(harness_type),
        "",
        "## Safety notes",
        "",
        "- Keep testing inside your own lab or isolated reproduction environment.",
        "- Do not direct the harness at public systems or unowned targets.",
        "- Do not add exploit payloads or weaponized behavior.",
        "",
        "## What to customize",
        "",
        "- Replace the stub `process_input` logic with the parser or decoder entry point you are studying.",
        "- Adjust buffer handling, protocol framing, and initialization for the target format.",
        "- Review the artifact analysis before using the harness for any experiment.",
        "",
        "## Analysis summary",
        "",
    ]
    lines.extend([f"- {line}" for line in _artifact_summary(artifact, analysis)])
    return "\n".join(lines) + "\n"


def _fuzzing_engine_hint(harness_type: str) -> str:
    if harness_type == "afl":
        return "AFL++ expects a corpus directory and an instrumented binary. Start with a small seed corpus and iterate locally."
    if harness_type == "libfuzzer":
        return "libFuzzer works best with a compiler-instrumented binary and a seed corpus of representative samples."
    if harness_type == "boofuzz":
        return "boofuzz is suitable for protocol-level stateful testing against a local service under your control."
    return "Use a small, representative seed corpus and run only inside your local lab environment."


def _persist_harness(settings: Settings, harness: Harness) -> Harness:
    with session_for(settings) as session:
        session.add(harness)
        session.commit()
        session.refresh(harness)
        return harness


def generate_harness(settings: Settings, artifact_id: str, harness_type: str) -> HarnessGenerationResult:
    if harness_type not in HARNESS_TYPES:
        raise ValueError(f"Unsupported harness type: {harness_type}")

    artifact, analysis = _load_artifact_and_analysis(settings, artifact_id)
    harness = Harness(
        artifact_id=artifact.id,
        harness_type=harness_type,
        path="",
        readme_path="",
        status="generated",
    )

    harness_dir = _harness_directory(settings, harness.id)
    source_name = _source_filename(harness_type)
    harness.path = cancer_record_relative_path(settings, harness_dir / source_name)
    harness.readme_path = cancer_record_relative_path(settings, harness_dir / "README.md")

    if harness_type in {"file", "stdin"}:
        source_text, build_script_text = _build_c_harness_source(artifact, harness_type)
    elif harness_type == "afl":
        source_text, build_script_text = _build_afl_source(artifact)
    elif harness_type == "libfuzzer":
        source_text, build_script_text = _build_libfuzzer_source(artifact)
    else:
        source_text, build_script_text = _build_boofuzz_source(artifact)

    bundle = HarnessFileBundle(
        source_text=source_text,
        readme_text=_build_readme(artifact, analysis, harness_type, source_name),
        build_script_text=build_script_text,
    )
    _write_harness_files(settings, harness, bundle)
    _persist_harness(settings, harness)
    logger.info("harness.generate artifact_id=%s harness_id=%s harness_type=%s", artifact.id, harness.id, harness_type)
    return HarnessGenerationResult(harness=harness, warnings=[])


def list_harnesses(settings: Settings, artifact_id: str) -> HarnessCollectionResult:
    _require_project(settings)
    artifact = get_artifact(settings, artifact_id)
    if artifact is None:
        raise LookupError(f"Artifact not found: {artifact_id}")

    with session_for(settings) as session:
        statement = select(Harness).where(Harness.artifact_id == artifact.id).order_by(Harness.created_at.desc())
        items = list(session.exec(statement).all())
    return HarnessCollectionResult(artifact_id=artifact.id, items=items, warnings=[])


def get_harness(settings: Settings, harness_id: str) -> Harness | None:
    _require_project(settings)
    with session_for(settings) as session:
        statement = select(Harness).where(Harness.id == harness_id)
        return session.exec(statement).first()


def load_harness_files(settings: Settings, harness: Harness) -> HarnessFileBundle:
    source_path = cancer_record_path(settings, harness.path)
    readme_path = cancer_record_path(settings, harness.readme_path)
    build_script_path = source_path.parent / "build.sh"
    return HarnessFileBundle(
        source_text=source_path.read_text(encoding="utf-8") if source_path.exists() else "",
        readme_text=readme_path.read_text(encoding="utf-8") if readme_path.exists() else "",
        build_script_text=build_script_path.read_text(encoding="utf-8") if build_script_path.exists() else "",
    )


def harness_to_read(settings: Settings, harness: Harness, include_files: bool = False) -> dict[str, object]:
    data: dict[str, object] = harness.model_dump()
    if include_files:
        bundle = load_harness_files(settings, harness)
        data.update(
            {
                "source_text": bundle.source_text,
                "readme_text": bundle.readme_text,
                "build_script_text": bundle.build_script_text,
            }
        )
    else:
        data.update({"source_text": None, "readme_text": None, "build_script_text": None})
    return data
