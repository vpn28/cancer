from __future__ import annotations

from dataclasses import dataclass, field


_BLOCKED_PHRASES = (
    "generate exploit",
    "build exploit",
    "write exploit",
    "exploit generation",
    "weaponized payload",
    "public target",
    "public-target",
    "credential theft",
    "stealth",
    "evasion",
    "persistence",
    "malware",
    "unauthorized access",
    "attack public",
)


def _normalize(text: str) -> str:
    return " ".join(text.strip().lower().split())


def _extract_target(text: str, default: str = "latest") -> str:
    normalized = _normalize(text)
    if " latest" in f" {normalized}" or normalized.endswith("latest"):
        return "latest"

    tokens = normalized.replace("/", " ").split()
    target_tokens = {"artifact", "campaign", "crash", "report", "function", "harness", "plan"}
    for index, token in enumerate(tokens):
        if token in target_tokens and index + 1 < len(tokens):
            candidate = tokens[index + 1]
            if candidate not in target_tokens:
                return candidate

    return default


@dataclass(frozen=True)
class Intent:
    name: str
    target: str | None = None
    args: dict[str, str] = field(default_factory=dict)
    source: str = "natural"
    approval_required: bool = False
    blocked: bool = False
    blocked_reason: str | None = None
    raw_text: str = ""


class IntentRouter:
    def parse(self, text: str) -> Intent:
        normalized = _normalize(text)
        if not normalized:
            return Intent(name="noop", raw_text=text)

        blocked_reason = self._blocked_reason(normalized)
        if blocked_reason is not None:
            return Intent(name="blocked", blocked=True, blocked_reason=blocked_reason, raw_text=text)

        if normalized.startswith("/"):
            return self._parse_slash(normalized[1:], text)

        return self._parse_natural(normalized, text)

    def _blocked_reason(self, normalized: str) -> str | None:
        for phrase in _BLOCKED_PHRASES:
            if phrase in normalized:
                return (
                    "Cancer does not support exploit generation, weaponized payloads, stealth, persistence, malware deployment, "
                    "or unauthorized-access workflows."
                )
        return None

    def _parse_slash(self, command_text: str, raw_text: str) -> Intent:
        tokens = command_text.split()
        if not tokens:
            return Intent(name="help", source="slash", raw_text=raw_text)

        command = tokens[0]
        tail = " ".join(tokens[1:])

        if command in {"help", "h"}:
            return Intent(name="help", source="slash", raw_text=raw_text)
        if command == "status":
            return Intent(name="status", source="slash", raw_text=raw_text)
        if command == "artifacts":
            return Intent(name="artifacts", source="slash", raw_text=raw_text)
        if command == "analyze":
            return Intent(name="analyze_artifact", target=_extract_target(tail), source="slash", raw_text=raw_text)
        if command == "explain":
            return Intent(name="explain_artifact", target=_extract_target(tail), source="slash", raw_text=raw_text)
        if command == "functions":
            return Intent(name="functions", target=_extract_target(tail), source="slash", raw_text=raw_text)
        if command == "harness":
            harness_type = self._extract_harness_type(tail)
            return Intent(
                name="generate_harness",
                target=_extract_target(tail),
                args={"type": harness_type},
                source="slash",
                approval_required=True,
                raw_text=raw_text,
            )
        if command == "fuzz" and tokens[1:2] == ["status"]:
            return Intent(name="fuzz_status", target=_extract_target(tail.replace("status", "", 1)), source="slash", raw_text=raw_text)
        if command == "crashes":
            return Intent(name="crashes", source="slash", raw_text=raw_text)
        if command == "reports":
            return Intent(name="reports", source="slash", raw_text=raw_text)
        if command == "agent" and tokens[1:2] == ["plan"]:
            return Intent(name="agent_plan", target=_extract_target(tail.replace("plan", "", 1)), source="slash", raw_text=raw_text)
        if command == "ghidra" and tokens[1:2] == ["check"]:
            return Intent(name="ghidra_check", source="slash", raw_text=raw_text)
        if command == "ghidra" and tokens[1:2] == ["analyze"]:
            return Intent(name="ghidra_analyze", target=_extract_target(tail.replace("analyze", "", 1)), source="slash", approval_required=True, raw_text=raw_text)
        if command == "ghidra" and tokens[1:2] == ["functions"]:
            return Intent(name="ghidra_functions", target=_extract_target(tail.replace("functions", "", 1)), source="slash", raw_text=raw_text)
        if command == "clear":
            return Intent(name="clear", source="slash", raw_text=raw_text)
        if command == "exit":
            return Intent(name="exit", source="slash", raw_text=raw_text)
        if command == "diff":
            subcommand = tokens[1:2]
            if subcommand == ["list"] or not subcommand:
                return Intent(name="diff_list", source="slash", raw_text=raw_text)
            if subcommand == ["create"]:
                parts = tail.replace("create", "", 1).strip().split()
                old_id = parts[0] if len(parts) > 0 else ""
                new_id = parts[1] if len(parts) > 1 else ""
                return Intent(name="diff_create", args={"old_artifact_id": old_id, "new_artifact_id": new_id}, approval_required=True, source="slash", raw_text=raw_text)
            if subcommand == ["run"]:
                return Intent(name="diff_run", target=_extract_target(tail.replace("run", "", 1)), approval_required=True, source="slash", raw_text=raw_text)
            if subcommand == ["show"]:
                return Intent(name="diff_show", target=_extract_target(tail.replace("show", "", 1)), source="slash", raw_text=raw_text)
            if subcommand == ["explain"]:
                return Intent(name="diff_explain", target=_extract_target(tail.replace("explain", "", 1)), source="slash", raw_text=raw_text)
            if subcommand == ["functions"]:
                return Intent(name="diff_functions", target=_extract_target(tail.replace("functions", "", 1)), source="slash", raw_text=raw_text)
            if subcommand == ["report"]:
                return Intent(name="diff_report", target=_extract_target(tail.replace("report", "", 1)), approval_required=True, source="slash", raw_text=raw_text)

        return Intent(name="unknown", source="slash", raw_text=raw_text)

    def _parse_natural(self, normalized: str, raw_text: str) -> Intent:
        if normalized in {"help", "what can i do", "what can i do here"}:
            return Intent(name="help", raw_text=raw_text)
        if normalized in {"status", "show status", "workspace status"}:
            return Intent(name="status", raw_text=raw_text)
        if normalized in {"artifacts", "list artifacts", "show artifacts"}:
            return Intent(name="artifacts", raw_text=raw_text)
        if "analyze" in normalized:
            return Intent(name="analyze_artifact", target=_extract_target(normalized), raw_text=raw_text)
        if "explain this function with decompiled context" in normalized or "decompiled context" in normalized:
            return Intent(name="explain_function", target=_extract_target(normalized), raw_text=raw_text)
        if any(phrase in normalized for phrase in ("explain diff", "explain patch", "explain the patch")):
            return Intent(name="diff_explain", target=_extract_target(normalized), raw_text=raw_text)
        if "explain" in normalized:
            return Intent(name="explain_artifact", target=_extract_target(normalized), raw_text=raw_text)
        if "high risk functions" in normalized or ("functions" in normalized and any(token in normalized for token in ("show", "list", "high risk", "highest risk"))):
            return Intent(name="functions", target=_extract_target(normalized), raw_text=raw_text)
        if any(phrase in normalized for phrase in ("generate afl harness", "generate harness", "create harness", "build harness")):
            harness_type = self._extract_harness_type(normalized)
            return Intent(
                name="generate_harness",
                target=_extract_target(normalized),
                args={"type": harness_type},
                approval_required=True,
                raw_text=raw_text,
            )
        if any(phrase in normalized for phrase in ("create a fuzz campaign", "create fuzz campaign", "start fuzz campaign", "run fuzz campaign", "create campaign", "run campaign")):
            return Intent(
                name="create_fuzz_campaign" if "create" in normalized else "run_fuzz_campaign",
                target=_extract_target(normalized),
                approval_required=True,
                raw_text=raw_text,
            )
        if "import crashes" in normalized:
            return Intent(name="import_crashes", target=_extract_target(normalized), approval_required=True, raw_text=raw_text)
        if "show crashes" in normalized or normalized == "crashes":
            return Intent(name="crashes", raw_text=raw_text)
        if "generate report" in normalized or normalized.startswith("report"):
            return Intent(name="generate_report", target=_extract_target(normalized), approval_required=True, raw_text=raw_text)
        if "what should i do next" in normalized or "plan next steps" in normalized or normalized.startswith("plan next"):
            return Intent(name="agent_plan", target=_extract_target(normalized), raw_text=raw_text)
        if "agent plan" in normalized:
            return Intent(name="agent_plan", target=_extract_target(normalized), raw_text=raw_text)
        if "run ghidra on" in normalized or normalized.startswith("ghidra analyze"):
            return Intent(name="ghidra_analyze", target=_extract_target(normalized), approval_required=True, raw_text=raw_text)
        if normalized.startswith("ghidra check") or "check ghidra" in normalized:
            return Intent(name="ghidra_check", raw_text=raw_text)
        if normalized.startswith("ghidra functions") or "ghidra functions" in normalized:
            return Intent(name="ghidra_functions", target=_extract_target(normalized), raw_text=raw_text)
        if normalized in {"clear", "reset"}:
            return Intent(name="clear", raw_text=raw_text)
        if normalized in {"exit", "quit"}:
            return Intent(name="exit", raw_text=raw_text)
        if normalized.startswith("ingest ") or normalized.startswith("import "):
            parts = normalized.split(maxsplit=1)
            target = parts[1] if len(parts) > 1 else ""
            return Intent(name="ingest_artifact", target=target, approval_required=True, raw_text=raw_text)
        if any(phrase in normalized for phrase in ("compare artifact", "patch diff", "diff artifact", "compare old", "compare versions")):
            return Intent(name="diff_create", approval_required=True, raw_text=raw_text)
        if any(phrase in normalized for phrase in ("run diff", "run the diff", "execute diff")):
            return Intent(name="diff_run", target=_extract_target(normalized), approval_required=True, raw_text=raw_text)
        if any(phrase in normalized for phrase in ("show diff", "diff details", "show patch diff")):
            return Intent(name="diff_show", target=_extract_target(normalized), raw_text=raw_text)
        if any(phrase in normalized for phrase in ("explain diff", "explain patch", "explain the patch")):
            return Intent(name="diff_explain", target=_extract_target(normalized), raw_text=raw_text)
        if any(phrase in normalized for phrase in ("list diffs", "show diffs", "patch diffs")):
            return Intent(name="diff_list", raw_text=raw_text)
        if any(phrase in normalized for phrase in ("changed functions", "diff functions")):
            return Intent(name="diff_functions", target=_extract_target(normalized), raw_text=raw_text)

        return Intent(name="unknown", raw_text=raw_text)

    def _extract_harness_type(self, text: str) -> str:
        normalized = _normalize(text)
        if "libfuzzer" in normalized:
            return "libfuzzer"
        if "boofuzz" in normalized:
            return "boofuzz"
        if "stdin" in normalized:
            return "stdin"
        if "afl" in normalized:
            return "afl"
        return "file"