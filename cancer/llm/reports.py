from __future__ import annotations

import json

from pydantic import ValidationError

from cancer.core.config import Settings
from cancer.llm.gateway import LLMProviderError, get_llm_provider
from cancer.llm.prompts import build_report_messages
from cancer.llm.schemas import LLMMessage, LLMReportPayload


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


def _parse_report_payload(content: str) -> LLMReportPayload:
    candidate = _strip_code_fences(content)
    try:
        return LLMReportPayload.model_validate_json(candidate)
    except ValidationError as exc:
        if "{" in candidate and "}" in candidate:
            json_candidate = candidate[candidate.find("{"): candidate.rfind("}") + 1]
            return LLMReportPayload.model_validate_json(json_candidate)
        raise ValueError("LLM response did not match the expected report schema") from exc


def draft_report(
    settings: Settings,
    artifact,
    analysis,
    title: str,
    scope: str,
    finding,
    crash,
    prompt_type: str = "report",
) -> LLMReportPayload:
    system_prompt, user_prompt = build_report_messages(artifact, analysis, title, scope, finding, crash, prompt_type)
    provider = get_llm_provider(settings)
    try:
        raw_response = provider.complete(
            [
                LLMMessage(role="system", content=system_prompt),
                LLMMessage(role="user", content=user_prompt),
            ]
        )
    except LLMProviderError as exc:
        raise RuntimeError(f"LLM report drafting failed: {exc}") from exc

    return _parse_report_payload(raw_response)
