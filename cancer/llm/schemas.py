from __future__ import annotations

from typing import Literal

from pydantic import BaseModel


class LLMMessage(BaseModel):
    role: Literal["system", "user", "assistant"]
    content: str


class LLMExplanationPayload(BaseModel):
    hypothesis: str
    evidence: list[str]
    missing_evidence: list[str]
    confidence: Literal["low", "medium", "high"]
    safe_next_steps: list[str]


class LLMReportPayload(BaseModel):
    title: str
    summary: str
    scope: str
    affected_artifact: str
    evidence: list[str]
    root_cause_hypothesis: str
    impact_hypothesis: str
    missing_evidence: list[str]
    reproduction_notes: str
    mitigation: str
    timeline: list[str]
    appendix: list[str]
