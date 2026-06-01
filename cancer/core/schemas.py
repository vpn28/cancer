from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ArtifactCreate(BaseModel):
    path: str


class ArtifactRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    project_id: str
    filename: str
    original_path: str
    workspace_path: str
    size_bytes: int
    sha256: str
    sha1: str
    md5: str
    detected_type: str
    created_at: datetime


class AnalysisResultRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    artifact_id: str
    analyzer_version: str
    status: str
    file_format: str
    architecture: str
    platform: str
    sections: list[str]
    hardening: dict[str, str]
    imports: list[str]
    strings: list[str]
    suspicious_apis: list[str]
    interesting_strings: list[str]
    warnings: list[str]
    created_at: datetime


class AnalysisStringsRead(BaseModel):
    artifact_id: str
    strings: list[str]
    warnings: list[str]


class AnalysisImportsRead(BaseModel):
    artifact_id: str
    imports: list[str]
    warnings: list[str]


class FunctionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    artifact_id: str
    name: str
    address: str
    size_bytes: int
    calls: list[str]
    referenced_strings: list[str]
    suspicious_indicators: list[str]
    risk_score: int
    created_at: datetime


class FunctionCollectionRead(BaseModel):
    artifact_id: str
    items: list[FunctionRead]
    warnings: list[str]


HarnessType = Literal["file", "stdin", "afl", "libfuzzer", "boofuzz"]


class HarnessGenerateRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    harness_type: HarnessType = Field(alias="type")


class HarnessRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    artifact_id: str
    harness_type: HarnessType
    path: str
    readme_path: str
    status: str
    created_at: datetime
    source_text: str | None = None
    readme_text: str | None = None
    build_script_text: str | None = None


class HarnessCollectionRead(BaseModel):
    artifact_id: str
    items: list[HarnessRead]
    warnings: list[str]


FuzzEngine = Literal["afl++", "libfuzzer", "boofuzz"]
FuzzStatus = Literal["created", "running", "stopped", "completed", "failed"]


class FuzzCampaignCreateRequest(BaseModel):
    artifact_id: str
    harness_id: str
    engine: FuzzEngine = "afl++"
    timeout_seconds: int = 3600


class FuzzCampaignRunRequest(BaseModel):
    confirm: bool = False


class FuzzCampaignRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    artifact_id: str
    harness_id: str
    engine: FuzzEngine
    corpus_path: str
    output_path: str
    log_path: str
    status: FuzzStatus
    pid: int | None
    execs_per_second: int
    crashes: int
    hangs: int
    timeout_seconds: int
    created_at: datetime
    updated_at: datetime
    log_excerpt: str | None = None


class FuzzCampaignCollectionRead(BaseModel):
    items: list[FuzzCampaignRead]
    warnings: list[str]


CrashKind = Literal["crash", "hang"]
CrashSeverityHint = Literal["low", "medium", "high", "unknown"]


class CrashRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    campaign_id: str
    input_path: str
    input_sha256: str
    crash_kind: CrashKind
    signal: str
    stack_trace: str
    stack_hash: str
    dedup_group: str
    reproducible: bool
    suspected_type: str
    severity_hint: CrashSeverityHint
    repro_command: str | None
    notes: str
    created_at: datetime
    updated_at: datetime
    log_excerpt: str | None = None


class CrashCollectionRead(BaseModel):
    items: list[CrashRead]
    warnings: list[str]


class CrashImportRead(CrashCollectionRead):
    campaign_id: str
    imported_count: int


FindingStatus = Literal["suspicious", "investigating", "root_cause_candidate", "confirmed", "report_ready", "archived"]


class FindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    artifact_id: str
    crash_id: str | None = None
    title: str
    status: FindingStatus
    severity_hint: CrashSeverityHint
    hypothesis: str
    evidence: list[str]
    missing_evidence: list[str]
    created_at: datetime
    updated_at: datetime


class FindingCollectionRead(BaseModel):
    items: list[FindingRead]
    warnings: list[str]


ReportFormat = Literal["markdown", "html"]


class ReportGenerateRequest(BaseModel):
    artifact_id: str | None = None
    crash_id: str | None = None
    finding_id: str | None = None
    format: ReportFormat = "markdown"


class ReportRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    finding_id: str | None = None
    artifact_id: str | None = None
    crash_id: str | None = None
    format: ReportFormat
    path: str
    title: str
    created_at: datetime
    updated_at: datetime
    markdown_text: str | None = None
    html_text: str | None = None


class ReportCollectionRead(BaseModel):
    items: list[ReportRead]
    warnings: list[str]


AgentPlanStatus = Literal["created", "running", "waiting_approval", "completed", "failed", "blocked"]
AgentStepStatus = Literal["pending", "running", "completed", "failed", "skipped", "waiting_approval", "blocked"]
AgentApprovalState = Literal["not_requested", "pending", "approved", "rejected"]


class AgentPlanCreateRequest(BaseModel):
    artifact_id: str
    objective: str | None = None


class AgentStepRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    plan_id: str
    order: int
    tool_name: str
    description: str
    status: AgentStepStatus
    requires_approval: bool
    approval_state: AgentApprovalState
    input: dict[str, object]
    output: dict[str, object]
    error: str
    log_entries: list[str]
    created_at: datetime
    updated_at: datetime


class AgentPlanListItemRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    artifact_id: str
    status: AgentPlanStatus
    objective: str
    summary: str
    created_at: datetime
    updated_at: datetime
    step_count: int
    completed_step_count: int
    waiting_step_count: int
    blocked_step_count: int


class AgentPlanRead(AgentPlanListItemRead):
    steps: list[AgentStepRead]


class AgentPlanCollectionRead(BaseModel):
    items: list[AgentPlanListItemRead]
    warnings: list[str]


class AgentApprovalResponse(BaseModel):
    plan: AgentPlanRead


class LLMExplanationRequest(BaseModel):
    prompt_type: Literal["artifact", "risk"] = "artifact"


class LLMNoteRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    object_type: str
    object_id: str
    prompt_type: str
    input_hash: str
    hypothesis: str
    evidence: list[str]
    missing_evidence: list[str]
    confidence: str
    safe_next_steps: list[str]
    raw_response: str
    created_at: datetime
    rendered_text: str


class HealthResponse(BaseModel):
    status: str
    service: str


class ProjectRead(BaseModel):
    id: str
    name: str
    created_at: datetime
    updated_at: datetime
    authorization_scope: str

