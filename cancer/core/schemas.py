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
    source: str = "basic"
    decompiled_path: str | None = None
    decompiled_preview: str | None = None
    callers: list[str] = []
    callees: list[str] = []
    xrefs_from: list[str] = []
    xrefs_to: list[str] = []
    ghidra_status: str = "not_run"
    ghidra_warnings: list[str] = []
    created_at: datetime


class FunctionDecompiledRead(BaseModel):
    function_id: str
    artifact_id: str
    decompiled_path: str | None = None
    decompiled_preview: str | None = None
    decompiled_text: str | None = None
    source: str = "basic"
    callers: list[str] = []
    callees: list[str] = []
    xrefs_from: list[str] = []
    xrefs_to: list[str] = []
    ghidra_status: str = "not_run"
    ghidra_warnings: list[str] = []


class GhidraStatusRead(BaseModel):
    enabled: bool
    configured: bool
    available: bool
    ghidra_home: str | None = None
    headless_path: str | None = None
    timeout_seconds: int
    warnings: list[str] = []


class GhidraAnalysisRead(BaseModel):
    ok: bool
    warnings: list[str] = []
    exports: dict[str, object] = {}
    command: list[str] = []
    stdout: str = ""
    stderr: str = ""
    log_path: str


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
    diff_id: str | None = None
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
    version: str | None = None


class CallGraphNodeRead(BaseModel):
    id: str
    name: str
    address: str = ""
    risk_score: int = 0
    source: str = "basic"
    has_decompiled: bool = False
    suspicious_indicators: list[str] = []


class CallGraphEdgeRead(BaseModel):
    source: str
    target: str
    kind: str = "call"


class CallGraphRead(BaseModel):
    artifact_id: str
    nodes: list[CallGraphNodeRead] = []
    edges: list[CallGraphEdgeRead] = []
    warnings: list[str] = []
    source: str = "basic"


class XrefRecordRead(BaseModel):
    source: str
    target: str
    kind: str = "xref"


class XrefsRead(BaseModel):
    artifact_id: str
    xrefs: list[XrefRecordRead] = []
    warnings: list[str] = []
    source: str = "basic"


class SettingsRead(BaseModel):
    app_name: str
    version: str | None = None
    workspace_root: str
    database_url: str
    api_base_url: str
    llm_provider: str
    llm_model: str
    llm_base_url: str
    log_level: str
    available_tools: dict[str, bool]
    ghidra_enabled: bool = False
    ghidra_home: str | None = None
    ghidra_configured: bool = False


class ProjectRead(BaseModel):
    id: str
    name: str
    created_at: datetime
    updated_at: datetime
    authorization_scope: str


# ---------------------------------------------------------------------------
# Patch diff
# ---------------------------------------------------------------------------

DiffStatus = Literal["created", "running", "completed", "failed"]
DiffChangeType = Literal["added", "removed", "modified", "renamed", "unchanged"]


class ChangedFunctionRead(BaseModel):
    old_function_id: str | None = None
    new_function_id: str | None = None
    old_name: str
    new_name: str
    old_address: str
    new_address: str
    similarity_score: float
    change_type: DiffChangeType
    old_risk_score: int
    new_risk_score: int
    risk_delta: int
    changed_calls: list[str] = []
    changed_strings: list[str] = []
    old_decompiled_preview: str | None = None
    new_decompiled_preview: str | None = None
    evidence: list[str] = []
    root_cause_candidate_score: float = 0.0


class PatchDiffCreate(BaseModel):
    old_artifact_id: str
    new_artifact_id: str


class PatchDiffRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    old_artifact_id: str
    new_artifact_id: str
    status: DiffStatus
    changed_function_count: int
    added_function_count: int
    removed_function_count: int
    unchanged_function_count: int
    changed_functions: list[dict[str, object]] = []
    changed_strings: list[str] = []
    added_strings: list[str] = []
    removed_strings: list[str] = []
    changed_imports: list[str] = []
    added_imports: list[str] = []
    removed_imports: list[str] = []
    risk_delta: int
    root_cause_candidates: list[dict[str, object]] = []
    summary: str
    llm_note_id: str | None = None
    report_id: str | None = None
    created_at: datetime
    updated_at: datetime


class PatchDiffCollectionRead(BaseModel):
    items: list[PatchDiffRead]
    warnings: list[str] = []


# ---------------------------------------------------------------------------
# Chat persistence (Phase 16)
# ---------------------------------------------------------------------------


class ResearchThreadCreate(BaseModel):
    title: str | None = None
    active_artifact_id: str | None = None


class ResearchThreadRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    title: str
    status: str
    active_artifact_id: str | None = None
    active_diff_id: str | None = None
    active_report_id: str | None = None
    active_agent_plan_id: str | None = None
    summary: str | None = None
    created_at: datetime
    updated_at: datetime
    message_count: int = 0


class ResearchThreadUpdate(BaseModel):
    title: str | None = None
    summary: str | None = None
    active_artifact_id: str | None = None
    active_diff_id: str | None = None
    active_report_id: str | None = None
    active_agent_plan_id: str | None = None


class ChatMessageCreate(BaseModel):
    role: str
    kind: str
    content: str = ""
    structured_data: dict[str, object] | None = None
    linked_object_type: str | None = None
    linked_object_id: str | None = None


class ChatMessageRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    thread_id: str
    role: str
    kind: str
    content: str
    structured_data: dict[str, object] | None = None
    linked_object_type: str | None = None
    linked_object_id: str | None = None
    created_at: datetime


class ToolExecutionRecordCreate(BaseModel):
    tool_name: str
    input: dict[str, object] = {}
    message_id: str | None = None
    approval_required: bool = False


class ToolExecutionRecordRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    thread_id: str
    message_id: str | None = None
    tool_name: str
    status: str
    approval_required: bool
    input: dict[str, object] = {}
    output: dict[str, object] | None = None
    error: str | None = None
    linked_object_type: str | None = None
    linked_object_id: str | None = None
    created_at: datetime
    updated_at: datetime


class ToolExecutionRecordUpdate(BaseModel):
    status: str | None = None
    output: dict[str, object] | None = None
    error: str | None = None
    linked_object_type: str | None = None
    linked_object_id: str | None = None
    message_id: str | None = None


class ThreadAppendRequest(BaseModel):
    messages: list[ChatMessageCreate]


class LocalThreadImportRequest(BaseModel):
    threads: list[dict[str, object]]


class PatchDiffFunctionsRead(BaseModel):
    diff_id: str
    items: list[ChangedFunctionRead]
    warnings: list[str] = []

