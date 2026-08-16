from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from sqlalchemy import Column, JSON, Text
from sqlalchemy import UniqueConstraint
from sqlmodel import Field, SQLModel


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Project(SQLModel, table=True):
    id: str = Field(default_factory=lambda: str(uuid4()), primary_key=True)
    name: str = Field(index=True, nullable=False)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)
    authorization_scope: str = Field(default="local", nullable=False)

    def touch(self) -> None:
        self.updated_at = utc_now()


class Artifact(SQLModel, table=True):
    __table_args__ = (
        UniqueConstraint("project_id", "sha256", name="uq_artifacts_project_sha256"),
    )

    id: str = Field(default_factory=lambda: str(uuid4()), primary_key=True)
    project_id: str = Field(index=True, nullable=False)
    filename: str = Field(index=True, nullable=False)
    original_path: str = Field(nullable=False)
    workspace_path: str = Field(nullable=False)
    size_bytes: int = Field(nullable=False)
    sha256: str = Field(index=True, nullable=False)
    sha1: str = Field(nullable=False)
    md5: str = Field(nullable=False)
    detected_type: str = Field(default="unknown", nullable=False)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class AnalysisResult(SQLModel, table=True):
    __table_args__ = (
        UniqueConstraint("artifact_id", name="uq_analysis_artifact"),
    )

    id: str = Field(default_factory=lambda: str(uuid4()), primary_key=True)
    artifact_id: str = Field(index=True, nullable=False)
    analyzer_version: str = Field(default="phase3-v1", nullable=False)
    status: str = Field(default="pending", nullable=False)
    file_format: str = Field(default="unknown", nullable=False)
    architecture: str = Field(default="unknown", nullable=False)
    platform: str = Field(default="unknown", nullable=False)
    sections: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    hardening: dict[str, str] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    imports: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    strings: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    suspicious_apis: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    interesting_strings: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    warnings: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class Function(SQLModel, table=True):
    __table_args__ = (
        UniqueConstraint("artifact_id", "address", name="uq_functions_artifact_address"),
    )

    id: str = Field(default_factory=lambda: str(uuid4()), primary_key=True)
    artifact_id: str = Field(index=True, nullable=False)
    name: str = Field(index=True, nullable=False)
    address: str = Field(index=True, nullable=False)
    size_bytes: int = Field(nullable=False)
    calls: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    referenced_strings: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    suspicious_indicators: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    risk_score: int = Field(default=0, nullable=False)
    source: str = Field(default="basic", nullable=False)
    decompiled_path: str | None = Field(default=None, nullable=True)
    decompiled_preview: str | None = Field(default=None, nullable=True)
    callers: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    callees: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    xrefs_from: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    xrefs_to: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    ghidra_status: str = Field(default="not_run", nullable=False)
    ghidra_warnings: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class Harness(SQLModel, table=True):
    __table_args__ = (
        UniqueConstraint("artifact_id", "path", name="uq_harnesses_artifact_path"),
    )

    id: str = Field(default_factory=lambda: str(uuid4()), primary_key=True)
    artifact_id: str = Field(index=True, nullable=False)
    harness_type: str = Field(index=True, nullable=False)
    path: str = Field(nullable=False)
    readme_path: str = Field(nullable=False)
    status: str = Field(default="generated", nullable=False)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class FuzzCampaign(SQLModel, table=True):
    id: str = Field(default_factory=lambda: str(uuid4()), primary_key=True)
    artifact_id: str = Field(index=True, nullable=False)
    harness_id: str = Field(index=True, nullable=False)
    engine: str = Field(index=True, default="afl++", nullable=False)
    corpus_path: str = Field(nullable=False)
    output_path: str = Field(nullable=False)
    log_path: str = Field(nullable=False)
    status: str = Field(default="created", nullable=False)
    pid: int | None = Field(default=None, nullable=True)
    execs_per_second: int = Field(default=0, nullable=False)
    crashes: int = Field(default=0, nullable=False)
    hangs: int = Field(default=0, nullable=False)
    timeout_seconds: int = Field(default=3600, nullable=False)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)


class Crash(SQLModel, table=True):
    __table_args__ = (
        UniqueConstraint("campaign_id", "dedup_group", name="uq_crashes_campaign_dedup_group"),
    )

    id: str = Field(default_factory=lambda: str(uuid4()), primary_key=True)
    campaign_id: str = Field(index=True, nullable=False)
    input_path: str = Field(nullable=False)
    input_sha256: str = Field(index=True, nullable=False)
    crash_kind: str = Field(index=True, nullable=False)
    signal: str = Field(default="", nullable=False)
    stack_trace: str = Field(default="", nullable=False)
    stack_hash: str = Field(index=True, default="", nullable=False)
    dedup_group: str = Field(index=True, nullable=False)
    reproducible: bool = Field(default=False, nullable=False)
    suspected_type: str = Field(default="unknown", nullable=False)
    severity_hint: str = Field(default="unknown", nullable=False)
    repro_command: str | None = Field(default=None, nullable=True)
    notes: str = Field(default="", nullable=False)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)


class Finding(SQLModel, table=True):
    id: str = Field(default_factory=lambda: str(uuid4()), primary_key=True)
    artifact_id: str = Field(index=True, nullable=False)
    crash_id: str | None = Field(default=None, index=True, nullable=True)
    title: str = Field(index=True, nullable=False)
    status: str = Field(default="suspicious", index=True, nullable=False)
    severity_hint: str = Field(default="unknown", index=True, nullable=False)
    hypothesis: str = Field(default="", nullable=False)
    evidence: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    missing_evidence: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)


class Report(SQLModel, table=True):
    __table_args__ = (
        UniqueConstraint("path", name="uq_reports_path"),
    )

    id: str = Field(default_factory=lambda: str(uuid4()), primary_key=True)
    finding_id: str | None = Field(default=None, index=True, nullable=True)
    artifact_id: str | None = Field(default=None, index=True, nullable=True)
    crash_id: str | None = Field(default=None, index=True, nullable=True)
    format: str = Field(default="markdown", index=True, nullable=False)
    path: str = Field(nullable=False)
    title: str = Field(index=True, nullable=False)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)


class AgentPlan(SQLModel, table=True):
    id: str = Field(default_factory=lambda: str(uuid4()), primary_key=True)
    artifact_id: str = Field(index=True, nullable=False)
    status: str = Field(default="created", index=True, nullable=False)
    objective: str = Field(default="", nullable=False)
    summary: str = Field(default="", nullable=False)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)


class AgentStep(SQLModel, table=True):
    id: str = Field(default_factory=lambda: str(uuid4()), primary_key=True)
    plan_id: str = Field(index=True, nullable=False)
    order: int = Field(index=True, nullable=False)
    tool_name: str = Field(index=True, nullable=False)
    description: str = Field(nullable=False)
    status: str = Field(default="pending", index=True, nullable=False)
    requires_approval: bool = Field(default=False, nullable=False)
    approval_state: str = Field(default="not_requested", index=True, nullable=False)
    input: dict[str, object] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    output: dict[str, object] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    error: str = Field(default="", nullable=False)
    log_entries: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)


class LLMNote(SQLModel, table=True):
    __table_args__ = (
        UniqueConstraint(
            "object_type",
            "object_id",
            "prompt_type",
            "input_hash",
            name="uq_llm_notes_object_prompt_input",
        ),
    )

    id: str = Field(default_factory=lambda: str(uuid4()), primary_key=True)
    object_type: str = Field(index=True, nullable=False)
    object_id: str = Field(index=True, nullable=False)
    prompt_type: str = Field(index=True, nullable=False)
    input_hash: str = Field(index=True, nullable=False)
    hypothesis: str = Field(nullable=False)
    evidence: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    missing_evidence: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    confidence: str = Field(default="low", nullable=False)
    safe_next_steps: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    raw_response: str = Field(default="", nullable=False)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


# ---------------------------------------------------------------------------
# Patch diff
# ---------------------------------------------------------------------------

DiffStatus = Literal["created", "running", "completed", "failed"]


class PatchDiff(SQLModel, table=True):
    """Represents a patch diff comparison between two ingested artifacts."""

    id: str = Field(default_factory=lambda: str(uuid4()), primary_key=True)
    old_artifact_id: str = Field(index=True, nullable=False)
    new_artifact_id: str = Field(index=True, nullable=False)
    status: str = Field(default="created", index=True, nullable=False)
    # High-level counters stored as JSON-serialisable ints
    changed_function_count: int = Field(default=0, nullable=False)
    added_function_count: int = Field(default=0, nullable=False)
    removed_function_count: int = Field(default=0, nullable=False)
    unchanged_function_count: int = Field(default=0, nullable=False)
    # Serialised diff payload (large JSON blobs)
    changed_functions: list[dict[str, object]] = Field(
        default_factory=list, sa_column=Column(JSON, nullable=False)
    )
    changed_strings: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    added_strings: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    removed_strings: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    changed_imports: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    added_imports: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    removed_imports: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    risk_delta: int = Field(default=0, nullable=False)
    root_cause_candidates: list[dict[str, object]] = Field(
        default_factory=list, sa_column=Column(JSON, nullable=False)
    )
    summary: str = Field(default="", nullable=False)
    llm_note_id: str | None = Field(default=None, index=True, nullable=True)
    report_id: str | None = Field(default=None, index=True, nullable=True)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)

    def touch(self) -> None:
        self.updated_at = utc_now()


# ---------------------------------------------------------------------------
# Chat persistence (Phase 16)
# ---------------------------------------------------------------------------

ThreadStatus = Literal["active", "archived"]
MessageRole = Literal["user", "assistant", "system", "tool"]
MessageKind = Literal[
    "user_message",
    "assistant_message",
    "tool_call",
    "tool_result",
    "approval_request",
    "safety_warning",
    "evidence_summary",
    "error",
]
ToolRecordStatus = Literal["pending", "running", "completed", "failed", "blocked", "approval_required"]


class ResearchThread(SQLModel, table=True):
    """A backend-persisted research thread that groups chat messages."""

    __tablename__ = "researchthread"

    id: str = Field(default_factory=lambda: str(uuid4()), primary_key=True)
    title: str = Field(default="New Research Thread", index=True, nullable=False)
    status: str = Field(default="active", index=True, nullable=False)
    active_artifact_id: str | None = Field(default=None, index=True, nullable=True)
    active_diff_id: str | None = Field(default=None, index=True, nullable=True)
    active_report_id: str | None = Field(default=None, index=True, nullable=True)
    active_agent_plan_id: str | None = Field(default=None, index=True, nullable=True)
    summary: str | None = Field(default=None, sa_column=Column(Text, nullable=True))
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)

    def touch(self) -> None:
        self.updated_at = utc_now()


class ChatMessage(SQLModel, table=True):
    """A single message within a ResearchThread."""

    __tablename__ = "chatmessage"

    id: str = Field(default_factory=lambda: str(uuid4()), primary_key=True)
    thread_id: str = Field(index=True, nullable=False)
    role: str = Field(index=True, nullable=False)
    kind: str = Field(index=True, nullable=False)
    content: str = Field(default="", sa_column=Column(Text, nullable=False))
    structured_data: dict[str, Any] | None = Field(
        default=None, sa_column=Column(JSON, nullable=True)
    )
    linked_object_type: str | None = Field(default=None, index=True, nullable=True)
    linked_object_id: str | None = Field(default=None, index=True, nullable=True)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class ToolExecutionRecord(SQLModel, table=True):
    """Tracks a single tool invocation triggered from a chat thread."""

    __tablename__ = "toolexecutionrecord"

    id: str = Field(default_factory=lambda: str(uuid4()), primary_key=True)
    thread_id: str = Field(index=True, nullable=False)
    message_id: str | None = Field(default=None, index=True, nullable=True)
    tool_name: str = Field(index=True, nullable=False)
    status: str = Field(default="pending", index=True, nullable=False)
    approval_required: bool = Field(default=False, nullable=False)
    input: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    output: dict[str, Any] | None = Field(default=None, sa_column=Column(JSON, nullable=True))
    error: str | None = Field(default=None, nullable=True)
    linked_object_type: str | None = Field(default=None, index=True, nullable=True)
    linked_object_id: str | None = Field(default=None, index=True, nullable=True)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)

    def touch(self) -> None:
        self.updated_at = utc_now()
