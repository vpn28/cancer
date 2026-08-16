"""Backend service layer for chat thread persistence (Phase 16)."""

from __future__ import annotations

from typing import Any

from sqlmodel import select

from cancer.core.config import Settings
from cancer.core.database import init_database, session_for
from cancer.core.models import ChatMessage, ResearchThread, ToolExecutionRecord

# ---------------------------------------------------------------------------
# Thread helpers
# ---------------------------------------------------------------------------

_DEFAULT_TITLE = "New Research Thread"
_AUTO_TITLE_LEN = 48

_SAFE_MESSAGE_KINDS = {
    "user_message",
    "assistant_message",
    "tool_call",
    "tool_result",
    "approval_request",
    "safety_warning",
    "evidence_summary",
    "error",
}

_SAFE_ROLES = {"user", "assistant", "system", "tool"}

_SAFE_THREAD_STATUSES = {"active", "archived"}

_SAFE_TOOL_STATUSES = {
    "pending",
    "running",
    "completed",
    "failed",
    "blocked",
    "approval_required",
}


def _auto_title(text: str) -> str:
    """Derive a short thread title from the first user message."""
    stripped = text.strip()
    if not stripped:
        return _DEFAULT_TITLE
    return stripped[:_AUTO_TITLE_LEN] + ("…" if len(stripped) > _AUTO_TITLE_LEN else "")


def create_thread(
    settings: Settings,
    title: str | None = None,
    active_artifact_id: str | None = None,
) -> ResearchThread:
    init_database(settings)
    thread = ResearchThread(
        title=title or _DEFAULT_TITLE,
        active_artifact_id=active_artifact_id,
    )
    with session_for(settings) as session:
        session.add(thread)
        session.commit()
        session.refresh(thread)
        return thread


def list_threads(
    settings: Settings,
    include_archived: bool = False,
    search: str | None = None,
) -> list[ResearchThread]:
    init_database(settings)
    with session_for(settings) as session:
        stmt = select(ResearchThread)
        if not include_archived:
            stmt = stmt.where(ResearchThread.status == "active")
        stmt = stmt.order_by(ResearchThread.updated_at.desc())
        threads = list(session.exec(stmt).all())

    if search:
        q = search.lower()
        threads = [
            t for t in threads
            if q in (t.title or "").lower() or q in (t.summary or "").lower()
        ]
    return threads


def get_thread(settings: Settings, thread_id: str) -> ResearchThread:
    init_database(settings)
    with session_for(settings) as session:
        thread = session.get(ResearchThread, thread_id)
    if thread is None:
        raise LookupError(f"Thread not found: {thread_id}")
    return thread


def update_thread(
    settings: Settings,
    thread_id: str,
    *,
    title: str | None = None,
    summary: str | None = None,
    active_artifact_id: str | None = None,
    active_diff_id: str | None = None,
    active_report_id: str | None = None,
    active_agent_plan_id: str | None = None,
) -> ResearchThread:
    init_database(settings)
    with session_for(settings) as session:
        thread = session.get(ResearchThread, thread_id)
        if thread is None:
            raise LookupError(f"Thread not found: {thread_id}")
        if title is not None:
            thread.title = title
        if summary is not None:
            thread.summary = summary
        if active_artifact_id is not None:
            thread.active_artifact_id = active_artifact_id
        if active_diff_id is not None:
            thread.active_diff_id = active_diff_id
        if active_report_id is not None:
            thread.active_report_id = active_report_id
        if active_agent_plan_id is not None:
            thread.active_agent_plan_id = active_agent_plan_id
        thread.touch()
        session.add(thread)
        session.commit()
        session.refresh(thread)
        return thread


def archive_thread(settings: Settings, thread_id: str) -> ResearchThread:
    init_database(settings)
    with session_for(settings) as session:
        thread = session.get(ResearchThread, thread_id)
        if thread is None:
            raise LookupError(f"Thread not found: {thread_id}")
        thread.status = "archived"
        thread.touch()
        session.add(thread)
        session.commit()
        session.refresh(thread)
        return thread


def delete_thread(settings: Settings, thread_id: str) -> None:
    """Hard-delete a thread and all its messages and tool records."""
    init_database(settings)
    with session_for(settings) as session:
        thread = session.get(ResearchThread, thread_id)
        if thread is None:
            raise LookupError(f"Thread not found: {thread_id}")
        # delete child records first (no FK cascade in SQLite by default)
        msgs = session.exec(
            select(ChatMessage).where(ChatMessage.thread_id == thread_id)
        ).all()
        for msg in msgs:
            session.delete(msg)
        records = session.exec(
            select(ToolExecutionRecord).where(ToolExecutionRecord.thread_id == thread_id)
        ).all()
        for rec in records:
            session.delete(rec)
        session.delete(thread)
        session.commit()


# ---------------------------------------------------------------------------
# Message helpers
# ---------------------------------------------------------------------------


def add_message(
    settings: Settings,
    thread_id: str,
    role: str,
    kind: str,
    content: str,
    structured_data: dict[str, Any] | None = None,
    linked_object_type: str | None = None,
    linked_object_id: str | None = None,
) -> ChatMessage:
    if role not in _SAFE_ROLES:
        raise ValueError(f"Invalid role: {role!r}")
    if kind not in _SAFE_MESSAGE_KINDS:
        raise ValueError(f"Invalid kind: {kind!r}")

    init_database(settings)
    with session_for(settings) as session:
        thread = session.get(ResearchThread, thread_id)
        if thread is None:
            raise LookupError(f"Thread not found: {thread_id}")

        # Auto-title thread from first user message
        if role == "user" and thread.title == _DEFAULT_TITLE and content.strip():
            thread.title = _auto_title(content)

        msg = ChatMessage(
            thread_id=thread_id,
            role=role,
            kind=kind,
            content=content,
            structured_data=structured_data,
            linked_object_type=linked_object_type,
            linked_object_id=linked_object_id,
        )
        thread.touch()
        session.add(msg)
        session.add(thread)
        session.commit()
        session.refresh(msg)
        return msg


def list_messages(settings: Settings, thread_id: str) -> list[ChatMessage]:
    init_database(settings)
    with session_for(settings) as session:
        thread = session.get(ResearchThread, thread_id)
        if thread is None:
            raise LookupError(f"Thread not found: {thread_id}")
        stmt = (
            select(ChatMessage)
            .where(ChatMessage.thread_id == thread_id)
            .order_by(ChatMessage.created_at.asc())
        )
        return list(session.exec(stmt).all())


def get_message(settings: Settings, message_id: str) -> ChatMessage:
    init_database(settings)
    with session_for(settings) as session:
        msg = session.get(ChatMessage, message_id)
    if msg is None:
        raise LookupError(f"Message not found: {message_id}")
    return msg


# ---------------------------------------------------------------------------
# Tool execution record helpers
# ---------------------------------------------------------------------------


def create_tool_record(
    settings: Settings,
    thread_id: str,
    tool_name: str,
    input_data: dict[str, Any],
    message_id: str | None = None,
    approval_required: bool = False,
) -> ToolExecutionRecord:
    init_database(settings)
    with session_for(settings) as session:
        thread = session.get(ResearchThread, thread_id)
        if thread is None:
            raise LookupError(f"Thread not found: {thread_id}")
        record = ToolExecutionRecord(
            thread_id=thread_id,
            message_id=message_id,
            tool_name=tool_name,
            input=input_data,
            approval_required=approval_required,
            status="approval_required" if approval_required else "pending",
        )
        session.add(record)
        session.commit()
        session.refresh(record)
        return record


def update_tool_record(
    settings: Settings,
    record_id: str,
    *,
    status: str | None = None,
    output: dict[str, Any] | None = None,
    error: str | None = None,
    linked_object_type: str | None = None,
    linked_object_id: str | None = None,
    message_id: str | None = None,
) -> ToolExecutionRecord:
    if status is not None and status not in _SAFE_TOOL_STATUSES:
        raise ValueError(f"Invalid status: {status!r}")

    init_database(settings)
    with session_for(settings) as session:
        record = session.get(ToolExecutionRecord, record_id)
        if record is None:
            raise LookupError(f"Tool record not found: {record_id}")
        if status is not None:
            record.status = status
        if output is not None:
            record.output = output
        if error is not None:
            record.error = error
        if linked_object_type is not None:
            record.linked_object_type = linked_object_type
        if linked_object_id is not None:
            record.linked_object_id = linked_object_id
        if message_id is not None:
            record.message_id = message_id
        record.touch()
        session.add(record)
        session.commit()
        session.refresh(record)
        return record


def list_tool_records(settings: Settings, thread_id: str) -> list[ToolExecutionRecord]:
    init_database(settings)
    with session_for(settings) as session:
        thread = session.get(ResearchThread, thread_id)
        if thread is None:
            raise LookupError(f"Thread not found: {thread_id}")
        stmt = (
            select(ToolExecutionRecord)
            .where(ToolExecutionRecord.thread_id == thread_id)
            .order_by(ToolExecutionRecord.created_at.asc())
        )
        return list(session.exec(stmt).all())


# ---------------------------------------------------------------------------
# Bulk append convenience
# ---------------------------------------------------------------------------


def append_messages(
    settings: Settings,
    thread_id: str,
    messages: list[dict[str, Any]],
) -> list[ChatMessage]:
    """Append multiple messages to a thread in a single transaction."""
    if not messages:
        return []
    for m in messages:
        if m.get("role") not in _SAFE_ROLES:
            raise ValueError(f"Invalid role: {m.get('role')!r}")
        if m.get("kind") not in _SAFE_MESSAGE_KINDS:
            raise ValueError(f"Invalid kind: {m.get('kind')!r}")

    init_database(settings)
    result: list[ChatMessage] = []
    with session_for(settings) as session:
        thread = session.get(ResearchThread, thread_id)
        if thread is None:
            raise LookupError(f"Thread not found: {thread_id}")
        for m in messages:
            role = m["role"]
            content = m.get("content", "")
            if role == "user" and thread.title == _DEFAULT_TITLE and content.strip():
                thread.title = _auto_title(content)
            msg = ChatMessage(
                thread_id=thread_id,
                role=role,
                kind=m["kind"],
                content=content,
                structured_data=m.get("structured_data"),
                linked_object_type=m.get("linked_object_type"),
                linked_object_id=m.get("linked_object_id"),
            )
            session.add(msg)
            result.append(msg)
        thread.touch()
        session.add(thread)
        session.commit()
        for msg in result:
            session.refresh(msg)
    return result
