"""FastAPI routes for chat thread persistence (Phase 16)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from apps.api.deps import get_settings
from cancer.core.chat import (
    add_message,
    append_messages,
    archive_thread,
    create_thread,
    create_tool_record,
    delete_thread,
    get_message,
    get_thread,
    list_messages,
    list_threads,
    list_tool_records,
    update_thread,
    update_tool_record,
)
from cancer.core.config import Settings
from cancer.core.schemas import (
    ChatMessageCreate,
    ChatMessageRead,
    ResearchThreadCreate,
    ResearchThreadRead,
    ResearchThreadUpdate,
    ThreadAppendRequest,
    ToolExecutionRecordCreate,
    ToolExecutionRecordRead,
    ToolExecutionRecordUpdate,
)

router = APIRouter(prefix="/chat", tags=["chat"])

# ---------------------------------------------------------------------------
# Thread routes
# ---------------------------------------------------------------------------


@router.post("/threads", response_model=ResearchThreadRead, status_code=status.HTTP_201_CREATED)
def create_thread_route(
    body: ResearchThreadCreate,
    settings: Settings = Depends(get_settings),
) -> Any:
    try:
        return create_thread(settings, title=body.title, active_artifact_id=body.active_artifact_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/threads", response_model=list[ResearchThreadRead])
def list_threads_route(
    include_archived: bool = Query(False, alias="includeArchived"),
    search: str | None = Query(None),
    settings: Settings = Depends(get_settings),
) -> Any:
    return list_threads(settings, include_archived=include_archived, search=search)


@router.get("/threads/{thread_id}", response_model=ResearchThreadRead)
def get_thread_route(
    thread_id: str,
    settings: Settings = Depends(get_settings),
) -> Any:
    try:
        thread = get_thread(settings, thread_id)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    msgs = list_messages(settings, thread_id)
    data = thread.model_dump()
    data["message_count"] = len(msgs)
    return ResearchThreadRead(**data)


@router.patch("/threads/{thread_id}", response_model=ResearchThreadRead)
def update_thread_route(
    thread_id: str,
    body: ResearchThreadUpdate,
    settings: Settings = Depends(get_settings),
) -> Any:
    try:
        return update_thread(
            settings,
            thread_id,
            title=body.title,
            summary=body.summary,
            active_artifact_id=body.active_artifact_id,
            active_diff_id=body.active_diff_id,
            active_report_id=body.active_report_id,
            active_agent_plan_id=body.active_agent_plan_id,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/threads/{thread_id}/archive", response_model=ResearchThreadRead)
def archive_thread_route(
    thread_id: str,
    settings: Settings = Depends(get_settings),
) -> Any:
    try:
        return archive_thread(settings, thread_id)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.delete("/threads/{thread_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_thread_route(
    thread_id: str,
    settings: Settings = Depends(get_settings),
) -> None:
    try:
        delete_thread(settings, thread_id)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# Message routes
# ---------------------------------------------------------------------------


@router.post(
    "/threads/{thread_id}/messages",
    response_model=ChatMessageRead,
    status_code=status.HTTP_201_CREATED,
)
def add_message_route(
    thread_id: str,
    body: ChatMessageCreate,
    settings: Settings = Depends(get_settings),
) -> Any:
    try:
        return add_message(
            settings,
            thread_id,
            role=body.role,
            kind=body.kind,
            content=body.content,
            structured_data=body.structured_data,  # type: ignore[arg-type]
            linked_object_type=body.linked_object_type,
            linked_object_id=body.linked_object_id,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/threads/{thread_id}/messages", response_model=list[ChatMessageRead])
def list_messages_route(
    thread_id: str,
    settings: Settings = Depends(get_settings),
) -> Any:
    try:
        return list_messages(settings, thread_id)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("/messages/{message_id}", response_model=ChatMessageRead)
def get_message_route(
    message_id: str,
    settings: Settings = Depends(get_settings),
) -> Any:
    try:
        return get_message(settings, message_id)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post(
    "/threads/{thread_id}/append",
    response_model=list[ChatMessageRead],
    status_code=status.HTTP_201_CREATED,
)
def append_messages_route(
    thread_id: str,
    body: ThreadAppendRequest,
    settings: Settings = Depends(get_settings),
) -> Any:
    raw = [m.model_dump() for m in body.messages]
    try:
        return append_messages(settings, thread_id, raw)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# Tool record routes
# ---------------------------------------------------------------------------


@router.post(
    "/threads/{thread_id}/tool-records",
    response_model=ToolExecutionRecordRead,
    status_code=status.HTTP_201_CREATED,
)
def create_tool_record_route(
    thread_id: str,
    body: ToolExecutionRecordCreate,
    settings: Settings = Depends(get_settings),
) -> Any:
    try:
        return create_tool_record(
            settings,
            thread_id,
            tool_name=body.tool_name,
            input_data=body.input,  # type: ignore[arg-type]
            message_id=body.message_id,
            approval_required=body.approval_required,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.patch("/tool-records/{record_id}", response_model=ToolExecutionRecordRead)
def update_tool_record_route(
    record_id: str,
    body: ToolExecutionRecordUpdate,
    settings: Settings = Depends(get_settings),
) -> Any:
    try:
        return update_tool_record(
            settings,
            record_id,
            status=body.status,
            output=body.output,  # type: ignore[arg-type]
            error=body.error,
            linked_object_type=body.linked_object_type,
            linked_object_id=body.linked_object_id,
            message_id=body.message_id,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/threads/{thread_id}/tool-records", response_model=list[ToolExecutionRecordRead])
def list_tool_records_route(
    thread_id: str,
    settings: Settings = Depends(get_settings),
) -> Any:
    try:
        return list_tool_records(settings, thread_id)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
