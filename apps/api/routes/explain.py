from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException, status

from apps.api.deps import get_settings
from cancer.core.config import Settings
from cancer.core.schemas import LLMExplanationRequest, LLMNoteRead
from cancer.llm.explain import explain_artifact, explain_crash, explain_diff, explain_function, list_notes, note_to_read

router = APIRouter(prefix="/explain", tags=["explain"])


@router.post("/artifact/{artifact_id}", response_model=LLMNoteRead)
def explain_artifact_route(
    artifact_id: str,
    request: LLMExplanationRequest | None = Body(default=None),
    settings: Settings = Depends(get_settings),
) -> LLMNoteRead:
    prompt_type = request.prompt_type if request is not None else "artifact"
    try:
        note = explain_artifact(settings, artifact_id, prompt_type=prompt_type)
        return LLMNoteRead(**note_to_read(note))
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except (ValueError, RuntimeError, FileNotFoundError) as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.get("/notes/{object_type}/{object_id}", response_model=list[LLMNoteRead])
def list_notes_route(
    object_type: str,
    object_id: str,
    settings: Settings = Depends(get_settings),
) -> list[LLMNoteRead]:
    try:
        notes = list_notes(settings, object_type, object_id)
        return [LLMNoteRead(**note_to_read(note)) for note in notes]
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.post("/function/{function_id}", response_model=LLMNoteRead)
def explain_function_route(
    function_id: str,
    settings: Settings = Depends(get_settings),
) -> LLMNoteRead:
    try:
        note = explain_function(settings, function_id, prompt_type="function")
        return LLMNoteRead(**note_to_read(note))
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except (ValueError, RuntimeError, FileNotFoundError) as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.post("/crash/{crash_id}", response_model=LLMNoteRead)
def explain_crash_route(
    crash_id: str,
    settings: Settings = Depends(get_settings),
) -> LLMNoteRead:
    try:
        note = explain_crash(settings, crash_id, prompt_type="crash")
        return LLMNoteRead(**note_to_read(note))
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except (ValueError, RuntimeError, FileNotFoundError) as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.post("/diff/{diff_id}", response_model=LLMNoteRead)
def explain_diff_route(
    diff_id: str,
    settings: Settings = Depends(get_settings),
) -> LLMNoteRead:
    try:
        note = explain_diff(settings, diff_id)
        return LLMNoteRead(**note_to_read(note))
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except (ValueError, RuntimeError, FileNotFoundError) as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error
