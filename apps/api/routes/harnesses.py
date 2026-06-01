from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from apps.api.deps import get_settings
from cancer.core.config import Settings
from cancer.core.harnesses import generate_harness, get_harness, harness_to_read, list_harnesses
from cancer.core.schemas import HarnessCollectionRead, HarnessGenerateRequest, HarnessRead, LLMNoteRead
from cancer.llm.explain import explain_harness, note_to_read

router = APIRouter(tags=["harnesses"])


@router.post("/artifacts/{artifact_id}/harnesses", response_model=HarnessRead)
def generate_harness_route(
    artifact_id: str,
    request: HarnessGenerateRequest,
    settings: Settings = Depends(get_settings),
) -> HarnessRead:
    try:
        result = generate_harness(settings, artifact_id, request.harness_type)
        return HarnessRead(**harness_to_read(settings, result.harness, include_files=True))
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.get("/artifacts/{artifact_id}/harnesses", response_model=HarnessCollectionRead)
def list_harnesses_route(
    artifact_id: str,
    settings: Settings = Depends(get_settings),
) -> HarnessCollectionRead:
    try:
        result = list_harnesses(settings, artifact_id)
        items = [HarnessRead(**harness_to_read(settings, harness)) for harness in result.items]
        return HarnessCollectionRead(artifact_id=artifact_id, items=items, warnings=result.warnings)
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.get("/harnesses/{harness_id}", response_model=HarnessRead)
def get_harness_route(
    harness_id: str,
    settings: Settings = Depends(get_settings),
) -> HarnessRead:
    try:
        harness = get_harness(settings, harness_id)
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error

    if harness is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Harness not found: {harness_id}")

    return HarnessRead(**harness_to_read(settings, harness, include_files=True))


@router.post("/harnesses/{harness_id}/explain", response_model=LLMNoteRead)
def explain_harness_route(
    harness_id: str,
    settings: Settings = Depends(get_settings),
) -> LLMNoteRead:
    try:
        note = explain_harness(settings, harness_id, prompt_type="harness")
        return LLMNoteRead(**note_to_read(note))
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except (ValueError, RuntimeError, FileNotFoundError) as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error
