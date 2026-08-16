from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from apps.api.deps import get_settings
from cancer.core.config import Settings
from cancer.core.diff import create_diff, get_diff, get_diff_functions, list_diffs, run_diff
from cancer.core.schemas import (
    PatchDiffCollectionRead,
    PatchDiffCreate,
    PatchDiffRead,
)

router = APIRouter(prefix="/diffs", tags=["diffs"])


@router.post("", response_model=PatchDiffRead, status_code=status.HTTP_201_CREATED)
def create_diff_route(
    request: PatchDiffCreate,
    settings: Settings = Depends(get_settings),
) -> PatchDiffRead:
    try:
        diff = create_diff(settings, request.old_artifact_id, request.new_artifact_id)
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error
    return diff


@router.post("/{diff_id}/run", response_model=PatchDiffRead)
def run_diff_route(
    diff_id: str,
    settings: Settings = Depends(get_settings),
) -> PatchDiffRead:
    diff = get_diff(settings, diff_id)
    if diff is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Diff not found: {diff_id}")
    try:
        diff = run_diff(settings, diff_id)
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error
    except RuntimeError as error:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(error)) from error
    return diff


@router.get("", response_model=PatchDiffCollectionRead)
def list_diffs_route(settings: Settings = Depends(get_settings)) -> PatchDiffCollectionRead:
    try:
        diffs = list_diffs(settings)
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error
    return PatchDiffCollectionRead(items=diffs)


@router.get("/{diff_id}", response_model=PatchDiffRead)
def get_diff_route(
    diff_id: str,
    settings: Settings = Depends(get_settings),
) -> PatchDiffRead:
    diff = get_diff(settings, diff_id)
    if diff is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Diff not found: {diff_id}")
    return diff


@router.get("/{diff_id}/functions")
def get_diff_functions_route(
    diff_id: str,
    settings: Settings = Depends(get_settings),
) -> list[dict]:
    diff = get_diff(settings, diff_id)
    if diff is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Diff not found: {diff_id}")
    try:
        functions = get_diff_functions(settings, diff_id)
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error
    return functions
