from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status

from apps.api.deps import get_settings
from cancer.core.config import Settings
from cancer.core.functions import extract_functions, get_function, list_functions
from cancer.core.ghidra import read_decompiled_function
from cancer.core.schemas import FunctionCollectionRead, FunctionDecompiledRead, FunctionRead

router = APIRouter(tags=["functions"])


@router.get("/artifacts/{artifact_id}/functions", response_model=FunctionCollectionRead)
def list_functions_route(
    artifact_id: str,
    sort: str = Query(default="risk_desc"),
    suspicious: str | None = Query(default=None),
    interesting: str | None = Query(default=None),
    min_risk: int = Query(default=0, ge=0),
    settings: Settings = Depends(get_settings),
) -> FunctionCollectionRead:
    try:
        result = list_functions(
            settings,
            artifact_id,
            sort_by=sort,
            suspicious=suspicious,
            interesting=interesting,
            min_risk=min_risk,
        )
        return FunctionCollectionRead(artifact_id=artifact_id, items=result.functions, warnings=result.warnings)
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.get("/functions/{function_id}", response_model=FunctionRead)
def get_function_route(
    function_id: str,
    settings: Settings = Depends(get_settings),
) -> FunctionRead:
    try:
        function = get_function(settings, function_id)
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error

    if function is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Function not found: {function_id}")

    return function


@router.get("/functions/{function_id}/decompiled", response_model=FunctionDecompiledRead)
def get_function_decompiled_route(
    function_id: str,
    settings: Settings = Depends(get_settings),
) -> FunctionDecompiledRead:
    payload = read_decompiled_function(settings, function_id)
    if payload is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Function not found: {function_id}")
    return FunctionDecompiledRead(**payload)
