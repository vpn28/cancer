from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from apps.api.deps import get_settings
from cancer.core.analysis import get_analysis, get_analysis_imports, get_analysis_strings, run_analysis
from cancer.core.config import Settings
from cancer.core.schemas import AnalysisImportsRead, AnalysisResultRead, AnalysisStringsRead

router = APIRouter(prefix="/analysis", tags=["analysis"])


@router.post("/{artifact_id}/run", response_model=AnalysisResultRead)
def run_analysis_route(
    artifact_id: str,
    settings: Settings = Depends(get_settings),
) -> AnalysisResultRead:
    try:
        return run_analysis(settings, artifact_id)
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except (ValueError, FileNotFoundError) as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.get("/{artifact_id}", response_model=AnalysisResultRead)
def get_analysis_route(
    artifact_id: str,
    settings: Settings = Depends(get_settings),
) -> AnalysisResultRead:
    try:
        return get_analysis(settings, artifact_id)
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.get("/{artifact_id}/strings", response_model=AnalysisStringsRead)
def get_strings_route(
    artifact_id: str,
    settings: Settings = Depends(get_settings),
) -> AnalysisStringsRead:
    try:
        strings, warnings = get_analysis_strings(settings, artifact_id)
        return AnalysisStringsRead(artifact_id=artifact_id, strings=strings, warnings=warnings)
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.get("/{artifact_id}/imports", response_model=AnalysisImportsRead)
def get_imports_route(
    artifact_id: str,
    settings: Settings = Depends(get_settings),
) -> AnalysisImportsRead:
    try:
        imports, warnings = get_analysis_imports(settings, artifact_id)
        return AnalysisImportsRead(artifact_id=artifact_id, imports=imports, warnings=warnings)
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error