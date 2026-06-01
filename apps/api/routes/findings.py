from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from apps.api.deps import get_settings
from cancer.core.config import Settings
from cancer.core.findings import finding_to_read, get_finding, list_findings
from cancer.core.schemas import FindingCollectionRead, FindingRead

router = APIRouter(prefix="/findings", tags=["findings"])


@router.get("", response_model=FindingCollectionRead)
def list_findings_route(settings: Settings = Depends(get_settings)) -> FindingCollectionRead:
    try:
        result = list_findings(settings)
        return FindingCollectionRead(items=[FindingRead(**finding_to_read(finding)) for finding in result.items], warnings=result.warnings)
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.get("/{finding_id}", response_model=FindingRead)
def get_finding_route(finding_id: str, settings: Settings = Depends(get_settings)) -> FindingRead:
    try:
        finding = get_finding(settings, finding_id)
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error

    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Finding not found: {finding_id}")

    return FindingRead(**finding_to_read(finding))
