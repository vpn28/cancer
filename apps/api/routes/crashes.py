from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status

from apps.api.deps import get_settings
from cancer.core.config import Settings
from cancer.core.crashes import crash_to_read, get_crash, import_crashes, list_crashes
from cancer.core.schemas import CrashCollectionRead, CrashImportRead, CrashRead

router = APIRouter(prefix="/crashes", tags=["crashes"])


@router.post("/import", response_model=CrashImportRead)
def import_crashes_route(
    campaign_id: str = Query(...),
    settings: Settings = Depends(get_settings),
) -> CrashImportRead:
    try:
        result = import_crashes(settings, campaign_id)
        return CrashImportRead(
            campaign_id=result.campaign_id,
            imported_count=result.imported_count,
            items=[CrashRead(**crash_to_read(settings, crash)) for crash in result.items],
            warnings=result.warnings,
        )
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.get("", response_model=CrashCollectionRead)
def list_crashes_route(
    campaign_id: str | None = Query(default=None),
    settings: Settings = Depends(get_settings),
) -> CrashCollectionRead:
    try:
        result = list_crashes(settings, campaign_id=campaign_id)
        return CrashCollectionRead(items=[CrashRead(**crash_to_read(settings, crash)) for crash in result.items], warnings=result.warnings)
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.get("/{crash_id}", response_model=CrashRead)
def get_crash_route(
    crash_id: str,
    settings: Settings = Depends(get_settings),
) -> CrashRead:
    try:
        crash = get_crash(settings, crash_id)
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error

    if crash is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Crash not found: {crash_id}")

    return CrashRead(**crash_to_read(settings, crash))