from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from apps.api.deps import get_settings
from cancer.core.config import Settings
from cancer.core.reports import generate_report, get_report, list_reports, report_to_read
from cancer.core.schemas import ReportCollectionRead, ReportGenerateRequest, ReportRead

router = APIRouter(prefix="/reports", tags=["reports"])


@router.post("/generate", response_model=ReportRead)
def generate_report_route(request: ReportGenerateRequest, settings: Settings = Depends(get_settings)) -> ReportRead:
    try:
        report = generate_report(
            settings,
            artifact_id=request.artifact_id,
            crash_id=request.crash_id,
            finding_id=request.finding_id,
            diff_id=request.diff_id,
            report_format=request.format,
        )
        return ReportRead(**report_to_read(settings, report))
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error
    except RuntimeError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.get("", response_model=ReportCollectionRead)
def list_reports_route(settings: Settings = Depends(get_settings)) -> ReportCollectionRead:
    try:
        result = list_reports(settings)
        return ReportCollectionRead(items=[ReportRead(**report_to_read(settings, report)) for report in result.items], warnings=result.warnings)
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.get("/{report_id}", response_model=ReportRead)
def get_report_route(report_id: str, settings: Settings = Depends(get_settings)) -> ReportRead:
    try:
        report = get_report(settings, report_id)
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error

    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Report not found: {report_id}")

    return ReportRead(**report)
