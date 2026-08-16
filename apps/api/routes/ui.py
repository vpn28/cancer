"""UI summary endpoint — lightweight snapshot for the chat context panel."""
from __future__ import annotations

from fastapi import APIRouter, Depends

from apps.api.deps import get_settings
from cancer.core.artifacts import list_artifacts
from cancer.core.config import Settings
from cancer.core.crashes import list_crashes
from cancer.core.diff import list_diffs
from cancer.core.reports import list_reports
from cancer.core.schemas import ArtifactRead
from pydantic import BaseModel

router = APIRouter(prefix="/ui", tags=["ui"])


class UISummaryRead(BaseModel):
    version: str | None = None
    workspace: str
    artifact_count: int
    crash_count: int
    report_count: int
    diff_count: int
    latest_artifact: ArtifactRead | None = None


@router.get("/summary", response_model=UISummaryRead)
def ui_summary(settings: Settings = Depends(get_settings)) -> UISummaryRead:
    try:
        artifacts = list_artifacts(settings)
    except Exception:
        artifacts = []
    try:
        crashes = list_crashes(settings)
        crash_count = len(crashes.items)
    except Exception:
        crash_count = 0
    try:
        reports = list_reports(settings)
        report_count = len(reports.items)
    except Exception:
        report_count = 0
    try:
        diffs = list_diffs(settings)
        diff_count = len(diffs)
    except Exception:
        diff_count = 0

    latest = artifacts[-1] if artifacts else None

    return UISummaryRead(
        version=settings.app_version,
        workspace=str(settings.workspace_root),
        artifact_count=len(artifacts),
        crash_count=crash_count,
        report_count=report_count,
        diff_count=diff_count,
        latest_artifact=ArtifactRead.model_validate(latest) if latest else None,
    )
