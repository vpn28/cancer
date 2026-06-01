from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from apps.api.deps import get_settings
from cancer.core.artifacts import get_artifact, ingest_artifact, list_artifacts
from cancer.core.config import Settings
from cancer.core.schemas import ArtifactCreate, ArtifactRead

router = APIRouter(prefix="/artifacts", tags=["artifacts"])


@router.post("/ingest", response_model=ArtifactRead)
def ingest_artifact_route(
    request: ArtifactCreate,
    settings: Settings = Depends(get_settings),
) -> ArtifactRead:
    try:
        return ingest_artifact(settings, request.path)
    except FileNotFoundError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except IsADirectoryError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.get("", response_model=list[ArtifactRead])
def list_artifacts_route(settings: Settings = Depends(get_settings)) -> list[ArtifactRead]:
    try:
        return list_artifacts(settings)
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.get("/{artifact_id}", response_model=ArtifactRead)
def get_artifact_route(
    artifact_id: str,
    settings: Settings = Depends(get_settings),
) -> ArtifactRead:
    try:
        artifact = get_artifact(settings, artifact_id)
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error

    if artifact is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Artifact not found: {artifact_id}")

    return artifact
