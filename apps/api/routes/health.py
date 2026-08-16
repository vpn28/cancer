from fastapi import APIRouter

from apps.api.deps import get_settings
from cancer.core.schemas import HealthResponse

router = APIRouter()


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    settings = get_settings()
    return HealthResponse(status="ok", service="cancer-api", version=settings.app_version)
