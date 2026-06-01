from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException, Query, status

from apps.api.deps import get_settings
from cancer.core.config import Settings
from cancer.core.fuzzing import campaign_to_read, create_campaign, get_campaign, list_campaigns, run_campaign, stop_campaign
from cancer.core.schemas import (
	FuzzCampaignCollectionRead,
	FuzzCampaignCreateRequest,
	FuzzCampaignRead,
	FuzzCampaignRunRequest,
)

router = APIRouter(prefix="/fuzz", tags=["fuzz"])


@router.post("/campaigns", response_model=FuzzCampaignRead)
def create_campaign_route(
	request: FuzzCampaignCreateRequest,
	settings: Settings = Depends(get_settings),
) -> FuzzCampaignRead:
	try:
		campaign = create_campaign(
			settings,
			request.artifact_id,
			request.harness_id,
			engine=request.engine,
			timeout_seconds=request.timeout_seconds,
		)
		return FuzzCampaignRead(**campaign_to_read(settings, campaign))
	except LookupError as error:
		raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
	except ValueError as error:
		raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.get("/campaigns", response_model=FuzzCampaignCollectionRead)
def list_campaigns_route(
	artifact_id: str | None = Query(default=None),
	settings: Settings = Depends(get_settings),
) -> FuzzCampaignCollectionRead:
	try:
		result = list_campaigns(settings, artifact_id=artifact_id)
		return FuzzCampaignCollectionRead(
			items=[FuzzCampaignRead(**campaign_to_read(settings, campaign)) for campaign in result.items],
			warnings=result.warnings,
		)
	except ValueError as error:
		raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.get("/campaigns/{campaign_id}", response_model=FuzzCampaignRead)
def get_campaign_route(
	campaign_id: str,
	settings: Settings = Depends(get_settings),
) -> FuzzCampaignRead:
	try:
		campaign = get_campaign(settings, campaign_id)
	except ValueError as error:
		raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error

	if campaign is None:
		raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Fuzz campaign not found: {campaign_id}")

	return FuzzCampaignRead(**campaign_to_read(settings, campaign))


@router.get("/campaigns/{campaign_id}/status", response_model=FuzzCampaignRead)
def get_campaign_status_route(
	campaign_id: str,
	settings: Settings = Depends(get_settings),
) -> FuzzCampaignRead:
	try:
		campaign = get_campaign(settings, campaign_id)
	except ValueError as error:
		raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error

	if campaign is None:
		raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Fuzz campaign not found: {campaign_id}")

	return FuzzCampaignRead(**campaign_to_read(settings, campaign))


@router.post("/campaigns/{campaign_id}/run", response_model=FuzzCampaignRead)
def run_campaign_route(
	campaign_id: str,
	request: FuzzCampaignRunRequest | None = Body(default=None),
	settings: Settings = Depends(get_settings),
) -> FuzzCampaignRead:
	confirm = bool(request.confirm) if request is not None else False
	if not confirm:
		raise HTTPException(
			status_code=status.HTTP_400_BAD_REQUEST,
			detail="Safety confirmation required before starting a fuzz campaign.",
		)

	try:
		campaign = run_campaign(settings, campaign_id, confirm=True)
		return FuzzCampaignRead(**campaign_to_read(settings, campaign))
	except LookupError as error:
		raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
	except (ValueError, FileNotFoundError, RuntimeError) as error:
		raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.post("/campaigns/{campaign_id}/stop", response_model=FuzzCampaignRead)
def stop_campaign_route(
	campaign_id: str,
	settings: Settings = Depends(get_settings),
) -> FuzzCampaignRead:
	try:
		campaign = stop_campaign(settings, campaign_id)
		return FuzzCampaignRead(**campaign_to_read(settings, campaign))
	except LookupError as error:
		raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
	except ValueError as error:
		raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error