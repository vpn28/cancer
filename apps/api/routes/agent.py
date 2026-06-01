from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from apps.api.deps import get_settings
from cancer.core.agent import approve_agent_step, create_agent_plan, get_agent_plan, list_agent_plans, plan_bundle_to_list_item, plan_bundle_to_read, reject_agent_step, run_agent_plan
from cancer.core.config import Settings
from cancer.core.schemas import AgentApprovalResponse, AgentPlanCollectionRead, AgentPlanCreateRequest, AgentPlanRead

router = APIRouter(prefix="/agent", tags=["agent"])


def _bundle_response(bundle) -> AgentPlanRead:
    return plan_bundle_to_read(bundle)


@router.post("/plans", response_model=AgentPlanRead)
def create_plan_route(request: AgentPlanCreateRequest, settings: Settings = Depends(get_settings)) -> AgentPlanRead:
    try:
        bundle = create_agent_plan(settings, request.artifact_id, objective=request.objective)
        return _bundle_response(bundle)
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.get("/plans", response_model=AgentPlanCollectionRead)
def list_plans_route(settings: Settings = Depends(get_settings)) -> AgentPlanCollectionRead:
    try:
        bundles = list_agent_plans(settings)
        return AgentPlanCollectionRead(items=[plan_bundle_to_list_item(bundle) for bundle in bundles], warnings=[])
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.get("/plans/{plan_id}", response_model=AgentPlanRead)
def get_plan_route(plan_id: str, settings: Settings = Depends(get_settings)) -> AgentPlanRead:
    try:
        bundle = get_agent_plan(settings, plan_id)
        return _bundle_response(bundle)
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.post("/plans/{plan_id}/run", response_model=AgentPlanRead)
def run_plan_route(plan_id: str, settings: Settings = Depends(get_settings)) -> AgentPlanRead:
    try:
        bundle = run_agent_plan(settings, plan_id)
        return _bundle_response(bundle)
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.post("/steps/{step_id}/approve", response_model=AgentPlanRead)
def approve_step_route(step_id: str, settings: Settings = Depends(get_settings)) -> AgentPlanRead:
    try:
        bundle = approve_agent_step(settings, step_id)
        return _bundle_response(bundle)
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


@router.post("/steps/{step_id}/reject", response_model=AgentPlanRead)
def reject_step_route(step_id: str, settings: Settings = Depends(get_settings)) -> AgentPlanRead:
    try:
        bundle = reject_agent_step(settings, step_id)
        return _bundle_response(bundle)
    except LookupError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error
