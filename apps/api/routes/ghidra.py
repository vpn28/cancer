from __future__ import annotations

from fastapi import APIRouter, Depends

from apps.api.deps import get_settings
from cancer.core.config import Settings
from cancer.core.ghidra import (
    GhidraHeadlessRunner,
    check as ghidra_check,
    get_callgraph,
    get_xrefs,
)
from cancer.core.schemas import (
    CallGraphRead,
    FunctionCollectionRead,
    GhidraAnalysisRead,
    GhidraStatusRead,
    XrefsRead,
)
from cancer.core.functions import list_functions

router = APIRouter(tags=["ghidra"])


@router.get("/ghidra/check", response_model=GhidraStatusRead)
def ghidra_check_route(settings: Settings = Depends(get_settings)) -> GhidraStatusRead:
    status = ghidra_check(settings)
    return GhidraStatusRead(**status.__dict__)


@router.post("/ghidra/analyze/{artifact_id}", response_model=GhidraAnalysisRead)
def ghidra_analyze_route(artifact_id: str, settings: Settings = Depends(get_settings)) -> GhidraAnalysisRead:
    runner = GhidraHeadlessRunner()
    result = runner.analyze(settings, artifact_id)
    return GhidraAnalysisRead(**result.__dict__)


@router.get("/ghidra/artifacts/{artifact_id}/functions", response_model=FunctionCollectionRead)
def ghidra_functions_route(artifact_id: str, settings: Settings = Depends(get_settings)) -> FunctionCollectionRead:
    result = list_functions(settings, artifact_id)
    return FunctionCollectionRead(artifact_id=artifact_id, items=result.functions, warnings=result.warnings)


@router.get("/ghidra/artifacts/{artifact_id}/callgraph", response_model=CallGraphRead)
def ghidra_callgraph_route(artifact_id: str, settings: Settings = Depends(get_settings)) -> CallGraphRead:
    data = get_callgraph(settings, artifact_id)
    return CallGraphRead(**data)


@router.get("/ghidra/artifacts/{artifact_id}/xrefs", response_model=XrefsRead)
def ghidra_xrefs_route(artifact_id: str, settings: Settings = Depends(get_settings)) -> XrefsRead:
    data = get_xrefs(settings, artifact_id)
    return XrefsRead(**data)
