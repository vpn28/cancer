from __future__ import annotations

import shutil

from fastapi import APIRouter, Request

from apps.api.deps import get_settings
from cancer.core.schemas import SettingsRead

router = APIRouter()

_TOOL_NAMES = (
    "file",
    "strings",
    "readelf",
    "checksec",
    "rabin2",
    "afl-fuzz",
    "gdb",
    "lldb",
    "ghidra",
    "analyzeHeadless",
)


@router.get("/settings", response_model=SettingsRead)
def settings(request: Request) -> SettingsRead:
    settings = get_settings()
    available_tools = {tool_name: shutil.which(tool_name) is not None for tool_name in _TOOL_NAMES}
    ghidra_home = str(settings.ghidra_home) if settings.ghidra_home else None
    headless_path = str(settings.ghidra_headless_path) if settings.ghidra_headless_path else None
    ghidra_configured = bool(settings.ghidra_enabled and headless_path)
    return SettingsRead(
        app_name=settings.app_name,
        version=settings.app_version,
        workspace_root=str(settings.workspace_root),
        database_url=settings.database_url,
        api_base_url=str(request.base_url),
        llm_provider=settings.llm_provider,
        llm_model=settings.llm_model,
        llm_base_url=settings.llm_base_url,
        log_level=settings.log_level,
        available_tools=available_tools,
        ghidra_enabled=settings.ghidra_enabled,
        ghidra_home=ghidra_home,
        ghidra_configured=ghidra_configured,
    )