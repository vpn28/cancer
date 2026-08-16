from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from apps.api.deps import get_settings
from apps.api.routes import analysis_router, agent_router, artifacts_router, chat_router, crashes_router, diffs_router, explain_router, findings_router, fuzz_router, functions_router, ghidra_router, harnesses_router, health_router, reports_router, settings_router, ui_router
from cancer.core.logging import configure_logging

configure_logging()
settings = get_settings()
app = FastAPI(title="Cancer", version=settings.app_version)
app.include_router(health_router)
app.include_router(artifacts_router)
app.include_router(analysis_router)
app.include_router(functions_router)
app.include_router(harnesses_router)
app.include_router(fuzz_router)
app.include_router(crashes_router)
app.include_router(diffs_router)
app.include_router(findings_router)
app.include_router(reports_router)
app.include_router(explain_router)
app.include_router(agent_router)
app.include_router(settings_router)
app.include_router(ghidra_router)
app.include_router(chat_router)
app.include_router(ui_router)

repo_root = Path(__file__).resolve().parents[2]
ui_root_dir = repo_root / "apps" / "web" / "cancer-ui"
ui_dist_dir = ui_root_dir / "dist"
ui_assets_dir = ui_dist_dir / "assets"

if ui_assets_dir.exists():
    app.mount("/ui/assets", StaticFiles(directory=ui_assets_dir), name="ui-assets")


def _ui_index() -> Path:
    return ui_dist_dir / "index.html"


@app.get("/", response_class=HTMLResponse, response_model=None)
def root():
    index_path = _ui_index()
    if index_path.exists():
        return FileResponse(index_path)

    return HTMLResponse(
        "<html><body><h1>Cancer</h1><p>UI shell not found.</p></body></html>",
        status_code=200,
    )


@app.get("/ui", response_class=HTMLResponse, response_model=None, include_in_schema=False)
def ui_root():
    return root()


@app.get("/ui/{path:path}", response_class=HTMLResponse, response_model=None, include_in_schema=False)
def ui_spa(path: str):
    requested_path = ui_dist_dir / path
    if requested_path.exists() and requested_path.is_file():
        return FileResponse(requested_path)

    index_path = _ui_index()
    if index_path.exists():
        return FileResponse(index_path)

    return HTMLResponse(
        "<html><body><h1>Cancer</h1><p>Built UI not found. Run the UI build first.</p></body></html>",
        status_code=200,
    )
