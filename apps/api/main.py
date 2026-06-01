from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from apps.api.deps import get_settings
from apps.api.routes import analysis_router, agent_router, artifacts_router, crashes_router, explain_router, findings_router, fuzz_router, functions_router, harnesses_router, health_router, reports_router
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
app.include_router(findings_router)
app.include_router(reports_router)
app.include_router(explain_router)
app.include_router(agent_router)

repo_root = Path(__file__).resolve().parents[2]
ui_dir = repo_root / "apps" / "web" / "cancer-ui"

if ui_dir.exists():
    app.mount("/ui", StaticFiles(directory=ui_dir), name="ui")


@app.get("/", response_class=HTMLResponse, response_model=None)
def root():
    index_path = ui_dir / "index.html"
    if index_path.exists():
        return FileResponse(index_path)

    return HTMLResponse(
        "<html><body><h1>Cancer</h1><p>UI shell not found.</p></body></html>",
        status_code=200,
    )
