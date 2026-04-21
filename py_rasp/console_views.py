from __future__ import annotations

import math
from pathlib import Path
from typing import Any

from .store import IASTStore

try:
    from fastapi import Request as FastAPIRequest
except ImportError:  # pragma: no cover - optional dependency
    FastAPIRequest = Any


def register_console_views(
    app: Any, store: IASTStore, auto_refresh_seconds: int = 5
) -> None:
    try:
        from fastapi import APIRouter
        from fastapi.responses import HTMLResponse
        from fastapi.staticfiles import StaticFiles
        from fastapi.templating import Jinja2Templates
    except ImportError:
        return

    module_dir = Path(__file__).resolve().parent
    templates = Jinja2Templates(directory=str(module_dir / "console_templates"))

    static_path = "/console-static"
    mounted_paths = {getattr(route, "path", None) for route in app.router.routes}
    if static_path not in mounted_paths:
        app.mount(
            static_path,
            StaticFiles(directory=str(module_dir / "console_static")),
            name="py_rasp_console_static",
        )

    router = APIRouter()

    def _with_pagination(listing: dict[str, Any]) -> dict[str, Any]:
        page = int(listing.get("page", 1) or 1)
        page_size = int(listing.get("page_size", 1) or 1)
        total = int(listing.get("total", 0) or 0)
        total_pages = max(1, math.ceil(total / max(page_size, 1)))
        return {
            "current": page,
            "page_size": page_size,
            "total": total,
            "total_pages": total_pages,
            "has_prev": page > 1,
            "has_next": page < total_pages,
            "prev_page": page - 1,
            "next_page": page + 1,
        }

    @router.get("/console", response_class=HTMLResponse)
    def dashboard(request: FastAPIRequest):
        context = {
            "request": request,
            "title": "IAST Dashboard",
            "active_page": "dashboard",
            "summary": store.dashboard_summary(),
            "timeline": store.dashboard_timeline(minutes=60),
            "auto_refresh_seconds": auto_refresh_seconds,
        }
        return templates.TemplateResponse("dashboard.html", context)

    @router.get("/console/traffic", response_class=HTMLResponse)
    def traffic(request: FastAPIRequest, page: int = 1, page_size: int = 20):
        listing = store.list_requests(page=page, page_size=page_size)
        context = {
            "request": request,
            "title": "Traffic",
            "active_page": "traffic",
            "listing": listing,
            "pagination": _with_pagination(listing),
            "auto_refresh_seconds": auto_refresh_seconds,
        }
        return templates.TemplateResponse("traffic.html", context)

    @router.get("/console/events", response_class=HTMLResponse)
    def events(request: FastAPIRequest, page: int = 1, page_size: int = 50):
        listing = store.list_events(page=page, page_size=page_size)
        context = {
            "request": request,
            "title": "Events",
            "active_page": "events",
            "listing": listing,
            "pagination": _with_pagination(listing),
            "auto_refresh_seconds": auto_refresh_seconds,
        }
        return templates.TemplateResponse("events.html", context)

    @router.get("/console/findings", response_class=HTMLResponse)
    def findings(request: FastAPIRequest, page: int = 1, page_size: int = 50):
        listing = store.list_findings(page=page, page_size=page_size)
        context = {
            "request": request,
            "title": "Findings",
            "active_page": "findings",
            "listing": listing,
            "pagination": _with_pagination(listing),
            "auto_refresh_seconds": auto_refresh_seconds,
        }
        return templates.TemplateResponse("findings.html", context)

    @router.get("/console/requests/{request_id}", response_class=HTMLResponse)
    def request_detail(request: FastAPIRequest, request_id: str):
        detail = store.get_request_detail(request_id)
        if detail is None:
            return HTMLResponse("request not found", status_code=404)
        context = {
            "request": request,
            "title": f"Request {request_id}",
            "active_page": "traffic",
            "detail": detail,
            "auto_refresh_seconds": auto_refresh_seconds,
        }
        return templates.TemplateResponse("request_detail.html", context)

    app.include_router(router)
