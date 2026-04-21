from __future__ import annotations

from typing import Any

from .store import IASTStore


def register_console_api(app: Any, store: IASTStore) -> None:
    try:
        from fastapi import APIRouter, HTTPException, Query
    except ImportError:
        return

    router = APIRouter(tags=["IAST Console"])

    @router.get("/api/traffic")
    def list_traffic(
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=20, ge=1, le=200),
        method: str | None = None,
        path: str | None = None,
        framework: str | None = None,
        has_hooks: bool | None = None,
        has_findings: bool | None = None,
        status_code: int | None = None,
        q: str | None = None,
    ):
        return store.list_requests(
            page=page,
            page_size=page_size,
            method=method,
            path=path,
            framework=framework,
            has_hooks=has_hooks,
            has_findings=has_findings,
            status_code=status_code,
            q=q,
        )

    @router.get("/api/traffic/{request_id}")
    def get_traffic_detail(request_id: str):
        detail = store.get_request_detail(request_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="request not found")
        return detail

    @router.get("/api/events")
    def list_events(
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=50, ge=1, le=200),
        action: str | None = None,
        api: str | None = None,
        severity: str | None = None,
        blocked: bool | None = None,
        request_id: str | None = None,
    ):
        return store.list_events(
            page=page,
            page_size=page_size,
            action=action,
            api=api,
            severity=severity,
            blocked=blocked,
            request_id=request_id,
        )

    @router.get("/api/findings")
    def list_findings(
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=50, ge=1, le=200),
        category: str | None = None,
        severity: str | None = None,
        confidence: str | None = None,
        status: str | None = None,
        request_id: str | None = None,
    ):
        return store.list_findings(
            page=page,
            page_size=page_size,
            category=category,
            severity=severity,
            confidence=confidence,
            status=status,
            request_id=request_id,
        )

    @router.get("/api/dashboard/summary")
    def dashboard_summary():
        return store.dashboard_summary()

    @router.get("/api/dashboard/timeline")
    def dashboard_timeline(minutes: int = Query(default=60, ge=5, le=24 * 60)):
        return store.dashboard_timeline(minutes=minutes)

    app.include_router(router)
