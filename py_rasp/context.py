from __future__ import annotations
import contextvars
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

_request_scope: contextvars.ContextVar[RequestScope | None] = contextvars.ContextVar(
    "py_rasp_request_scope", default=None
)


@dataclass(slots=True)
class RequestScope:
    request_id: str
    framework: str
    method: str
    path: str
    thread_id: int
    started_at: float = field(default_factory=time.time)
    ended_at: float | None = None
    duration_ms: float | None = None
    status_code: int | None = None
    client_ip: str | None = None
    route: str | None = None
    query_params: dict[str, Any] = field(default_factory=dict)
    form_data: dict[str, Any] = field(default_factory=dict)
    json_body: Any = None
    body_content_type: str | None = None
    raw_body_b64: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    request_inputs: tuple[str, ...] = field(default_factory=tuple)
    hook_count: int = 0
    finding_count: int = 0
    blocked: bool = False
    blocked_count: int = 0
    trace_dropped: int = 0
    events: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    trace_events: list[dict[str, Any]] = field(default_factory=list)

    def add_event(
        self,
        action: str,
        payload: dict[str, Any],
        category: str = "trace",
        severity: str = "info",
        blocked: bool = False,
        event_id: str | None = None,
        ts: float | None = None,
    ) -> dict[str, Any]:
        event = {
            "event_id": event_id,
            "ts": ts or time.time(),
            "category": category,
            "action": action,
            "severity": severity,
            "payload": payload,
            "blocked": blocked,
        }
        self.events.append(event)
        if action.startswith("trace."):
            self.trace_events.append(event)
        if action.startswith("hook."):
            self.hook_count += 1
        if blocked or action.startswith("block."):
            self.blocked = True
            self.blocked_count += 1
        return event

    def add_finding(self, finding: dict[str, Any]) -> None:
        self.findings.append(finding)
        self.finding_count += 1

    def finish(self, status_code: int | None = None) -> None:
        self.ended_at = time.time()
        self.duration_ms = round((self.ended_at - self.started_at) * 1000, 3)
        if status_code is not None:
            self.status_code = status_code


def enter_request_scope(
    framework: str,
    method: str,
    path: str,
    metadata: dict[str, Any] | None = None,
    request_inputs: tuple[str, ...] | None = None,
    request_id: str | None = None,
    client_ip: str | None = None,
    route: str | None = None,
    query_params: dict[str, Any] | None = None,
    form_data: dict[str, Any] | None = None,
    json_body: Any = None,
    body_content_type: str | None = None,
    raw_body_b64: str | None = None,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
) -> contextvars.Token:
    scope = RequestScope(
        request_id=request_id or uuid.uuid4().hex,
        framework=framework,
        method=method,
        path=path,
        thread_id=threading.get_ident(),
        client_ip=client_ip,
        route=route,
        query_params=query_params or {},
        form_data=form_data or {},
        json_body=json_body,
        body_content_type=body_content_type,
        raw_body_b64=raw_body_b64,
        headers=headers or {},
        cookies=cookies or {},
        metadata=metadata or {},
        request_inputs=request_inputs or (),
    )
    return _request_scope.set(scope)


def exit_request_scope(token: contextvars.Token) -> None:
    _request_scope.reset(token)


def get_request_scope() -> RequestScope | None:
    return _request_scope.get()


def is_request_thread() -> bool:
    return get_request_scope() is not None
