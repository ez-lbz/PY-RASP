from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class RequestRecord:
    request_id: str
    framework: str
    method: str
    path: str
    route: str | None
    started_at: float
    thread_id: int
    status_code: int | None = None
    ended_at: float | None = None
    duration_ms: float | None = None
    client_ip: str | None = None
    query_json: dict[str, Any] = field(default_factory=dict)
    form_json: dict[str, Any] = field(default_factory=dict)
    json_body: Any = None
    body_content_type: str | None = None
    raw_body_b64: str | None = None
    headers_json: dict[str, Any] = field(default_factory=dict)
    cookies_json: dict[str, Any] = field(default_factory=dict)
    request_inputs_json: list[str] = field(default_factory=list)
    hook_count: int = 0
    finding_count: int = 0
    blocked_count: int = 0


@dataclass(slots=True)
class EventRecord:
    request_id: str
    ts: float
    category: str
    action: str
    severity: str
    api: str
    target: str
    payload_json: dict[str, Any] = field(default_factory=dict)
    caller_json: list[str] = field(default_factory=list)
    blocked: bool = False


@dataclass(slots=True)
class FindingRecord:
    request_id: str
    event_id: str
    rule_id: str
    title: str
    category: str
    severity: str
    confidence: str
    status: str = "new"
    evidence_json: dict[str, Any] = field(default_factory=dict)
