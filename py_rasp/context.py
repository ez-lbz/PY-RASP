from __future__ import annotations
import contextvars
import threading
import time
from dataclasses import dataclass, field
from typing import Any
_request_scope: contextvars.ContextVar[RequestScope | None] = contextvars.ContextVar('py_rasp_request_scope', default=None)

@dataclass(slots=True)
class RequestScope:
    framework: str
    method: str
    path: str
    thread_id: int
    started_at: float = field(default_factory=time.time)
    metadata: dict[str, Any] = field(default_factory=dict)
    request_inputs: tuple[str, ...] = field(default_factory=tuple)
    trace_events: list[dict[str, Any]] = field(default_factory=list)

    def add_event(self, action: str, payload: dict[str, Any]) -> None:
        self.trace_events.append({'ts': time.time(), 'action': action, 'payload': payload})

def enter_request_scope(framework: str, method: str, path: str, metadata: dict[str, Any] | None=None, request_inputs: tuple[str, ...] | None=None) -> contextvars.Token:
    scope = RequestScope(framework=framework, method=method, path=path, thread_id=threading.get_ident(), metadata=metadata or {}, request_inputs=request_inputs or ())
    return _request_scope.set(scope)

def exit_request_scope(token: contextvars.Token) -> None:
    _request_scope.reset(token)

def get_request_scope() -> RequestScope | None:
    return _request_scope.get()

def is_request_thread() -> bool:
    return get_request_scope() is not None
