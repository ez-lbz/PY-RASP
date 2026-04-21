from __future__ import annotations
from typing import Any

from .tracer import RequestTracer

_active_tracer: RequestTracer | None = None
_active_runtime: Any = None
_active_store: Any = None


def set_active_tracer(tracer: RequestTracer) -> None:
    global _active_tracer
    _active_tracer = tracer


def get_active_tracer() -> RequestTracer:
    global _active_tracer
    if _active_tracer is None:
        _active_tracer = RequestTracer()
    return _active_tracer


def set_active_runtime(runtime: Any) -> None:
    global _active_runtime
    _active_runtime = runtime


def get_active_runtime() -> Any:
    return _active_runtime


def set_active_store(store: Any) -> None:
    global _active_store
    _active_store = store


def get_active_store() -> Any:
    return _active_store
