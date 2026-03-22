from __future__ import annotations
from .tracer import RequestTracer
_active_tracer: RequestTracer | None = None

def set_active_tracer(tracer: RequestTracer) -> None:
    global _active_tracer
    _active_tracer = tracer

def get_active_tracer() -> RequestTracer:
    global _active_tracer
    if _active_tracer is None:
        _active_tracer = RequestTracer()
    return _active_tracer
