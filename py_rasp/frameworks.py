from __future__ import annotations
import sys
import threading
from collections.abc import Mapping
from typing import Any, Awaitable, Callable
from .context import enter_request_scope, exit_request_scope
from .state import get_active_tracer
from .tracer import RequestTracer

def _request_metadata(request: Any) -> dict[str, Any]:
    client = getattr(request, 'client', None)
    remote = getattr(request, 'remote_addr', None)
    if client:
        remote = getattr(client, 'host', remote)
    return {'remote_addr': remote}

def _flatten_user_values(value: Any) -> list[str]:
    values: list[str] = []
    if value is None:
        return values
    if isinstance(value, (str, int, float, bool)):
        text = str(value).strip()
        if text:
            values.append(text)
        return values
    if isinstance(value, Mapping):
        for item in value.values():
            values.extend(_flatten_user_values(item))
        return values
    if isinstance(value, (list, tuple, set)):
        for item in value:
            values.extend(_flatten_user_values(item))
        return values
    return values

def _extract_request_inputs(framework: str, request: Any) -> tuple[str, ...]:
    values: list[str] = []
    try:
        if framework == 'flask':
            values.extend(_flatten_user_values(request.args.to_dict(flat=False)))
            values.extend(_flatten_user_values(request.form.to_dict(flat=False)))
            values.extend(_flatten_user_values(getattr(request, 'view_args', {}) or {}))
            values.extend(_flatten_user_values(request.get_json(silent=True)))
        elif framework == 'fastapi':
            values.extend(_flatten_user_values(dict(request.query_params)))
        elif framework == 'django':
            values.extend(_flatten_user_values(request.GET.dict()))
            try:
                values.extend(_flatten_user_values(request.POST.dict()))
            except Exception:
                pass
    except Exception:
        pass
    deduped: list[str] = []
    seen: set[str] = set()
    for item in values:
        if item not in seen:
            seen.add(item)
            deduped.append(item)
    return tuple(deduped)

def _start_request(tracer: RequestTracer, framework: str, method: str, path: str, metadata: dict[str, Any], request_inputs: tuple[str, ...]):
    token = enter_request_scope(framework, method, path, metadata, request_inputs=request_inputs)
    tracer.enable_for_current_thread()
    sys.settrace(tracer.trace)
    threading.settrace(tracer.trace)
    return token

def _finish_request(tracer: RequestTracer, token: Any) -> None:
    sys.settrace(None)
    tracer.disable_for_current_thread()
    exit_request_scope(token)

def patch_flask_app(app: Any, tracer: RequestTracer) -> None:
    try:
        from flask import request
    except ImportError:
        return

    @app.before_request
    def _py_rasp_before_request():
        token = _start_request(tracer=tracer, framework='flask', method=request.method, path=request.path, metadata=_request_metadata(request), request_inputs=_extract_request_inputs('flask', request))
        request.environ['py_rasp_request_token'] = token

    @app.after_request
    def _py_rasp_after_request(response: Any):
        token = request.environ.pop('py_rasp_request_token', None)
        if token is not None:
            _finish_request(tracer, token)
        return response

    @app.teardown_request
    def _py_rasp_teardown_request(exc: BaseException | None):
        token = request.environ.pop('py_rasp_request_token', None)
        if token is not None:
            _finish_request(tracer, token)

def patch_fastapi_app(app: Any, tracer: RequestTracer) -> None:
    try:
        from fastapi import Request
    except ImportError:
        return

    @app.middleware('http')
    async def _py_rasp_middleware(request: Request, call_next: Callable[[Request], Awaitable[Any]]):
        token = _start_request(tracer=tracer, framework='fastapi', method=request.method, path=request.url.path, metadata=_request_metadata(request), request_inputs=_extract_request_inputs('fastapi', request))
        try:
            return await call_next(request)
        finally:
            _finish_request(tracer, token)

class DjangoRASPTracerMiddleware:

    def __init__(self, get_response: Callable[[Any], Any], tracer: RequestTracer | None=None):
        self.get_response = get_response
        self.tracer = tracer or get_active_tracer()

    def __call__(self, request: Any):
        token = _start_request(tracer=self.tracer, framework='django', method=request.method, path=request.path, metadata=_request_metadata(request), request_inputs=_extract_request_inputs('django', request))
        try:
            return self.get_response(request)
        finally:
            _finish_request(self.tracer, token)

def django_middleware_factory(tracer: RequestTracer):

    def _factory(get_response: Callable[[Any], Any]):
        return DjangoRASPTracerMiddleware(get_response, tracer)
    return _factory
