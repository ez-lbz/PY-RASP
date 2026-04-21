from __future__ import annotations

import json
import sys
import threading
import base64
from collections.abc import Mapping
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qs

from .context import enter_request_scope, exit_request_scope
from .hook_runtime import HookRuntime
from .observer import handle_django_observer_request
from .state import get_active_runtime, get_active_tracer
from .tracer import RequestTracer


def _is_observer_path(runtime: HookRuntime, path: str) -> bool:
    if path.startswith("/_iast_"):
        return True
    base = getattr(runtime.policy, "observer_base_path", None)
    if not base:
        return False
    return path == base or path.startswith(base + "/")


def _request_metadata(request: Any) -> dict[str, Any]:
    client = getattr(request, "client", None)
    remote = getattr(request, "remote_addr", None)
    if client:
        remote = getattr(client, "host", remote)
    headers = {}
    try:
        source_headers = getattr(request, "headers", {}) or {}
        headers = {str(k): str(v) for k, v in dict(source_headers).items()}
    except Exception:
        headers = {}
    return {"remote_addr": remote, "user_agent": headers.get("user-agent")}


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


def _dedupe(values: list[str]) -> tuple[str, ...]:
    deduped: list[str] = []
    seen: set[str] = set()
    for item in values:
        if item in seen:
            continue
        seen.add(item)
        deduped.append(item)
    return tuple(deduped)


def _extract_flask_request_inputs(
    request: Any,
    capture_headers: bool = True,
    capture_body: bool = True,
    max_body_size: int = 16384,
) -> dict[str, Any]:
    query_params = request.args.to_dict(flat=False)
    form_data = request.form.to_dict(flat=False)
    json_body = request.get_json(silent=True)
    path_params = getattr(request, "view_args", {}) or {}
    headers = (
        {str(k).lower(): str(v) for k, v in request.headers.items()}
        if capture_headers
        else {}
    )
    cookies = {str(k): str(v) for k, v in request.cookies.items()}
    body_content_type = str(request.headers.get("content-type") or "")
    raw_body_b64 = None
    if capture_body:
        try:
            raw_body = request.get_data(cache=True) or b""
            if raw_body:
                raw_body_b64 = base64.b64encode(raw_body[:max_body_size]).decode(
                    "ascii"
                )
        except Exception:
            raw_body_b64 = None
    request_inputs = _dedupe(
        _flatten_user_values(query_params)
        + _flatten_user_values(form_data)
        + _flatten_user_values(path_params)
        + _flatten_user_values(json_body)
    )
    return {
        "query_params": query_params,
        "form_data": form_data,
        "json_body": json_body,
        "body_content_type": body_content_type,
        "raw_body_b64": raw_body_b64,
        "path_params": path_params,
        "headers": headers,
        "cookies": cookies,
        "request_inputs": request_inputs,
    }


def _extract_django_request_inputs(
    request: Any,
    capture_headers: bool = True,
    capture_body: bool = True,
    max_body_size: int = 16384,
) -> dict[str, Any]:
    query_params = {key: request.GET.getlist(key) for key in request.GET.keys()}
    try:
        form_data = {key: request.POST.getlist(key) for key in request.POST.keys()}
    except Exception:
        form_data = {}

    json_body: Any = None
    try:
        content_type = str(request.META.get("CONTENT_TYPE") or "").lower()
        if content_type.startswith("application/json"):
            body = request.body or b""
            if body:
                json_body = json.loads(body.decode("utf-8", errors="replace"))
    except Exception:
        json_body = None

    path_params = {}
    try:
        resolver_match = getattr(request, "resolver_match", None)
        if resolver_match is not None:
            path_params = dict(getattr(resolver_match, "kwargs", {}) or {})
    except Exception:
        path_params = {}

    headers: dict[str, str] = {}
    if capture_headers:
        for key, value in request.META.items():
            if key.startswith("HTTP_"):
                headers[key[5:].replace("_", "-").lower()] = str(value)

    cookies = {str(k): str(v) for k, v in request.COOKIES.items()}
    body_content_type = str(request.META.get("CONTENT_TYPE") or "")
    raw_body_b64 = None
    if capture_body:
        try:
            body_raw = request.body or b""
            if body_raw:
                raw_body_b64 = base64.b64encode(body_raw[:max_body_size]).decode(
                    "ascii"
                )
        except Exception:
            raw_body_b64 = None
    request_inputs = _dedupe(
        _flatten_user_values(query_params)
        + _flatten_user_values(form_data)
        + _flatten_user_values(path_params)
        + _flatten_user_values(json_body)
    )
    return {
        "query_params": query_params,
        "form_data": form_data,
        "json_body": json_body,
        "body_content_type": body_content_type,
        "raw_body_b64": raw_body_b64,
        "path_params": path_params,
        "headers": headers,
        "cookies": cookies,
        "request_inputs": request_inputs,
    }


async def _extract_fastapi_request_inputs(
    request: Any,
    capture_headers: bool = True,
    capture_body: bool = True,
    max_body_size: int = 16384,
) -> dict[str, Any]:
    query_params = dict(request.query_params)
    path_params = dict(getattr(request, "path_params", {}) or {})
    headers = (
        {str(k).lower(): str(v) for k, v in request.headers.items()}
        if capture_headers
        else {}
    )
    cookies = {str(k): str(v) for k, v in request.cookies.items()}
    form_data: dict[str, Any] = {}
    json_body: Any = None

    raw_body = b""
    if capture_body:
        try:
            raw_body = await request.body()
        except Exception:
            raw_body = b""

    if raw_body:
        body_bytes = raw_body[:max_body_size]
        content_type = str(request.headers.get("content-type") or "").lower()
        if "application/json" in content_type:
            try:
                json_body = json.loads(body_bytes.decode("utf-8", errors="replace"))
            except Exception:
                json_body = body_bytes.decode("utf-8", errors="replace")
        elif ("application/x-www-form-urlencoded" in content_type) or (
            "multipart/form-data" in content_type
        ):
            try:
                form_data = {
                    key: values if len(values) != 1 else values[0]
                    for key, values in parse_qs(
                        body_bytes.decode("utf-8", errors="replace"),
                        keep_blank_values=True,
                    ).items()
                }
            except Exception:
                form_data = {}
        else:
            try:
                json_body = body_bytes.decode("utf-8", errors="replace")
            except Exception:
                json_body = str(body_bytes)

    if capture_body:

        async def _receive() -> dict[str, Any]:
            return {"type": "http.request", "body": raw_body, "more_body": False}

        request._receive = _receive

    request_inputs = _dedupe(
        _flatten_user_values(query_params)
        + _flatten_user_values(path_params)
        + _flatten_user_values(form_data)
        + _flatten_user_values(json_body)
    )
    return {
        "query_params": query_params,
        "form_data": form_data,
        "json_body": json_body,
        "body_content_type": str(request.headers.get("content-type") or ""),
        "raw_body_b64": (
            base64.b64encode(raw_body[:max_body_size]).decode("ascii")
            if raw_body
            else None
        ),
        "path_params": path_params,
        "headers": headers,
        "cookies": cookies,
        "request_inputs": request_inputs,
    }


def _start_request(
    tracer: RequestTracer,
    runtime: HookRuntime,
    framework: str,
    method: str,
    path: str,
    metadata: dict[str, Any],
    request_capture: dict[str, Any],
    route: str | None = None,
):
    token = enter_request_scope(
        framework=framework,
        method=method,
        path=path,
        metadata=metadata,
        request_inputs=request_capture.get("request_inputs") or (),
        client_ip=metadata.get("remote_addr"),
        route=route,
        query_params=request_capture.get("query_params") or {},
        form_data=request_capture.get("form_data") or {},
        json_body=request_capture.get("json_body"),
        body_content_type=request_capture.get("body_content_type"),
        raw_body_b64=request_capture.get("raw_body_b64"),
        headers=request_capture.get("headers") or {},
        cookies=request_capture.get("cookies") or {},
    )
    runtime.start_request()
    tracer.enable_for_current_thread()
    sys.settrace(tracer.trace)
    threading.settrace(tracer.trace)
    return token


def _finish_request(
    tracer: RequestTracer,
    runtime: HookRuntime,
    token: Any,
    status_code: int | None = None,
) -> None:
    sys.settrace(None)
    tracer.disable_for_current_thread()
    runtime.finish_request(status_code=status_code)
    exit_request_scope(token)


def patch_flask_app(app: Any, tracer: RequestTracer, runtime: HookRuntime) -> None:
    try:
        from flask import request
    except ImportError:
        return

    @app.before_request
    def _py_rasp_before_request():
        if _is_observer_path(runtime, request.path):
            return None
        capture = _extract_flask_request_inputs(
            request,
            capture_headers=runtime.policy.capture_request_headers,
            capture_body=runtime.policy.capture_request_body,
            max_body_size=runtime.policy.max_body_size,
        )
        url_rule: Any = getattr(request, "url_rule", None)
        route = request.path if url_rule is None else str(url_rule.rule)
        token = _start_request(
            tracer=tracer,
            runtime=runtime,
            framework="flask",
            method=request.method,
            path=request.path,
            metadata=_request_metadata(request),
            request_capture=capture,
            route=route,
        )
        request.environ["py_rasp_request_token"] = token

    @app.after_request
    def _py_rasp_after_request(response: Any):
        token = request.environ.pop("py_rasp_request_token", None)
        if token is not None:
            _finish_request(
                tracer=tracer,
                runtime=runtime,
                token=token,
                status_code=getattr(response, "status_code", None),
            )
        return response

    @app.teardown_request
    def _py_rasp_teardown_request(exc: BaseException | None):
        token = request.environ.pop("py_rasp_request_token", None)
        if token is not None:
            status_code = 500 if exc is not None else None
            _finish_request(
                tracer=tracer, runtime=runtime, token=token, status_code=status_code
            )


def patch_fastapi_app(app: Any, tracer: RequestTracer, runtime: HookRuntime) -> None:
    try:
        from fastapi import Request
    except ImportError:
        return

    @app.middleware("http")
    async def _py_rasp_middleware(
        request: Request, call_next: Callable[[Request], Awaitable[Any]]
    ):
        if _is_observer_path(runtime, request.url.path):
            return await call_next(request)
        capture = await _extract_fastapi_request_inputs(
            request=request,
            capture_headers=runtime.policy.capture_request_headers,
            capture_body=runtime.policy.capture_request_body,
            max_body_size=runtime.policy.max_body_size,
        )
        route_obj = request.scope.get("route")
        route = getattr(route_obj, "path", None) or request.url.path
        token = _start_request(
            tracer=tracer,
            runtime=runtime,
            framework="fastapi",
            method=request.method,
            path=request.url.path,
            metadata=_request_metadata(request),
            request_capture=capture,
            route=route,
        )
        response = None
        caught: BaseException | None = None
        try:
            response = await call_next(request)
            return response
        except BaseException as exc:  # pragma: no cover - defensive path
            caught = exc
            raise
        finally:
            status_code = getattr(response, "status_code", None)
            if status_code is None and caught is not None:
                status_code = 500
            _finish_request(
                tracer=tracer, runtime=runtime, token=token, status_code=status_code
            )


class DjangoRASPTracerMiddleware:
    def __init__(
        self,
        get_response: Callable[[Any], Any],
        tracer: RequestTracer | None = None,
        runtime: HookRuntime | None = None,
    ):
        self.get_response = get_response
        self.tracer = tracer or get_active_tracer()
        self.runtime = runtime or get_active_runtime()

    def __call__(self, request: Any):
        observer_base = None
        if getattr(self.runtime, "policy", None) is not None:
            observer_base = self.runtime.policy.observer_base_path
        if observer_base:
            observer_response = handle_django_observer_request(
                request=request,
                store=self.runtime.store,
                base_path=observer_base,
            )
            if observer_response is not None:
                return observer_response

        capture = _extract_django_request_inputs(
            request,
            capture_headers=bool(
                getattr(self.runtime, "policy", None)
                and self.runtime.policy.capture_request_headers
            ),
            capture_body=bool(
                getattr(self.runtime, "policy", None)
                and self.runtime.policy.capture_request_body
            ),
            max_body_size=int(
                getattr(self.runtime, "policy", None).max_body_size
                if getattr(self.runtime, "policy", None)
                else 16384
            ),
        )
        route = request.path
        token = _start_request(
            tracer=self.tracer,
            runtime=self.runtime,
            framework="django",
            method=request.method,
            path=request.path,
            metadata=_request_metadata(request),
            request_capture=capture,
            route=route,
        )
        response = None
        caught: BaseException | None = None
        try:
            response = self.get_response(request)
            return response
        except BaseException as exc:  # pragma: no cover - defensive path
            caught = exc
            raise
        finally:
            status_code = getattr(response, "status_code", None)
            if status_code is None and caught is not None:
                status_code = 500
            _finish_request(
                tracer=self.tracer,
                runtime=self.runtime,
                token=token,
                status_code=status_code,
            )


def django_middleware_factory(tracer: RequestTracer, runtime: HookRuntime):
    def _factory(get_response: Callable[[Any], Any]):
        return DjangoRASPTracerMiddleware(get_response, tracer, runtime)

    return _factory
