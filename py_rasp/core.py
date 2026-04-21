from __future__ import annotations
import re
from typing import Any

from .frameworks import django_middleware_factory, patch_fastapi_app, patch_flask_app
from .hooks import HookManager
from .observer import (
    build_observer_base,
    print_observer_routes,
    register_fastapi_observer,
    register_flask_observer,
    resolve_observer_token,
)
from .policy import RASPPolicy
from .state import set_active_runtime, set_active_store, set_active_tracer
from .tracer import RequestTracer


class RASP:
    def __init__(self, policy: RASPPolicy | None = None) -> None:
        self.policy = policy or RASPPolicy()
        token = resolve_observer_token(self.policy.observer_token)
        self.policy.observer_token = token
        self.policy.observer_base_path = build_observer_base(
            self.policy.observer_route_prefix,
            token,
        )
        self._printed_observer_frameworks: set[str] = set()
        self.tracer = RequestTracer(
            capture_trace_calls=self.policy.capture_trace_calls,
            max_trace_events=self.policy.max_trace_events_per_request,
        )
        self.hooks = HookManager(policy=self.policy, tracer=self.tracer)

    def _print_observer(self, framework: str) -> None:
        if not self.policy.observer_enabled:
            return
        if framework in self._printed_observer_frameworks:
            return
        base_path = self.policy.observer_base_path
        if not base_path:
            return
        if not re.match(r"^/[a-zA-Z0-9_\-]+_[a-z]{8}$", base_path):
            return
        print_observer_routes(framework=framework, base_path=base_path)
        self._printed_observer_frameworks.add(framework)

    def install(self) -> "RASP":
        self.hooks.install()
        set_active_tracer(self.tracer)
        set_active_runtime(self.hooks.runtime)
        set_active_store(self.hooks.store)
        return self

    def patch_flask(self, app: Any) -> "RASP":
        self.install()
        patch_flask_app(app, self.tracer, self.hooks.runtime)
        if self.policy.observer_enabled and self.policy.observer_base_path:
            register_flask_observer(
                app, self.hooks.store, self.policy.observer_base_path
            )
            self._print_observer("flask")
        return self

    def patch_fastapi(self, app: Any) -> "RASP":
        self.install()
        patch_fastapi_app(app, self.tracer, self.hooks.runtime)
        if self.policy.observer_enabled and self.policy.observer_base_path:
            register_fastapi_observer(
                app,
                self.hooks.store,
                self.policy.observer_base_path,
            )
            self._print_observer("fastapi")
        if self.policy.console_enabled:
            try:
                from .console_api import register_console_api
                from .console_views import register_console_views

                register_console_api(app, self.hooks.store)
                register_console_views(
                    app,
                    self.hooks.store,
                    auto_refresh_seconds=self.policy.auto_refresh_seconds,
                )
            except ImportError:
                pass
        return self

    def django_middleware(self):
        self.install()
        if self.policy.observer_enabled and self.policy.observer_base_path:
            self._print_observer("django")
        return django_middleware_factory(self.tracer, self.hooks.runtime)


def install(policy: RASPPolicy | None = None) -> RASP:
    return RASP(policy=policy).install()
