from __future__ import annotations
from typing import Any
from .frameworks import django_middleware_factory, patch_fastapi_app, patch_flask_app
from .hooks import HookManager
from .policy import RASPPolicy
from .state import set_active_tracer
from .tracer import RequestTracer

class RASP:

    def __init__(self, policy: RASPPolicy | None=None) -> None:
        self.policy = policy or RASPPolicy()
        self.tracer = RequestTracer()
        self.hooks = HookManager(policy=self.policy, tracer=self.tracer)

    def install(self) -> 'RASP':
        self.hooks.install()
        set_active_tracer(self.tracer)
        return self

    def patch_flask(self, app: Any) -> 'RASP':
        self.install()
        patch_flask_app(app, self.tracer)
        return self

    def patch_fastapi(self, app: Any) -> 'RASP':
        self.install()
        patch_fastapi_app(app, self.tracer)
        return self

    def django_middleware(self):
        self.install()
        return django_middleware_factory(self.tracer)

def install(policy: RASPPolicy | None=None) -> RASP:
    return RASP(policy=policy).install()
