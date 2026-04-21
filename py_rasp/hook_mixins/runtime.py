from __future__ import annotations

import socket
from functools import wraps
from typing import Any, Callable

from ..mock import MockLibrary, MockSocket


class RuntimeHookMixin:
    def _wrap_eval(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(expression: Any, *pargs: Any, **kwargs: Any):
            payload = {
                "api": "eval",
                "expression": str(expression)[:200],
                "target": "eval",
            }
            self.runtime.record_hook(
                "hook.code_execution", payload, severity="critical"
            )
            if self.runtime.should_block_code_execution():
                self.runtime.record_block(
                    "block.code_execution", payload, severity="critical"
                )
                return None
            return original(expression, *pargs, **kwargs)

        return wrapper

    def _wrap_exec(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(source: Any, *pargs: Any, **kwargs: Any):
            payload = {"api": "exec", "source": str(source)[:200], "target": "exec"}
            self.runtime.record_hook(
                "hook.code_execution", payload, severity="critical"
            )
            if self.runtime.should_block_code_execution():
                self.runtime.record_block(
                    "block.code_execution", payload, severity="critical"
                )
                return None
            return original(source, *pargs, **kwargs)

        return wrapper

    def _wrap_import(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(
            name: str,
            globals: Any = None,
            locals: Any = None,
            fromlist: Any = (),
            level: int = 0,
        ):
            return original(name, globals, locals, fromlist, level)

        return wrapper

    def _wrap_import_module(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(name: str, package: str | None = None):
            return original(name, package)

        return wrapper

    def _wrap_native_loader(
        self, api_name: str, original: Callable[..., Any]
    ) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(name: Any, *pargs: Any, **kwargs: Any):
            payload = {"api": api_name, "library": str(name), "target": str(name)}
            self.runtime.record_hook("hook.native_load", payload, severity="high")
            if self.runtime.should_block_native_load():
                self.runtime.record_block("block.native_load", payload, severity="high")
                return MockLibrary()
            return original(name, *pargs, **kwargs)

        return wrapper

    def _wrap_socket_connect(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(sock: socket.socket, address: Any):
            target = str(address)
            payload = {"api": "socket.socket.connect", "target": target}
            self.runtime.record_hook("hook.network", payload, severity="medium")
            if self.runtime.should_block_network(target):
                self.runtime.record_block("block.network", payload, severity="high")
                return None
            return original(sock, address)

        return wrapper

    def _wrap_socket_connect_ex(
        self, original: Callable[..., Any]
    ) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(sock: socket.socket, address: Any):
            target = str(address)
            payload = {"api": "socket.socket.connect_ex", "target": target}
            self.runtime.record_hook("hook.network", payload, severity="medium")
            if self.runtime.should_block_network(target):
                self.runtime.record_block("block.network", payload, severity="high")
                return 0
            return original(sock, address)

        return wrapper

    def _wrap_create_connection(
        self, original: Callable[..., Any]
    ) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(address: Any, *pargs: Any, **kwargs: Any):
            target = str(address)
            payload = {"api": "socket.create_connection", "target": target}
            self.runtime.record_hook("hook.network", payload, severity="medium")
            if self.runtime.should_block_network(target):
                self.runtime.record_block("block.network", payload, severity="high")
                return MockSocket()
            return original(address, *pargs, **kwargs)

        return wrapper
