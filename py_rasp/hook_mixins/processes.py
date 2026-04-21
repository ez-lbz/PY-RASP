from __future__ import annotations

import os
import subprocess
from functools import wraps
from typing import Any, Callable

from ..hook_runtime import EXEC_FUNCTIONS, SPAWN_FUNCTIONS, stringify_command
from ..mock import MockPopen, mock_completed_process, mock_open


class ProcessHookMixin:
    def _patch_spawn_functions(self) -> None:
        for name in SPAWN_FUNCTIONS:
            if hasattr(os, name):
                self._patch(os, name, self._wrap_os_spawn(name, getattr(os, name)))

    def _patch_exec_functions(self) -> None:
        for name in EXEC_FUNCTIONS:
            if hasattr(os, name):
                self._patch(os, name, self._wrap_os_exec(name, getattr(os, name)))

    def _patch_low_level_process_sinks(self) -> None:
        try:
            import _winapi

            self._patch(
                _winapi,
                "CreateProcess",
                self._wrap_winapi_create_process(_winapi.CreateProcess),
            )
        except ImportError:
            pass
        try:
            import _posixsubprocess

            self._patch(
                _posixsubprocess,
                "fork_exec",
                self._wrap_fork_exec(_posixsubprocess.fork_exec),
            )
        except ImportError:
            pass

    def _wrap_os_system(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(command: Any):
            command_text = stringify_command(command)
            payload = {
                "api": "os.system",
                "command": command_text,
                "target": command_text,
            }
            self.runtime.record_hook("hook.command", payload, severity="high")
            if self.runtime.should_block_command(command_text):
                self.runtime.record_block("block.command", payload)
                return 0
            return original(command)

        return wrapper

    def _wrap_os_popen(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(command: Any, mode: str = "r", buffering: int = -1):
            command_text = stringify_command(command)
            payload = {
                "api": "os.popen",
                "command": command_text,
                "mode": mode,
                "target": command_text,
            }
            self.runtime.record_hook("hook.command", payload, severity="high")
            if self.runtime.should_block_command(command_text):
                self.runtime.record_block("block.command", payload)
                return mock_open(mode)
            return original(command, mode=mode, buffering=buffering)

        return wrapper

    def _wrap_os_spawn(
        self, api_name: str, original: Callable[..., Any]
    ) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(*pargs: Any, **kwargs: Any):
            args = kwargs.get(
                "args",
                pargs[2] if len(pargs) > 2 else pargs[1] if len(pargs) > 1 else "",
            )
            command_text = stringify_command(args)
            payload = {
                "api": f"os.{api_name}",
                "command": command_text,
                "target": command_text,
            }
            self.runtime.record_hook("hook.command", payload, severity="high")
            if self.runtime.should_block_command(command_text):
                self.runtime.record_block("block.command", payload)
                return 0
            return original(*pargs, **kwargs)

        return wrapper

    def _wrap_os_exec(
        self, api_name: str, original: Callable[..., Any]
    ) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(*pargs: Any, **kwargs: Any):
            args = kwargs.get(
                "args", pargs[1] if len(pargs) > 1 else pargs[0] if pargs else ""
            )
            command_text = stringify_command(args)
            payload = {
                "api": f"os.{api_name}",
                "command": command_text,
                "target": command_text,
            }
            self.runtime.record_hook("hook.command", payload, severity="high")
            if self.runtime.should_block_command(command_text):
                self.runtime.record_block("block.command", payload)
                return 0
            return original(*pargs, **kwargs)

        return wrapper

    def _make_popen_class(
        self, original: type[subprocess.Popen]
    ) -> type[subprocess.Popen]:
        manager = self

        class PatchedPopen(original):
            def __init__(self, args: Any, *pargs: Any, **kwargs: Any) -> None:
                command_text = stringify_command(args)
                payload = {
                    "api": "subprocess.Popen",
                    "command": command_text,
                    "target": command_text,
                }
                manager.runtime.record_hook("hook.command", payload, severity="high")
                if manager.runtime.should_block_command(command_text):
                    manager.runtime.record_block("block.command", payload)
                    self._py_rasp_mock = MockPopen(args, *pargs, **kwargs)
                    self.args = args
                    self.kwargs = kwargs
                    self.returncode = 0
                    self.pid = 0
                    self.stdin = None
                    self.stdout = None
                    self.stderr = None
                    self.universal_newlines = bool(kwargs.get("universal_newlines"))
                    if "text" in kwargs:
                        self.text_mode = bool(kwargs.get("text"))
                    return
                self._py_rasp_mock = None
                super().__init__(args, *pargs, **kwargs)

            def communicate(
                self, input: bytes | str | None = None, timeout: float | None = None
            ):
                if self._py_rasp_mock is not None:
                    return self._py_rasp_mock.communicate(input=input, timeout=timeout)
                return super().communicate(input=input, timeout=timeout)

            def wait(self, timeout: float | None = None) -> int:
                if self._py_rasp_mock is not None:
                    return self._py_rasp_mock.wait(timeout=timeout)
                return super().wait(timeout=timeout)

            def poll(self) -> int | None:
                if self._py_rasp_mock is not None:
                    return self._py_rasp_mock.poll()
                return super().poll()

            def kill(self) -> None:
                if self._py_rasp_mock is not None:
                    self._py_rasp_mock.kill()
                    self.returncode = self._py_rasp_mock.returncode
                    return
                super().kill()

            def terminate(self) -> None:
                if self._py_rasp_mock is not None:
                    self._py_rasp_mock.terminate()
                    self.returncode = self._py_rasp_mock.returncode
                    return
                super().terminate()

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb) -> None:
                if self._py_rasp_mock is not None:
                    return None
                return super().__exit__(exc_type, exc, tb)

        PatchedPopen.__name__ = original.__name__
        PatchedPopen.__qualname__ = original.__qualname__
        PatchedPopen.__module__ = original.__module__
        return PatchedPopen

    def _wrap_run(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(*pargs: Any, **kwargs: Any):
            args = kwargs.get("args", pargs[0] if pargs else "")
            command_text = stringify_command(args)
            payload = {
                "api": "subprocess.run",
                "command": command_text,
                "target": command_text,
            }
            self.runtime.record_hook("hook.command", payload, severity="high")
            if self.runtime.should_block_command(command_text):
                self.runtime.record_block("block.command", payload)
                text_mode = bool(kwargs.get("text") or kwargs.get("universal_newlines"))
                return mock_completed_process(args, text_mode=text_mode)
            return original(*pargs, **kwargs)

        return wrapper

    def _wrap_call(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(*pargs: Any, **kwargs: Any):
            args = kwargs.get("args", pargs[0] if pargs else "")
            command_text = stringify_command(args)
            payload = {
                "api": "subprocess.call",
                "command": command_text,
                "target": command_text,
            }
            self.runtime.record_hook("hook.command", payload, severity="high")
            if self.runtime.should_block_command(command_text):
                self.runtime.record_block("block.command", payload)
                return 0
            return original(*pargs, **kwargs)

        return wrapper

    def _wrap_check_call(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(*pargs: Any, **kwargs: Any):
            args = kwargs.get("args", pargs[0] if pargs else "")
            command_text = stringify_command(args)
            payload = {
                "api": "subprocess.check_call",
                "command": command_text,
                "target": command_text,
            }
            self.runtime.record_hook("hook.command", payload, severity="high")
            if self.runtime.should_block_command(command_text):
                self.runtime.record_block("block.command", payload)
                return 0
            return original(*pargs, **kwargs)

        return wrapper

    def _wrap_check_output(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(*pargs: Any, **kwargs: Any):
            args = kwargs.get("args", pargs[0] if pargs else "")
            command_text = stringify_command(args)
            payload = {
                "api": "subprocess.check_output",
                "command": command_text,
                "target": command_text,
            }
            self.runtime.record_hook("hook.command", payload, severity="high")
            if self.runtime.should_block_command(command_text):
                self.runtime.record_block("block.command", payload)
                if kwargs.get("text") or kwargs.get("universal_newlines"):
                    return ""
                return b""
            return original(*pargs, **kwargs)

        return wrapper

    def _wrap_getoutput(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(cmd: Any, *pargs: Any, **kwargs: Any):
            command_text = stringify_command(cmd)
            payload = {
                "api": "subprocess.getoutput",
                "command": command_text,
                "target": command_text,
            }
            self.runtime.record_hook("hook.command", payload, severity="high")
            if self.runtime.should_block_command(command_text):
                self.runtime.record_block("block.command", payload)
                return ""
            return original(cmd, *pargs, **kwargs)

        return wrapper

    def _wrap_getstatusoutput(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(cmd: Any, *pargs: Any, **kwargs: Any):
            command_text = stringify_command(cmd)
            payload = {
                "api": "subprocess.getstatusoutput",
                "command": command_text,
                "target": command_text,
            }
            self.runtime.record_hook("hook.command", payload, severity="high")
            if self.runtime.should_block_command(command_text):
                self.runtime.record_block("block.command", payload)
                return (0, "")
            return original(cmd, *pargs, **kwargs)

        return wrapper

    def _wrap_winapi_create_process(
        self, original: Callable[..., Any]
    ) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(*pargs: Any, **kwargs: Any):
            command_text = ""
            if len(pargs) > 1:
                command_text = stringify_command(pargs[1] or pargs[0])
            payload = {
                "api": "_winapi.CreateProcess",
                "command": command_text,
                "target": command_text,
            }
            self.runtime.record_hook("hook.command", payload, severity="high")
            if self.runtime.should_block_command(command_text):
                self.runtime.record_block("block.command", payload)
                return (0, 0, 0, 0)
            return original(*pargs, **kwargs)

        return wrapper

    def _wrap_fork_exec(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(*pargs: Any, **kwargs: Any):
            args = pargs[1] if len(pargs) > 1 else ""
            command_text = stringify_command(args)
            payload = {
                "api": "_posixsubprocess.fork_exec",
                "command": command_text,
                "target": command_text,
            }
            self.runtime.record_hook("hook.command", payload, severity="high")
            if self.runtime.should_block_command(command_text):
                self.runtime.record_block("block.command", payload)
                return 0
            return original(*pargs, **kwargs)

        return wrapper
