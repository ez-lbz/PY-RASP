from __future__ import annotations
import inspect
import threading
from types import FrameType
from typing import Any
from .context import get_request_scope

class RequestTracer:

    def __init__(self) -> None:
        self._enabled_threads: set[int] = set()
        self._lock = threading.Lock()

    def enable_for_current_thread(self) -> None:
        ident = threading.get_ident()
        with self._lock:
            self._enabled_threads.add(ident)

    def disable_for_current_thread(self) -> None:
        ident = threading.get_ident()
        with self._lock:
            self._enabled_threads.discard(ident)

    def is_enabled(self) -> bool:
        ident = threading.get_ident()
        with self._lock:
            return ident in self._enabled_threads

    def trace(self, frame: FrameType, event: str, arg: Any):
        if event != 'call' or not self.is_enabled():
            return self.trace
        scope = get_request_scope()
        if scope is None:
            return self.trace
        code = frame.f_code
        scope.add_event('trace.call', {'module': frame.f_globals.get('__name__', ''), 'function': code.co_name, 'filename': code.co_filename, 'line': frame.f_lineno})
        return self.trace

    @staticmethod
    def caller_summary(skip: int=2, limit: int=4) -> list[str]:
        stack = inspect.stack()[skip:skip + limit]
        return [f'{info.function}@{info.filename}:{info.lineno}' for info in stack]
