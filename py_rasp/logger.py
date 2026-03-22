from __future__ import annotations
import json
import os
import threading
import time
from typing import Any, Callable
from .context import RequestScope
_ORIGINAL_OS_OPEN = os.open
_ORIGINAL_OS_WRITE = os.write
_ORIGINAL_OS_CLOSE = os.close

class BlockEventLogger:

    def __init__(self, log_file_path: str, open_fn: Callable[..., Any]) -> None:
        self.log_file_path = os.path.abspath(log_file_path)
        self._lock = threading.Lock()

    def log(self, scope: RequestScope | None, action: str, payload: dict[str, Any]) -> None:
        if scope is None:
            return
        event = {'ts': time.time(), 'action': action, 'framework': scope.framework, 'method': scope.method, 'path': scope.path, 'thread_id': scope.thread_id, 'metadata': scope.metadata, 'payload': payload}
        directory = os.path.dirname(self.log_file_path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        line = (json.dumps(event, ensure_ascii=False) + '\n').encode('utf-8')
        with self._lock:
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            fd = _ORIGINAL_OS_OPEN(self.log_file_path, flags, 420)
            try:
                _ORIGINAL_OS_WRITE(fd, line)
            finally:
                _ORIGINAL_OS_CLOSE(fd)
