from __future__ import annotations
import io
import subprocess
from typing import Any

class MockPopen:

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self.args = args
        self.kwargs = kwargs
        self.returncode = 0

    def communicate(self, input: bytes | str | None=None, timeout: float | None=None):
        if self.kwargs.get('text') or self.kwargs.get('universal_newlines'):
            return ('', '')
        return (b'', b'')

    def wait(self, timeout: float | None=None) -> int:
        return self.returncode

    def poll(self) -> int:
        return self.returncode

    def kill(self) -> None:
        self.returncode = -9

    def terminate(self) -> None:
        self.returncode = -15

def mock_open(mode: str):
    if 'b' in mode:
        return io.BytesIO(b'')
    return io.StringIO('')

class MockLibrary:

    def __getattr__(self, name: str):

        def _stub(*args: Any, **kwargs: Any) -> int:
            return 0
        return _stub

class MockSocket:

    def __init__(self) -> None:
        self.closed = False

    def connect(self, address: Any) -> None:
        return None

    def connect_ex(self, address: Any) -> int:
        return 0

    def send(self, data: bytes | bytearray | memoryview, *args: Any, **kwargs: Any) -> int:
        return len(data)

    def sendall(self, data: bytes | bytearray | memoryview, *args: Any, **kwargs: Any) -> None:
        return None

    def recv(self, bufsize: int, *args: Any, **kwargs: Any) -> bytes:
        return b''

    def close(self) -> None:
        self.closed = True

    def fileno(self) -> int:
        return -1

    def shutdown(self, how: int) -> None:
        return None

class MockDBCursor:
    rowcount = 0
    lastrowid = None
    description = None

    def execute(self, *args: Any, **kwargs: Any):
        return self

    def executemany(self, *args: Any, **kwargs: Any):
        return self

    def executescript(self, *args: Any, **kwargs: Any):
        return self

    def fetchone(self):
        return None

    def fetchall(self):
        return []

    def fetchmany(self, size: int | None=None):
        return []

    def close(self) -> None:
        return None

def mock_completed_process(args: Any, text_mode: bool=False) -> subprocess.CompletedProcess[Any]:
    if text_mode:
        return subprocess.CompletedProcess(args=args, returncode=0, stdout='', stderr='')
    return subprocess.CompletedProcess(args=args, returncode=0, stdout=b'', stderr=b'')
