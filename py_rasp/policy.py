from __future__ import annotations
from dataclasses import dataclass, field
import os


@dataclass(slots=True)
class RASPPolicy:
    mode: str = "observe"
    block_command: bool = True
    block_network: bool = True
    block_file_read: bool = True
    block_file_write: bool = True
    block_code_execution: bool = True
    block_archive_extract: bool = True
    block_native_load: bool = True
    block_sql_injection: bool = True
    project_root: str = field(default_factory=lambda: os.path.abspath(os.getcwd()))
    allowed_file_roots: tuple[str, ...] = field(default_factory=tuple)
    protected_sql_apis: tuple[str, ...] = field(
        default_factory=lambda: (
            "sqlite3.Connection.execute",
            "sqlite3.Cursor.execute",
            "pymysql.Cursor.execute",
            "MySQLdb.Cursor.execute",
            "psycopg2.Cursor.execute",
            "psycopg.Cursor.execute",
        )
    )
    command_allowlist: tuple[str, ...] = field(default_factory=tuple)
    network_allowlist: tuple[str, ...] = field(default_factory=tuple)
    file_allow_prefixes: tuple[str, ...] = field(default_factory=tuple)
    file_write_allow_prefixes: tuple[str, ...] = field(default_factory=tuple)
    log_trace_events: bool = True
    capture_request_headers: bool = True
    capture_request_body: bool = True
    capture_trace_calls: bool = True
    max_trace_events_per_request: int = 200
    max_body_size: int = 16384
    console_enabled: bool = True
    auto_refresh_seconds: int = 5
    observer_enabled: bool = True
    observer_route_prefix: str = "_iast"
    observer_token: str | None = None
    observer_base_path: str | None = None
    log_file_path: str = field(
        default_factory=lambda: os.path.abspath("py_rasp_mock.log")
    )
    store_path: str = field(default_factory=lambda: os.path.abspath("py_rasp_iast.db"))

    def should_block(self) -> bool:
        return self.mode == "block"

    def is_command_allowed(self, command: str) -> bool:
        return any((command.startswith(prefix) for prefix in self.command_allowlist))

    def is_network_allowed(self, target: str) -> bool:
        return any((target.startswith(prefix) for prefix in self.network_allowlist))

    @staticmethod
    def _normalized_path(path: str) -> str:
        return os.path.normcase(os.path.abspath(path))

    def _is_within_project_root(self, path: str) -> bool:
        normalized_root = self._normalized_path(self.project_root)
        normalized_path = self._normalized_path(path)
        try:
            return (
                os.path.commonpath([normalized_root, normalized_path])
                == normalized_root
            )
        except ValueError:
            return False

    def _is_within_allowed_roots(self, path: str) -> bool:
        if not self.allowed_file_roots:
            return self._is_within_project_root(path)
        normalized_path = self._normalized_path(path)
        for root in self.allowed_file_roots:
            normalized_root = self._normalized_path(root)
            try:
                if (
                    os.path.commonpath([normalized_root, normalized_path])
                    == normalized_root
                ):
                    return True
            except ValueError:
                continue
        return False

    def is_file_allowed(self, path: str) -> bool:
        if self._is_within_allowed_roots(path):
            return True
        normalized_path = self._normalized_path(path)
        return any(
            (
                normalized_path.startswith(self._normalized_path(prefix))
                for prefix in self.file_allow_prefixes
            )
        )

    def is_file_write_allowed(self, path: str) -> bool:
        if self._is_within_allowed_roots(path):
            return True
        normalized_path = self._normalized_path(path)
        return any(
            (
                normalized_path.startswith(self._normalized_path(prefix))
                for prefix in self.file_write_allow_prefixes
            )
        )
