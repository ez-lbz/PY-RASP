from __future__ import annotations

from functools import wraps
from typing import Any, Callable

from ..mock import MockDBCursor


class SQLHookMixin:
    def _wrap_dbapi_connect(
        self, db_label: str, original: Callable[..., Any]
    ) -> Callable[..., Any]:
        manager = self

        class CursorProxy:
            def __init__(self, cursor: Any) -> None:
                self._cursor = cursor

            def execute(self, query: str, parameters: Any = None):
                api = f"{db_label}.Cursor.execute"
                payload = {
                    "api": api,
                    "query": str(query)[:500],
                    "params": parameters,
                    "target": str(query)[:120],
                }
                manager.runtime.record_hook("hook.sql", payload, severity="high")
                if manager.runtime.should_block_sql(api, query, parameters):
                    manager.runtime.record_block(
                        "block.sql_injection", payload, severity="high"
                    )
                    return MockDBCursor()
                if parameters is None:
                    self._cursor.execute(query)
                else:
                    self._cursor.execute(query, parameters)
                return self

            def executemany(self, query: str, seq_of_parameters: Any):
                api = f"{db_label}.Cursor.executemany"
                payload = {
                    "api": api,
                    "query": str(query)[:500],
                    "params": seq_of_parameters,
                    "target": str(query)[:120],
                }
                manager.runtime.record_hook("hook.sql", payload, severity="high")
                if manager.runtime.should_block_sql(api, query, seq_of_parameters):
                    manager.runtime.record_block(
                        "block.sql_injection", payload, severity="high"
                    )
                    return self
                self._cursor.executemany(query, seq_of_parameters)
                return self

            def executescript(self, sql_script: str):
                if not hasattr(self._cursor, "executescript"):
                    raise AttributeError(
                        "executescript is not supported by this cursor"
                    )
                api = f"{db_label}.Cursor.executescript"
                payload = {
                    "api": api,
                    "query": str(sql_script)[:500],
                    "params": None,
                    "target": str(sql_script)[:120],
                }
                manager.runtime.record_hook("hook.sql", payload, severity="high")
                if manager.runtime.should_block_sql(api, sql_script):
                    manager.runtime.record_block(
                        "block.sql_injection", payload, severity="high"
                    )
                    return self
                self._cursor.executescript(sql_script)
                return self

            def __iter__(self):
                return iter(self._cursor)

            def __getattr__(self, name: str) -> Any:
                return getattr(self._cursor, name)

        class ConnectionProxy:
            def __init__(self, connection: Any) -> None:
                self._connection = connection

            def cursor(self, *args: Any, **kwargs: Any):
                return CursorProxy(self._connection.cursor(*args, **kwargs))

            def execute(self, query: str, parameters: Any = None):
                if not hasattr(self._connection, "execute"):
                    raise AttributeError("execute is not supported by this connection")
                api = f"{db_label}.Connection.execute"
                payload = {
                    "api": api,
                    "query": str(query)[:500],
                    "params": parameters,
                    "target": str(query)[:120],
                }
                manager.runtime.record_hook("hook.sql", payload, severity="high")
                if manager.runtime.should_block_sql(api, query, parameters):
                    manager.runtime.record_block(
                        "block.sql_injection", payload, severity="high"
                    )
                    return MockDBCursor()
                if parameters is None:
                    return CursorProxy(self._connection.execute(query))
                return CursorProxy(self._connection.execute(query, parameters))

            def executemany(self, query: str, seq_of_parameters: Any):
                if not hasattr(self._connection, "executemany"):
                    raise AttributeError(
                        "executemany is not supported by this connection"
                    )
                api = f"{db_label}.Connection.executemany"
                payload = {
                    "api": api,
                    "query": str(query)[:500],
                    "params": seq_of_parameters,
                    "target": str(query)[:120],
                }
                manager.runtime.record_hook("hook.sql", payload, severity="high")
                if manager.runtime.should_block_sql(api, query, seq_of_parameters):
                    manager.runtime.record_block(
                        "block.sql_injection", payload, severity="high"
                    )
                    return MockDBCursor()
                return CursorProxy(
                    self._connection.executemany(query, seq_of_parameters)
                )

            def executescript(self, sql_script: str):
                if not hasattr(self._connection, "executescript"):
                    raise AttributeError(
                        "executescript is not supported by this connection"
                    )
                api = f"{db_label}.Connection.executescript"
                payload = {
                    "api": api,
                    "query": str(sql_script)[:500],
                    "params": None,
                    "target": str(sql_script)[:120],
                }
                manager.runtime.record_hook("hook.sql", payload, severity="high")
                if manager.runtime.should_block_sql(api, sql_script):
                    manager.runtime.record_block(
                        "block.sql_injection", payload, severity="high"
                    )
                    return MockDBCursor()
                return CursorProxy(self._connection.executescript(sql_script))

            def __enter__(self):
                self._connection.__enter__()
                return self

            def __exit__(self, exc_type, exc, tb):
                return self._connection.__exit__(exc_type, exc, tb)

            def __getattr__(self, name: str) -> Any:
                return getattr(self._connection, name)

        @wraps(original)
        def wrapper(*pargs: Any, **kwargs: Any):
            return ConnectionProxy(original(*pargs, **kwargs))

        return wrapper
