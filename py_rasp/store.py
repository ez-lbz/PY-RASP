from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from typing import Any

from .models import EventRecord, FindingRecord, RequestRecord


def _as_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


def _from_json(value: str | None, fallback: Any) -> Any:
    if not value:
        return fallback
    try:
        return json.loads(value)
    except Exception:
        return fallback


class IASTStore:
    @staticmethod
    def _row_value(row: Any, key: str, index: int) -> Any:
        try:
            return row[key]
        except Exception:
            return row[index]

    def __init__(self, db_path: str) -> None:
        self.db_path = os.path.abspath(db_path)
        directory = os.path.dirname(self.db_path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._initialize()

    def _initialize(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS requests (
                    request_id TEXT PRIMARY KEY,
                    framework TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    route TEXT,
                    status_code INTEGER,
                    started_at REAL NOT NULL,
                    ended_at REAL,
                    duration_ms REAL,
                    thread_id INTEGER NOT NULL,
                    client_ip TEXT,
                    query_json TEXT,
                    form_json TEXT,
                    json_body TEXT,
                    body_content_type TEXT,
                    raw_body_b64 TEXT,
                    headers_json TEXT,
                    cookies_json TEXT,
                    request_inputs_json TEXT,
                    hook_count INTEGER DEFAULT 0,
                    finding_count INTEGER DEFAULT 0,
                    blocked_count INTEGER DEFAULT 0,
                    has_hook_hits INTEGER DEFAULT 0,
                    has_findings INTEGER DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    ts REAL NOT NULL,
                    category TEXT NOT NULL,
                    action TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    api TEXT,
                    target TEXT,
                    payload_json TEXT,
                    caller_json TEXT,
                    blocked INTEGER DEFAULT 0,
                    FOREIGN KEY(request_id) REFERENCES requests(request_id)
                );

                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    status TEXT NOT NULL,
                    evidence_json TEXT,
                    created_at REAL NOT NULL,
                    FOREIGN KEY(request_id) REFERENCES requests(request_id),
                    FOREIGN KEY(event_id) REFERENCES events(event_id)
                );

                CREATE INDEX IF NOT EXISTS idx_requests_started_at ON requests(started_at DESC);
                CREATE INDEX IF NOT EXISTS idx_requests_path ON requests(path);
                CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_events_action ON events(action);
                CREATE INDEX IF NOT EXISTS idx_findings_created_at ON findings(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_findings_category ON findings(category);
                """
            )
            request_columns = {
                row[1]
                for row in self._conn.execute("PRAGMA table_info(requests)").fetchall()
            }
            if "body_content_type" not in request_columns:
                self._conn.execute(
                    "ALTER TABLE requests ADD COLUMN body_content_type TEXT"
                )
            if "raw_body_b64" not in request_columns:
                self._conn.execute("ALTER TABLE requests ADD COLUMN raw_body_b64 TEXT")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def clear_all(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM findings")
            self._conn.execute("DELETE FROM events")
            self._conn.execute("DELETE FROM requests")
            self._conn.commit()

    def write_request_start(self, record: RequestRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO requests (
                    request_id, framework, method, path, route, status_code,
                    started_at, ended_at, duration_ms, thread_id, client_ip,
                    query_json, form_json, json_body, body_content_type, raw_body_b64,
                    headers_json, cookies_json,
                    request_inputs_json, hook_count, finding_count, blocked_count,
                    has_hook_hits, has_findings
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(request_id) DO UPDATE SET
                    framework=excluded.framework,
                    method=excluded.method,
                    path=excluded.path,
                    route=excluded.route,
                    status_code=excluded.status_code,
                    started_at=excluded.started_at,
                    ended_at=excluded.ended_at,
                    duration_ms=excluded.duration_ms,
                    thread_id=excluded.thread_id,
                    client_ip=excluded.client_ip,
                    query_json=excluded.query_json,
                    form_json=excluded.form_json,
                    json_body=excluded.json_body,
                    body_content_type=excluded.body_content_type,
                    raw_body_b64=excluded.raw_body_b64,
                    headers_json=excluded.headers_json,
                    cookies_json=excluded.cookies_json,
                    request_inputs_json=excluded.request_inputs_json
                """,
                (
                    record.request_id,
                    record.framework,
                    record.method,
                    record.path,
                    record.route,
                    record.status_code,
                    record.started_at,
                    record.ended_at,
                    record.duration_ms,
                    record.thread_id,
                    record.client_ip,
                    _as_json(record.query_json),
                    _as_json(record.form_json),
                    _as_json(record.json_body),
                    record.body_content_type,
                    record.raw_body_b64,
                    _as_json(record.headers_json),
                    _as_json(record.cookies_json),
                    _as_json(record.request_inputs_json),
                    record.hook_count,
                    record.finding_count,
                    record.blocked_count,
                    int(record.hook_count > 0),
                    int(record.finding_count > 0),
                ),
            )
            self._conn.commit()

    def write_request_finish(
        self,
        request_id: str,
        status_code: int | None,
        ended_at: float | None,
        duration_ms: float | None,
        hook_count: int,
        finding_count: int,
        blocked_count: int,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE requests
                SET status_code = ?,
                    ended_at = ?,
                    duration_ms = ?,
                    hook_count = ?,
                    finding_count = ?,
                    blocked_count = ?,
                    has_hook_hits = ?,
                    has_findings = ?
                WHERE request_id = ?
                """,
                (
                    status_code,
                    ended_at,
                    duration_ms,
                    hook_count,
                    finding_count,
                    blocked_count,
                    int(hook_count > 0),
                    int(finding_count > 0),
                    request_id,
                ),
            )
            self._conn.commit()

    def write_event(self, record: EventRecord) -> str:
        event_id = uuid.uuid4().hex
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO events (
                    event_id, request_id, ts, category, action, severity,
                    api, target, payload_json, caller_json, blocked
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    record.request_id,
                    record.ts,
                    record.category,
                    record.action,
                    record.severity,
                    record.api,
                    record.target,
                    _as_json(record.payload_json),
                    _as_json(record.caller_json),
                    int(record.blocked),
                ),
            )
            self._conn.commit()
        return event_id

    def write_finding(self, record: FindingRecord) -> str:
        finding_id = uuid.uuid4().hex
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO findings (
                    finding_id, request_id, event_id, rule_id, title, category,
                    severity, confidence, status, evidence_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding_id,
                    record.request_id,
                    record.event_id,
                    record.rule_id,
                    record.title,
                    record.category,
                    record.severity,
                    record.confidence,
                    record.status,
                    _as_json(record.evidence_json),
                    time.time(),
                ),
            )
            self._conn.commit()
        return finding_id

    def list_requests(
        self,
        page: int = 1,
        page_size: int = 20,
        method: str | None = None,
        path: str | None = None,
        framework: str | None = None,
        has_hooks: bool | None = None,
        has_findings: bool | None = None,
        status_code: int | None = None,
        q: str | None = None,
    ) -> dict[str, Any]:
        where: list[str] = []
        params: list[Any] = []

        if method:
            where.append("method = ?")
            params.append(method.upper())
        if path:
            where.append("path LIKE ?")
            params.append(f"%{path}%")
        if framework:
            where.append("framework = ?")
            params.append(framework)
        if has_hooks is not None:
            where.append("has_hook_hits = ?")
            params.append(1 if has_hooks else 0)
        if has_findings is not None:
            where.append("has_findings = ?")
            params.append(1 if has_findings else 0)
        if status_code is not None:
            where.append("status_code = ?")
            params.append(status_code)
        if q:
            where.append("(path LIKE ? OR request_id LIKE ?)")
            params.extend((f"%{q}%", f"%{q}%"))

        clause = "" if not where else ("WHERE " + " AND ".join(where))
        offset = max(0, (page - 1) * page_size)

        with self._lock:
            total = self._conn.execute(
                f"SELECT COUNT(*) FROM requests {clause}", params
            ).fetchone()[0]
            rows = self._conn.execute(
                f"""
                SELECT * FROM requests
                {clause}
                ORDER BY started_at DESC
                LIMIT ? OFFSET ?
                """,
                (*params, page_size, offset),
            ).fetchall()

        return {
            "page": page,
            "page_size": page_size,
            "total": total,
            "items": [self._request_row_to_dict(row) for row in rows],
        }

    def get_request_detail(self, request_id: str) -> dict[str, Any] | None:
        with self._lock:
            request_row = self._conn.execute(
                "SELECT * FROM requests WHERE request_id = ?", (request_id,)
            ).fetchone()
            if request_row is None:
                return None
            event_rows = self._conn.execute(
                "SELECT * FROM events WHERE request_id = ? ORDER BY ts ASC",
                (request_id,),
            ).fetchall()
            finding_rows = self._conn.execute(
                "SELECT * FROM findings WHERE request_id = ? ORDER BY created_at DESC",
                (request_id,),
            ).fetchall()

        return {
            "request": self._request_row_to_dict(request_row),
            "events": [self._event_row_to_dict(row) for row in event_rows],
            "findings": [self._finding_row_to_dict(row) for row in finding_rows],
            "trace": [
                self._event_row_to_dict(row)
                for row in event_rows
                if str(self._row_value(row, "action", 4)).startswith("trace.")
            ],
        }

    def get_event_by_id(self, event_id: str) -> dict[str, Any] | None:
        with self._lock:
            event_row = self._conn.execute(
                "SELECT * FROM events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            if event_row is None:
                return None
        return self._event_row_to_dict(event_row)

    def list_events(
        self,
        page: int = 1,
        page_size: int = 50,
        action: str | None = None,
        api: str | None = None,
        severity: str | None = None,
        blocked: bool | None = None,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        where: list[str] = []
        params: list[Any] = []

        if action:
            where.append("action = ?")
            params.append(action)
        if api:
            where.append("api LIKE ?")
            params.append(f"%{api}%")
        if severity:
            where.append("severity = ?")
            params.append(severity)
        if blocked is not None:
            where.append("blocked = ?")
            params.append(1 if blocked else 0)
        if request_id:
            where.append("request_id = ?")
            params.append(request_id)

        clause = "" if not where else ("WHERE " + " AND ".join(where))
        offset = max(0, (page - 1) * page_size)

        with self._lock:
            total = self._conn.execute(
                f"SELECT COUNT(*) FROM events {clause}", params
            ).fetchone()[0]
            rows = self._conn.execute(
                f"""
                SELECT * FROM events
                {clause}
                ORDER BY ts DESC
                LIMIT ? OFFSET ?
                """,
                (*params, page_size, offset),
            ).fetchall()

        return {
            "page": page,
            "page_size": page_size,
            "total": total,
            "items": [self._event_row_to_dict(row) for row in rows],
        }

    def list_findings(
        self,
        page: int = 1,
        page_size: int = 50,
        category: str | None = None,
        severity: str | None = None,
        confidence: str | None = None,
        status: str | None = None,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        where: list[str] = []
        params: list[Any] = []

        if category:
            where.append("category = ?")
            params.append(category)
        if severity:
            where.append("severity = ?")
            params.append(severity)
        if confidence:
            where.append("confidence = ?")
            params.append(confidence)
        if status:
            where.append("status = ?")
            params.append(status)
        if request_id:
            where.append("request_id = ?")
            params.append(request_id)

        clause = "" if not where else ("WHERE " + " AND ".join(where))
        offset = max(0, (page - 1) * page_size)

        with self._lock:
            total = self._conn.execute(
                f"SELECT COUNT(*) FROM findings {clause}", params
            ).fetchone()[0]
            rows = self._conn.execute(
                f"""
                SELECT * FROM findings
                {clause}
                ORDER BY created_at DESC
                LIMIT ? OFFSET ?
                """,
                (*params, page_size, offset),
            ).fetchall()

        return {
            "page": page,
            "page_size": page_size,
            "total": total,
            "items": [self._finding_row_to_dict(row) for row in rows],
        }

    def dashboard_summary(self) -> dict[str, Any]:
        with self._lock:
            total_requests = self._conn.execute(
                "SELECT COUNT(*) FROM requests"
            ).fetchone()[0]
            hook_requests = self._conn.execute(
                "SELECT COUNT(*) FROM requests WHERE has_hook_hits = 1"
            ).fetchone()[0]
            finding_requests = self._conn.execute(
                "SELECT COUNT(*) FROM requests WHERE has_findings = 1"
            ).fetchone()[0]
            blocked_requests = self._conn.execute(
                "SELECT COUNT(*) FROM requests WHERE blocked_count > 0"
            ).fetchone()[0]

            top_actions_rows = self._conn.execute(
                """
                SELECT action, COUNT(*) AS total
                FROM events
                GROUP BY action
                ORDER BY total DESC
                LIMIT 8
                """
            ).fetchall()
            top_paths_rows = self._conn.execute(
                """
                SELECT path, COUNT(*) AS total
                FROM requests
                GROUP BY path
                ORDER BY total DESC
                LIMIT 8
                """
            ).fetchall()
            top_categories_rows = self._conn.execute(
                """
                SELECT category, COUNT(*) AS total
                FROM findings
                GROUP BY category
                ORDER BY total DESC
                LIMIT 8
                """
            ).fetchall()

        return {
            "total_requests": total_requests,
            "hook_requests": hook_requests,
            "finding_requests": finding_requests,
            "blocked_requests": blocked_requests,
            "top_actions": [
                {
                    "action": self._row_value(row, "action", 0),
                    "total": self._row_value(row, "total", 1),
                }
                for row in top_actions_rows
            ],
            "top_paths": [
                {
                    "path": self._row_value(row, "path", 0),
                    "total": self._row_value(row, "total", 1),
                }
                for row in top_paths_rows
            ],
            "top_categories": [
                {
                    "category": self._row_value(row, "category", 0),
                    "total": self._row_value(row, "total", 1),
                }
                for row in top_categories_rows
            ],
        }

    def dashboard_timeline(self, minutes: int = 60) -> dict[str, Any]:
        now = time.time()
        since = now - (minutes * 60)
        with self._lock:
            request_rows = self._conn.execute(
                """
                SELECT CAST(started_at / 60 AS INTEGER) * 60 AS bucket, COUNT(*) AS total
                FROM requests
                WHERE started_at >= ?
                GROUP BY bucket
                ORDER BY bucket ASC
                """,
                (since,),
            ).fetchall()
            finding_rows = self._conn.execute(
                """
                SELECT CAST(created_at / 60 AS INTEGER) * 60 AS bucket, COUNT(*) AS total
                FROM findings
                WHERE created_at >= ?
                GROUP BY bucket
                ORDER BY bucket ASC
                """,
                (since,),
            ).fetchall()

        return {
            "from": since,
            "to": now,
            "request_series": [
                {
                    "ts": self._row_value(row, "bucket", 0),
                    "total": self._row_value(row, "total", 1),
                }
                for row in request_rows
            ],
            "finding_series": [
                {
                    "ts": self._row_value(row, "bucket", 0),
                    "total": self._row_value(row, "total", 1),
                }
                for row in finding_rows
            ],
        }

    def _request_row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "request_id": self._row_value(row, "request_id", 0),
            "framework": self._row_value(row, "framework", 1),
            "method": self._row_value(row, "method", 2),
            "path": self._row_value(row, "path", 3),
            "route": self._row_value(row, "route", 4),
            "status_code": self._row_value(row, "status_code", 5),
            "started_at": self._row_value(row, "started_at", 6),
            "ended_at": self._row_value(row, "ended_at", 7),
            "duration_ms": self._row_value(row, "duration_ms", 8),
            "thread_id": self._row_value(row, "thread_id", 9),
            "client_ip": self._row_value(row, "client_ip", 10),
            "query_json": _from_json(self._row_value(row, "query_json", 11), {}),
            "form_json": _from_json(self._row_value(row, "form_json", 12), {}),
            "json_body": _from_json(self._row_value(row, "json_body", 13), None),
            "body_content_type": self._row_value(row, "body_content_type", 14),
            "raw_body_b64": self._row_value(row, "raw_body_b64", 15),
            "headers_json": _from_json(self._row_value(row, "headers_json", 16), {}),
            "cookies_json": _from_json(self._row_value(row, "cookies_json", 17), {}),
            "request_inputs_json": _from_json(
                self._row_value(row, "request_inputs_json", 18),
                [],
            ),
            "hook_count": self._row_value(row, "hook_count", 19),
            "finding_count": self._row_value(row, "finding_count", 20),
            "blocked_count": self._row_value(row, "blocked_count", 21),
            "has_hook_hits": bool(self._row_value(row, "has_hook_hits", 22)),
            "has_findings": bool(self._row_value(row, "has_findings", 23)),
        }

    @staticmethod
    def _event_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        def _value(item: Any, key: str, index: int) -> Any:
            try:
                return item[key]
            except Exception:
                return item[index]

        return {
            "event_id": _value(row, "event_id", 0),
            "request_id": _value(row, "request_id", 1),
            "ts": _value(row, "ts", 2),
            "category": _value(row, "category", 3),
            "action": _value(row, "action", 4),
            "severity": _value(row, "severity", 5),
            "api": _value(row, "api", 6),
            "target": _value(row, "target", 7),
            "payload_json": _from_json(_value(row, "payload_json", 8), {}),
            "caller_json": _from_json(_value(row, "caller_json", 9), []),
            "blocked": bool(_value(row, "blocked", 10)),
        }

    @staticmethod
    def _finding_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        def _value(item: Any, key: str, index: int) -> Any:
            try:
                return item[key]
            except Exception:
                return item[index]

        return {
            "finding_id": _value(row, "finding_id", 0),
            "request_id": _value(row, "request_id", 1),
            "event_id": _value(row, "event_id", 2),
            "rule_id": _value(row, "rule_id", 3),
            "title": _value(row, "title", 4),
            "category": _value(row, "category", 5),
            "severity": _value(row, "severity", 6),
            "confidence": _value(row, "confidence", 7),
            "status": _value(row, "status", 8),
            "evidence_json": _from_json(_value(row, "evidence_json", 9), {}),
            "created_at": _value(row, "created_at", 10),
        }
