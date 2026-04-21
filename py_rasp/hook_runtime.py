from __future__ import annotations

import os
import time
from typing import Any

from .context import get_request_scope, is_request_thread
from .findings import finding_for_event
from .logger import BlockEventLogger
from .models import EventRecord, FindingRecord, RequestRecord
from .policy import RASPPolicy
from .store import IASTStore
from .tracer import RequestTracer

SPAWN_FUNCTIONS: tuple[str, ...] = (
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
    "posix_spawn",
    "posix_spawnp",
)
EXEC_FUNCTIONS: tuple[str, ...] = (
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
)


def stringify_command(command: Any) -> str:
    if isinstance(command, (list, tuple)):
        return " ".join((str(part) for part in command))
    return str(command)


class HookRuntime:
    def __init__(
        self,
        policy: RASPPolicy,
        tracer: RequestTracer,
        logger: BlockEventLogger,
        store: IASTStore,
    ) -> None:
        self.policy = policy
        self.tracer = tracer
        self.logger = logger
        self.store = store

    def _ensure_request_started(self) -> None:
        scope = get_request_scope()
        if scope is None:
            return
        if scope.metadata.get("__py_rasp_request_started"):
            return
        self.store.write_request_start(
            RequestRecord(
                request_id=scope.request_id,
                framework=scope.framework,
                method=scope.method,
                path=scope.path,
                route=scope.route,
                started_at=scope.started_at,
                thread_id=scope.thread_id,
                client_ip=scope.client_ip,
                query_json=scope.query_params,
                form_json=scope.form_data,
                json_body=scope.json_body,
                body_content_type=scope.body_content_type,
                raw_body_b64=scope.raw_body_b64,
                headers_json=scope.headers,
                cookies_json=scope.cookies,
                request_inputs_json=list(scope.request_inputs),
            )
        )
        scope.metadata["__py_rasp_request_started"] = True

    def start_request(self) -> None:
        self._ensure_request_started()

    def finish_request(self, status_code: int | None = None) -> None:
        scope = get_request_scope()
        if scope is None:
            return
        self._ensure_request_started()
        scope.finish(status_code=status_code)
        self.store.write_request_finish(
            request_id=scope.request_id,
            status_code=scope.status_code,
            ended_at=scope.ended_at,
            duration_ms=scope.duration_ms,
            hook_count=scope.hook_count,
            finding_count=scope.finding_count,
            blocked_count=scope.blocked_count,
        )

    def record_event(
        self,
        action: str,
        payload: dict[str, Any],
        category: str = "hook",
        severity: str = "medium",
        blocked: bool = False,
    ) -> str | None:
        scope = get_request_scope()
        if scope is None:
            return None
        self._ensure_request_started()

        event_payload = dict(payload)
        if "caller" not in event_payload:
            event_payload["caller"] = self.tracer.caller_summary()

        event = EventRecord(
            request_id=scope.request_id,
            ts=time.time(),
            category=category,
            action=action,
            severity=severity,
            api=str(event_payload.get("api") or ""),
            target=str(
                event_payload.get("target")
                or event_payload.get("command")
                or event_payload.get("path")
                or event_payload.get("library")
                or ""
            ),
            payload_json=event_payload,
            caller_json=list(event_payload.get("caller") or []),
            blocked=blocked,
        )
        event_id = self.store.write_event(event)
        scope.add_event(
            action=action,
            payload=event_payload,
            category=category,
            severity=severity,
            blocked=blocked,
            event_id=event_id,
            ts=event.ts,
        )

        sql_candidate = False
        if action == "hook.sql":
            sql_candidate = self.is_sql_injection_candidate(
                api=str(event_payload.get("api") or ""),
                query=str(event_payload.get("query") or ""),
                params=event_payload.get("params"),
            )
        finding = finding_for_event(
            action=action,
            payload=event_payload,
            blocked=blocked,
            sql_candidate=sql_candidate,
        )
        if finding is not None:
            self.record_finding(event_id=event_id, finding=finding)
        return event_id

    def record_hook(
        self, action: str, payload: dict[str, Any], severity: str = "medium"
    ) -> str | None:
        return self.record_event(
            action=action,
            payload=payload,
            category="hook",
            severity=severity,
            blocked=False,
        )

    def record_block(
        self, action: str, payload: dict[str, Any], severity: str = "high"
    ) -> str | None:
        event_id = self.record_event(
            action=action,
            payload=payload,
            category="block",
            severity=severity,
            blocked=True,
        )
        scope = get_request_scope()
        if scope is not None:
            self.logger.log(scope, action, payload)
        return event_id

    def record_finding(self, event_id: str, finding: dict[str, Any]) -> str | None:
        scope = get_request_scope()
        if scope is None:
            return None

        record = FindingRecord(
            request_id=scope.request_id,
            event_id=event_id,
            rule_id=str(finding.get("rule_id") or "IAST-GENERIC-001"),
            title=str(finding.get("title") or "IAST finding"),
            category=str(finding.get("category") or "generic"),
            severity=str(finding.get("severity") or "medium"),
            confidence=str(finding.get("confidence") or "low"),
            status=str(finding.get("status") or "new"),
            evidence_json=dict(finding.get("evidence") or {}),
        )
        finding_id = self.store.write_finding(record)
        scope.add_finding(
            {
                "finding_id": finding_id,
                "event_id": event_id,
                "rule_id": record.rule_id,
                "title": record.title,
                "category": record.category,
                "severity": record.severity,
                "confidence": record.confidence,
                "status": record.status,
                "evidence": record.evidence_json,
            }
        )
        return finding_id

    def should_block_command(self, command: str) -> bool:
        return (
            self.policy.should_block()
            and self.policy.block_command
            and is_request_thread()
            and (not self.policy.is_command_allowed(command))
        )

    def should_block_network(self, target: str) -> bool:
        return (
            self.policy.should_block()
            and self.policy.block_network
            and is_request_thread()
            and (not self.policy.is_network_allowed(target))
        )

    def should_block_file_read(self, path: str, mode: str) -> bool:
        is_read_mode = (
            any((flag in mode for flag in ("r", "+")))
            and "w" not in mode
            and ("a" not in mode)
        )
        return (
            self.policy.should_block()
            and self.policy.block_file_read
            and is_request_thread()
            and is_read_mode
            and (not self.policy.is_file_allowed(path))
        )

    def should_block_file_write(self, path: str, mode: str) -> bool:
        is_write_mode = any((flag in mode for flag in ("w", "a", "+", "x")))
        return (
            self.policy.should_block()
            and self.policy.block_file_write
            and is_request_thread()
            and is_write_mode
            and (not self.policy.is_file_write_allowed(path))
        )

    def should_block_code_execution(self) -> bool:
        return (
            self.policy.should_block()
            and self.policy.block_code_execution
            and is_request_thread()
        )

    def should_block_native_load(self) -> bool:
        return (
            self.policy.should_block()
            and self.policy.block_native_load
            and is_request_thread()
        )

    def should_block_archive_extract(self) -> bool:
        return (
            self.policy.should_block()
            and self.policy.block_archive_extract
            and is_request_thread()
        )

    def is_sql_injection_candidate(
        self, api: str, query: str, params: Any = None
    ) -> bool:
        if not is_request_thread():
            return False
        if api not in self.policy.protected_sql_apis:
            return False
        query_text = (query or "").strip()
        if not query_text:
            return False
        has_placeholders = "?" in query_text or "%s" in query_text or ":" in query_text
        has_params = params is not None and params != () and (params != {})
        if has_placeholders and has_params:
            return False
        scope = get_request_scope()
        if scope is None or not scope.request_inputs:
            return False
        lowered_query = query_text.lower()
        for value in scope.request_inputs:
            normalized = str(value).strip()
            if len(normalized) < 3:
                continue
            if normalized.lower() in lowered_query:
                return True
        return False

    def should_block_sql(self, api: str, query: str, params: Any = None) -> bool:
        return (
            self.policy.should_block()
            and self.policy.block_sql_injection
            and self.is_sql_injection_candidate(api=api, query=query, params=params)
        )

    @staticmethod
    def is_read_only_os_open(flags: int) -> bool:
        write_flags = 0
        for name in ("O_WRONLY", "O_RDWR", "O_APPEND", "O_CREAT", "O_TRUNC"):
            write_flags |= getattr(os, name, 0)
        return flags & write_flags == 0

    @staticmethod
    def is_write_os_open(flags: int) -> bool:
        return not HookRuntime.is_read_only_os_open(flags)
