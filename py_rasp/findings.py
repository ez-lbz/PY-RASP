from __future__ import annotations

from typing import Any


def finding_for_event(
    action: str, payload: dict[str, Any], blocked: bool, sql_candidate: bool = False
) -> dict[str, Any] | None:
    api = str(payload.get("api") or "")
    target = str(
        payload.get("target")
        or payload.get("command")
        or payload.get("path")
        or payload.get("library")
        or ""
    )

    if action == "hook.command":
        return {
            "rule_id": "IAST-CMD-001",
            "title": "Command execution sink reached",
            "category": "command_execution",
            "severity": "high",
            "confidence": "medium",
            "evidence": {"api": api, "target": target, "blocked": blocked},
        }

    if action == "hook.code_execution":
        return {
            "rule_id": "IAST-CODE-001",
            "title": "Dynamic code execution sink reached",
            "category": "code_execution",
            "severity": "critical",
            "confidence": "high",
            "evidence": {
                "api": api,
                "source_preview": str(
                    payload.get("source") or payload.get("expression") or ""
                )[:200],
                "blocked": blocked,
            },
        }

    if action == "hook.native_load":
        return {
            "rule_id": "IAST-NATIVE-001",
            "title": "Native library loading sink reached",
            "category": "native_load",
            "severity": "high",
            "confidence": "medium",
            "evidence": {"api": api, "library": target, "blocked": blocked},
        }

    if action == "hook.network":
        return {
            "rule_id": "IAST-NET-001",
            "title": "Outbound network sink reached",
            "category": "network_egress",
            "severity": "medium",
            "confidence": "medium",
            "evidence": {"api": api, "target": target, "blocked": blocked},
        }

    if action in ("hook.file_read", "hook.file_write"):
        risk_path = str(payload.get("path") or "")
        if risk_path:
            normalized = risk_path.replace("\\", "/").lower()
            suspicious = any(
                (
                    marker in normalized
                    for marker in (
                        "/windows/",
                        "/etc/",
                        "/proc/",
                        "/sys/",
                        "/root/",
                        "/var/lib/",
                    )
                )
            )
            if suspicious or blocked:
                return {
                    "rule_id": "IAST-FILE-001",
                    "title": "Sensitive file access sink reached",
                    "category": "file_access",
                    "severity": "medium",
                    "confidence": "low" if not blocked else "medium",
                    "evidence": {
                        "api": api,
                        "path": risk_path,
                        "mode": payload.get("mode"),
                        "blocked": blocked,
                    },
                }

    if action == "hook.archive_extract":
        return {
            "rule_id": "IAST-ARCHIVE-001",
            "title": "Archive extraction sink reached",
            "category": "archive_extract",
            "severity": "medium",
            "confidence": "medium",
            "evidence": {"api": api, "target": target, "blocked": blocked},
        }

    if action == "hook.sql" and sql_candidate:
        return {
            "rule_id": "IAST-SQLI-001",
            "title": "Potential SQL injection candidate",
            "category": "sql_injection_candidate",
            "severity": "high",
            "confidence": "medium",
            "evidence": {
                "api": api,
                "query": str(payload.get("query") or "")[:500],
                "blocked": blocked,
            },
        }

    return None
