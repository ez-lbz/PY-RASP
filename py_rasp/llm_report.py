from __future__ import annotations

import ast
import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class SinkSnippet:
    file_path: str
    function_name: str
    start_line: int
    end_line: int
    sink_line: int
    source: str


def _config_path() -> str:
    return os.path.join(os.path.dirname(__file__), "config.json")


def load_llm_config() -> dict[str, Any] | None:
    path = _config_path()
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except Exception:
        return None

    base_url = str(data.get("base_url") or "").strip()
    model = str(data.get("model") or "").strip()
    api_key = str(data.get("api_key") or data.get("key") or "").strip()
    if not base_url or not model or not api_key:
        return None
    return {
        "base_url": base_url,
        "model": model,
        "api_key": api_key,
        "temperature": float(data.get("temperature", 0.1)),
        "timeout": int(data.get("timeout", 60)),
        "max_tokens": int(data.get("max_tokens", 1800)),
    }


def _chat_completion_url(base_url: str) -> str:
    base = base_url.rstrip("/")
    if base.endswith("/chat/completions"):
        return base
    if base.endswith("/v1"):
        return base + "/chat/completions"
    return base + "/v1/chat/completions"


def _parse_caller(entry: str) -> tuple[str, str, int] | None:
    match = re.match(r"^(?P<func>[^@]+)@(?P<file>.+):(?P<line>\d+)$", str(entry))
    if not match:
        return None
    return (
        match.group("func"),
        os.path.abspath(match.group("file")),
        int(match.group("line")),
    )


def select_sink_frame(caller_json: list[str]) -> tuple[str, str, int] | None:
    for item in caller_json:
        parsed = _parse_caller(item)
        if parsed is None:
            continue
        func, file_path, line_no = parsed
        normalized = file_path.replace("\\", "/").lower()
        if "/py_rasp/" in normalized:
            continue
        if not os.path.isfile(file_path):
            continue
        return func, file_path, line_no
    return None


def extract_function_snippet(file_path: str, sink_line: int) -> SinkSnippet | None:
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as handle:
            source = handle.read()
    except OSError:
        return None

    try:
        module_ast = ast.parse(source)
    except SyntaxError:
        return None

    candidates: list[tuple[int, int, str]] = []
    for node in ast.walk(module_ast):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = int(getattr(node, "lineno", 0) or 0)
            end = int(getattr(node, "end_lineno", 0) or 0)
            if start and end and start <= sink_line <= end:
                candidates.append((start, end, str(node.name)))

    if not candidates:
        return None

    start, end, func_name = sorted(
        candidates, key=lambda item: (item[1] - item[0], item[0])
    )[0]
    lines = source.splitlines()
    block = "\n".join(lines[start - 1 : end])
    return SinkSnippet(
        file_path=file_path,
        function_name=func_name,
        start_line=start,
        end_line=end,
        sink_line=sink_line,
        source=block,
    )


def _fallback_markdown(
    event: dict[str, Any],
    request_row: dict[str, Any],
    snippet: SinkSnippet | None,
    llm_error: str | None,
) -> str:
    request_id = request_row.get("request_id") or "unknown"
    event_id = event.get("event_id") or "unknown"
    action = event.get("action") or "unknown"
    api = event.get("api") or "unknown"
    target = event.get("target") or ""
    snippet_text = snippet.source if snippet else "# No user sink snippet extracted"
    error_line = llm_error or "LLM config missing or request failed"
    return f"""# Vulnerability Analysis Report

## 1. Overview
- Request ID: `{request_id}`
- Event ID: `{event_id}`
- Hook Action: `{action}`
- Sink API: `{api}`
- Target: `{target}`

## 2. Technical Analysis
- The hook event indicates untrusted input may flow into a sensitive sink.
- Automatic LLM analysis is unavailable now: `{error_line}`.

## 3. Sink Code Context
```python
{snippet_text}
```

## 4. Impact Assessment
- Potential impact depends on whether attacker-controlled parameters reach this sink in production traffic.

## 5. Remediation Suggestion
- Use strict allowlist/parameterization and input normalization before the sink.
- Keep RASP hook in observe mode to validate fix effectiveness after deployment.

## 6. Candidate Fix Code (Template)
```python
def safe_wrapper(user_input: str) -> str:
    allowed = {"status", "health", "version"}
    if user_input not in allowed:
        raise ValueError("invalid input")
    return user_input
```
"""


def _normalize_markdown(text: str) -> str:
    cleaned = str(text or "").strip()
    if not cleaned:
        cleaned = "LLM returned empty content."

    sections = [
        "## 1. Vulnerability Overview",
        "## 2. Technical Analysis",
        "## 3. Reproduction Notes",
        "## 4. Impact",
        "## 5. Remediation",
        "## 6. Full Fixed Code",
    ]

    normalized = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    if normalized.startswith("# "):
        lines = normalized.splitlines()
        normalized = "\n".join(lines[1:]).strip()

    content_map: dict[str, str] = {}
    first_pos = len(normalized)
    first_key = ""
    for heading in sections:
        idx = normalized.find(heading)
        if idx != -1 and idx < first_pos:
            first_pos = idx
            first_key = heading

    prelude = normalized[:first_pos].strip() if first_key else normalized.strip()

    positions = [
        (heading, normalized.find(heading))
        for heading in sections
        if normalized.find(heading) != -1
    ]
    positions.sort(key=lambda item: item[1])

    for i, (heading, start) in enumerate(positions):
        body_start = start + len(heading)
        body_end = positions[i + 1][1] if i + 1 < len(positions) else len(normalized)
        body = normalized[body_start:body_end].strip()
        content_map[heading] = body

    if prelude:
        if content_map.get(sections[0]):
            content_map[sections[0]] = prelude + "\n\n" + content_map[sections[0]]
        else:
            content_map[sections[0]] = prelude

    for heading in sections:
        if heading not in content_map or not content_map[heading].strip():
            if heading == "## 6. Full Fixed Code":
                content_map[heading] = "```python\n# TODO: provide full fixed code\n```"
            else:
                content_map[heading] = "- N/A"

    parts = ["# Vulnerability Analysis Report", ""]
    for heading in sections:
        parts.append(heading)
        parts.append(content_map[heading].strip())
        parts.append("")

    final_text = "\n".join(parts).strip()
    if len(final_text) > 24000:
        final_text = (
            final_text[:24000].rstrip()
            + "\n\n> Truncated to fit observer display limit."
        )
    return final_text


def _llm_request(messages: list[dict[str, str]], config: dict[str, Any]) -> str:
    payload = {
        "model": config["model"],
        "messages": messages,
        "temperature": config.get("temperature", 0.1),
        "max_tokens": int(config.get("max_tokens", 1800)),
    }
    req = urllib.request.Request(
        _chat_completion_url(config["base_url"]),
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {config['api_key']}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=int(config.get("timeout", 60))) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    data = json.loads(raw)
    choices = data.get("choices") or []
    if not choices:
        raise RuntimeError("empty llm response choices")
    message = choices[0].get("message") or {}
    content = str(message.get("content") or "").strip()
    if not content:
        raise RuntimeError("empty llm content")
    return content


def generate_report_markdown(
    event: dict[str, Any], request_row: dict[str, Any]
) -> dict[str, Any]:
    caller_json = event.get("caller_json") or []
    sink_frame = select_sink_frame(caller_json if isinstance(caller_json, list) else [])
    snippet = None
    if sink_frame is not None:
        _, file_path, line_no = sink_frame
        snippet = extract_function_snippet(file_path=file_path, sink_line=line_no)

    config = load_llm_config()
    if config is None:
        return {
            "ok": True,
            "used_llm": False,
            "model": None,
            "markdown": _fallback_markdown(
                event=event,
                request_row=request_row,
                snippet=snippet,
                llm_error="config not ready",
            ),
        }

    snippet_text = snippet.source if snippet else "No user sink snippet extracted"
    system_prompt = (
        "You are a senior application security engineer. "
        "Return markdown only and do not include any preface. "
        "Use exactly these headings in order: "
        "## 1. Vulnerability Overview, "
        "## 2. Technical Analysis, "
        "## 3. Reproduction Notes, "
        "## 4. Impact, "
        "## 5. Remediation, "
        "## 6. Full Fixed Code. "
        "Section 6 must contain one complete runnable Python code block."
    )
    user_prompt = {
        "request": {
            "request_id": request_row.get("request_id"),
            "method": request_row.get("method"),
            "path": request_row.get("path"),
            "query": request_row.get("query_json"),
            "form": request_row.get("form_json"),
            "json": request_row.get("json_body"),
        },
        "event": {
            "event_id": event.get("event_id"),
            "action": event.get("action"),
            "api": event.get("api"),
            "target": event.get("target"),
            "payload": event.get("payload_json"),
        },
        "sink_snippet": {
            "file": snippet.file_path if snippet else None,
            "function": snippet.function_name if snippet else None,
            "line": snippet.sink_line if snippet else None,
            "code": snippet_text,
        },
        "constraints": {
            "do_not_return_rasp_internal_code": True,
            "must_include_complete_fixed_code": True,
            "markdown_only": True,
        },
    }

    try:
        content = _llm_request(
            messages=[
                {"role": "system", "content": system_prompt},
                {
                    "role": "user",
                    "content": json.dumps(user_prompt, ensure_ascii=False, indent=2),
                },
            ],
            config=config,
        )
        return {
            "ok": True,
            "used_llm": True,
            "model": config.get("model"),
            "markdown": _normalize_markdown(content),
        }
    except (urllib.error.URLError, RuntimeError, json.JSONDecodeError, OSError) as exc:
        return {
            "ok": True,
            "used_llm": False,
            "model": config.get("model"),
            "markdown": _fallback_markdown(
                event=event,
                request_row=request_row,
                snippet=snippet,
                llm_error=str(exc),
            ),
        }
