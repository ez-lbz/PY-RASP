from __future__ import annotations

import json
import string
import base64
import html
from secrets import choice
from typing import Any, cast
from urllib.parse import urlencode

from .store import IASTStore
from .llm_report import generate_report_markdown


def resolve_observer_token(candidate: str | None) -> str:
    if (
        candidate
        and len(candidate) == 8
        and candidate.isalpha()
        and candidate.islower()
    ):
        return candidate
    letters = string.ascii_lowercase
    return "".join((choice(letters) for _ in range(8)))


def build_observer_base(prefix: str, token: str) -> str:
    normalized = (prefix or "_iast").strip().strip("/")
    if not normalized:
        normalized = "_iast"
    return f"/{normalized}_{token}"


def _normalize_headers(headers: Any) -> dict[str, str]:
    if not isinstance(headers, dict):
        return {}
    normalized: dict[str, str] = {}
    for key, value in headers.items():
        if value is None:
            continue
        normalized[str(key).strip().lower()] = str(value)
    return normalized


def _normalize_cookies(cookies: Any) -> dict[str, str]:
    if not isinstance(cookies, dict):
        return {}
    normalized: dict[str, str] = {}
    for key, value in cookies.items():
        if value is None:
            continue
        normalized[str(key)] = str(value)
    return normalized


def _build_query_string(query_json: Any) -> str:
    if not isinstance(query_json, dict):
        return ""
    pairs: list[tuple[str, str]] = []
    for key, value in query_json.items():
        if isinstance(value, list):
            for item in value:
                pairs.append((str(key), str(item)))
        elif value is not None:
            pairs.append((str(key), str(value)))
    return urlencode(pairs, doseq=True)


def _build_path_with_query(path: str, query_json: Any) -> str:
    query_string = _build_query_string(query_json)
    if not query_string:
        return path
    separator = "&" if "?" in path else "?"
    return f"{path}{separator}{query_string}"


def _strip_hop_headers(headers: dict[str, str]) -> dict[str, str]:
    blocked = {
        "host",
        "content-length",
        "connection",
        "transfer-encoding",
        "accept-encoding",
        "cookie",
    }
    return {key: value for key, value in headers.items() if key not in blocked}


def _build_replay_request(detail: dict[str, Any]) -> dict[str, Any]:
    request = detail.get("request") or {}
    method = str(request.get("method") or "GET").upper()
    path = str(request.get("path") or "/")
    query_json = request.get("query_json") or {}
    headers = _strip_hop_headers(_normalize_headers(request.get("headers_json") or {}))
    cookies = _normalize_cookies(request.get("cookies_json") or {})
    json_body = request.get("json_body")
    form_json = request.get("form_json") or {}
    body_content_type = str(request.get("body_content_type") or "")
    raw_body_b64 = request.get("raw_body_b64")
    raw_body_bytes: bytes | None = None
    if raw_body_b64:
        try:
            raw_body_bytes = base64.b64decode(str(raw_body_b64), validate=False)
        except Exception:
            raw_body_bytes = None
    if body_content_type and "content-type" not in headers:
        headers["content-type"] = body_content_type
    path_with_query = _build_path_with_query(path, query_json)
    return {
        "method": method,
        "path": path,
        "path_with_query": path_with_query,
        "headers": headers,
        "cookies": cookies,
        "body_content_type": body_content_type,
        "raw_body": raw_body_bytes,
        "json_body": json_body,
        "form_json": form_json,
    }


def _is_observer_like_path(path: str) -> bool:
    return str(path).startswith("/_iast_")


def observer_html(base_path: str) -> str:
    escaped = json.dumps(base_path)
    return f"""<!doctype html>
<html lang=\"en\">
<head>
  <meta charset=\"utf-8\" />
  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />
  <title>PY-RASP IAST Observer</title>
  <style>
    body {{ margin: 0; font-family: "JetBrains Mono", Consolas, Menlo, monospace; background: #030403; color: #b7f7bf; }}
    .wrap {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
    .head {{ margin-bottom: 14px; border: 1px solid #14481f; background: #050905; border-radius: 10px; padding: 10px; box-shadow: 0 0 28px rgba(17,88,29,0.28) inset; }}
    .head h2 {{ color: #7cff8f; text-shadow: 0 0 10px rgba(91,255,116,0.45); }}
    .path {{ color: #4cff68; }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit,minmax(160px,1fr)); gap: 10px; margin-bottom: 14px; }}
    .card {{ background: #040704; border: 1px solid #175224; border-radius: 10px; padding: 10px; box-shadow: 0 0 18px rgba(24,96,35,0.22); }}
    .card .k {{ color: #6bc877; font-size: 12px; }}
    .card .v {{ font-size: 24px; margin-top: 4px; color: #9bffad; }}
    .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }}
    .panel {{ background: #050a05; border: 1px solid #1d5d2b; border-radius: 10px; padding: 10px; margin-bottom: 12px; box-shadow: 0 0 18px rgba(18,73,28,0.2); }}
    .panel h3 {{ color: #89ff9b; text-shadow: 0 0 8px rgba(91,255,116,0.25); }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
    th,td {{ border-bottom: 1px solid #1f5f2d; text-align: left; padding: 7px; vertical-align: top; }}
    th {{ color: #6fde7e; background: rgba(11,30,15,0.55); }}
    tbody tr:nth-child(even) {{ background: rgba(10,20,10,0.36); }}
    tbody tr:hover {{ background: rgba(17,40,20,0.58); }}
    .mono {{ font-family: Consolas, Menlo, monospace; }}
    a {{ color: #76ff8f; }}
    a:hover {{ color: #a7ffb6; }}
    @media (max-width: 920px) {{ .grid {{ grid-template-columns: 1fr; }} }}
  </style>
</head>
<body>
  <div class=\"wrap\">
    <div class=\"head\">
      <h2 style=\"margin:0 0 6px\">PY-RASP IAST Observer</h2>
      <div>Base Path: <span class=\"path mono\" id=\"base\"></span></div>
    </div>
    <section class=\"cards\">
      <article class=\"card\"><div class=\"k\">Total Requests</div><div class=\"v\" id=\"c-req\">-</div></article>
      <article class=\"card\"><div class=\"k\">Hook Requests</div><div class=\"v\" id=\"c-hook\">-</div></article>
      <article class=\"card\"><div class=\"k\">Finding Requests</div><div class=\"v\" id=\"c-find\">-</div></article>
      <article class=\"card\"><div class=\"k\">Blocked Requests</div><div class=\"v\" id=\"c-block\">-</div></article>
    </section>
    <section class=\"grid\">
      <article class=\"panel\">
        <h3 style=\"margin:0 0 8px\">Latest Traffic</h3>
        <table id=\"t-traffic\"><thead><tr><th>Method</th><th>Path</th><th>Status</th><th>Hooks</th><th>Findings</th></tr></thead><tbody></tbody></table>
      </article>
      <article class=\"panel\">
        <h3 style=\"margin:0 0 8px\">Latest Findings (One Per Request)</h3>
        <table id=\"t-findings\"><thead><tr><th>Title</th><th>Category</th><th>Severity</th><th>Request</th></tr></thead><tbody></tbody></table>
      </article>
    </section>
    <article class=\"panel\">
      <h3 style=\"margin:0 0 8px\">Latest Events (One Per Request)</h3>
      <table id=\"t-events\"><thead><tr><th>Request</th><th>Action</th><th>API</th><th>Target</th><th>Blocked</th></tr></thead><tbody></tbody></table>
    </article>
  </div>
  <script>
    const base = {escaped};
    document.getElementById('base').textContent = base;
    const esc = (v) => String(v ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/\"/g, '&quot;');
    async function getJson(path) {{
      const r = await fetch(path, {{ headers: {{ 'Accept': 'application/json' }} }});
      if (!r.ok) return null;
      return await r.json();
    }}
    function fill(id, rows) {{
      const tbody = document.querySelector(id + ' tbody');
      tbody.innerHTML = rows.join('') || '<tr><td colspan=\"5\">No data</td></tr>';
    }}
    async function load() {{
      const summary = await getJson(base + '/summary');
      if (summary) {{
        document.getElementById('c-req').textContent = summary.total_requests ?? 0;
        document.getElementById('c-hook').textContent = summary.hook_requests ?? 0;
        document.getElementById('c-find').textContent = summary.finding_requests ?? 0;
        document.getElementById('c-block').textContent = summary.blocked_requests ?? 0;
      }}

      const traffic = await getJson(base + '/traffic?page=1&page_size=10');
      fill('#t-traffic', (traffic?.items || []).map((i) => `<tr><td>${{esc(i.method)}}</td><td class=\"mono\">${{esc(i.path)}}</td><td>${{esc(i.status_code)}}</td><td>${{esc(i.hook_count)}}</td><td>${{esc(i.finding_count)}}</td></tr>`));

      const findings = await getJson(base + '/findings?page=1&page_size=120');
      const latestFindingPerRequest = [];
      const seenFindingRequestIds = new Set();
      for (const item of (findings?.items || [])) {{
        const rid = String(item?.request_id || '');
        if (!rid || seenFindingRequestIds.has(rid)) continue;
        seenFindingRequestIds.add(rid);
        latestFindingPerRequest.push(item);
        if (latestFindingPerRequest.length >= 10) break;
      }}
      fill('#t-findings', latestFindingPerRequest.map((i) => `<tr><td>${{esc(i.title)}}</td><td class=\"mono\">${{esc(i.category)}}</td><td>${{esc(i.severity)}}</td><td class=\"mono\"><a href=\"${{base}}/requests/${{esc(i.request_id)}}\">${{esc(i.request_id)}}</a></td></tr>`));

      const events = await getJson(base + '/events?page=1&page_size=120');
      const latestEventPerRequest = [];
      const seenRequestIds = new Set();
      for (const item of (events?.items || [])) {{
        const rid = String(item?.request_id || '');
        if (!rid || seenRequestIds.has(rid)) continue;
        seenRequestIds.add(rid);
        latestEventPerRequest.push(item);
        if (latestEventPerRequest.length >= 10) break;
      }}
      fill('#t-events', latestEventPerRequest.map((i) => `<tr><td class=\"mono\"><a href=\"${{base}}/requests/${{esc(i.request_id)}}\">${{esc(i.request_id)}}</a></td><td class=\"mono\">${{esc(i.action)}}</td><td class=\"mono\">${{esc(i.api)}}</td><td class=\"mono\">${{esc(i.target)}}</td><td>${{esc(i.blocked)}}</td></tr>`));
    }}
    load();
    setInterval(load, 5000);
  </script>
</body>
</html>
"""


def observer_request_detail_html(base_path: str, detail: dict[str, Any]) -> str:
    request = detail.get("request") or {}
    events = detail.get("events") or []
    findings = detail.get("findings") or []
    base_path_json = json.dumps(base_path, ensure_ascii=False)
    request_data_json = json.dumps(
        {"request_id": request.get("request_id")}, ensure_ascii=False
    )
    req_json = json.dumps(request, ensure_ascii=False, indent=2)
    findings_json = json.dumps(findings[:200], ensure_ascii=False, indent=2)

    hook_event_ids: list[str] = []
    hook_rows: list[str] = []
    for item in events:
        action = str(item.get("action") or "")
        if not action.startswith("hook."):
            continue
        event_id = str(item.get("event_id") or "")
        hook_event_ids.append(event_id)
        api = html.escape(str(item.get("api") or ""))
        target = html.escape(str(item.get("target") or ""))
        escaped_action = html.escape(action)
        escaped_event_id = html.escape(event_id)
        hook_rows.append(
            f'<tr><td class="mono">{escaped_event_id}</td><td class="mono">{escaped_action}</td><td class="mono">{api}</td><td class="mono">{target}</td><td><button class="btn" onclick="generateAndDownloadSingle(\'{escaped_event_id}\')">Generate & Download</button></td></tr>'
        )
    hook_rows_html = (
        "".join(hook_rows)
        or '<tr><td colspan="5">No hook events in this request.</td></tr>'
    )
    hook_event_ids_json = json.dumps(hook_event_ids, ensure_ascii=False)

    return f"""<!doctype html>
<html lang=\"en\">
<head>
  <meta charset=\"utf-8\" />
  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />
  <title>PY-RASP Request Detail</title>
  <style>
    body {{ margin: 0; font-family: "JetBrains Mono", Consolas, monospace; background: #020302; color: #aef8b7; }}
    .wrap {{ max-width: 1200px; margin: 0 auto; padding: 18px; }}
    .bar {{ margin-bottom: 12px; border: 1px solid #165322; border-radius: 10px; background: #050905; padding: 10px; }}
    .bar h2 {{ margin: 0 0 6px; color: #82ff96; }}
    .meta {{ color: #7fd88d; font-size: 12px; }}
    a {{ color: #7bff90; }}
    .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }}
    .panel {{ border: 1px solid #1d5d2b; border-radius: 10px; background: #050a05; padding: 10px; margin-bottom: 12px; }}
    .panel h3 {{ margin: 0 0 8px; color: #89ff9b; }}
    pre {{ margin: 0; white-space: pre-wrap; word-break: break-word; font-size: 12px; color: #bfffc6; }}
    .btn {{ border: 1px solid #2a8a3f; border-radius: 8px; background: #071207; color: #86ffa0; padding: 8px 12px; cursor: pointer; font-family: inherit; margin-right: 8px; }}
    .btn:hover {{ background: #0b1a0b; }}
    .status {{ margin-top: 8px; color: #8de29a; font-size: 12px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
    th,td {{ border-bottom: 1px solid #1e5a2a; text-align: left; vertical-align: top; padding: 6px; }}
    th {{ color: #8df19d; }}
    .mono {{ font-family: Consolas, Menlo, monospace; }}
    .modal {{ position: fixed; inset: 0; background: rgba(0,0,0,.75); display: none; z-index: 20; }}
    .modal.show {{ display: block; }}
    .modal-body {{ max-width: 1100px; margin: 32px auto; background: #020702; border: 1px solid #1f6a30; border-radius: 10px; padding: 10px; }}
    .modal-head {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }}
    .packet {{ max-height: 70vh; overflow: auto; border: 1px solid #1f5f2d; padding: 8px; background: #000; color: #bfffc6; }}
    @media (max-width: 920px) {{ .grid {{ grid-template-columns: 1fr; }} .modal-body {{ margin: 8px; }} }}
  </style>
</head>
<body>
  <div class=\"wrap\">
    <section class=\"bar\">
      <h2>Request Detail</h2>
      <div class=\"meta\">request_id: {request.get("request_id", "-")}</div>
      <div class=\"meta\">method/path: {request.get("method", "-")} {request.get("path", "-")}</div>
      <div class=\"meta\">back: <a href=\"{base_path}\">observer home</a> | json: <a href=\"{base_path}/requests/{request.get("request_id", "")}/json\">raw json</a></div>
      <div style=\"margin-top:10px\">
        <button id=\"replay-btn\" class=\"btn\">Replay Request</button>
        <div id=\"replay-status\" class=\"status\">ready</div>
      </div>
    </section>

    <section class=\"grid\">
      <article class=\"panel\"><h3>Request</h3><pre>{req_json}</pre></article>
      <article class=\"panel\"><h3>Findings</h3><pre>{findings_json}</pre></article>
    </section>

    <article class=\"panel\">
      <h3>Hook Points</h3>
      <div style=\"margin-bottom:8px\">
        <button id=\"report-download-all-btn\" class=\"btn\">Generate & Download All</button>
      </div>
      <table>
        <thead><tr><th>Event ID</th><th>Action</th><th>API</th><th>Target</th><th>Report</th></tr></thead>
        <tbody>{hook_rows_html}</tbody>
      </table>
      <div id=\"report-status\" class=\"status\">report idle</div>
    </article>
  </div>

  <div id=\"replay-modal\" class=\"modal\">
    <div class=\"modal-body\">
      <div class=\"modal-head\">
        <strong>Replay HTTP Response Packet</strong>
        <div>
          <button id=\"copy-packet-btn\" class=\"btn\">Copy</button>
          <button id=\"close-modal-btn\" class=\"btn\">Close</button>
        </div>
      </div>
      <pre id=\"replay-packet\" class=\"packet\"></pre>
    </div>
  </div>

  <script>
    const base = {base_path_json};
    const hookEventIds = {hook_event_ids_json};
    const requestData = {request_data_json};
    const replayStatusEl = document.getElementById('replay-status');
    const reportStatusEl = document.getElementById('report-status');

    function buildReportFilename(eventId) {{
      const requestId = String(requestData.request_id || 'request');
      const safe = (requestId + '_' + eventId).replace(/[^a-zA-Z0-9_.-]/g, '_');
      return `py_rasp_report_${{safe}}.md`;
    }}

    function downloadMarkdown(markdown, filename) {{
      const blob = new Blob([markdown], {{ type: 'text/markdown;charset=utf-8' }});
      const href = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = href;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(href), 0);
    }}

    async function fetchReport(eventId) {{
      const url = `${{base}}/events/${{encodeURIComponent(eventId)}}/report`;
      const resp = await fetch(url, {{ method: 'POST', headers: {{ 'Accept': 'application/json' }} }});
      const data = await resp.json();
      if (!resp.ok) {{
        throw new Error(`${{resp.status}} ${{data.detail || 'report generation error'}}`);
      }}
      const markdown = String(data.markdown || '').trim();
      if (!markdown) {{
        throw new Error('empty markdown');
      }}
      return data;
    }}

    async function generateAndDownloadSingle(eventId) {{
      if (!eventId) {{
        reportStatusEl.textContent = 'failed: missing event id';
        return;
      }}
      reportStatusEl.textContent = `generating report for ${{eventId}} ...`;
      try {{
        const data = await fetchReport(eventId);
        downloadMarkdown(String(data.markdown || ''), buildReportFilename(eventId));
        const mode = data.used_llm ? `llm:${{data.model || 'unknown'}}` : 'fallback';
        reportStatusEl.textContent = `downloaded (${{mode}}) for ${{eventId}}`;
      }} catch (err) {{
        reportStatusEl.textContent = `failed: ${{String(err)}}`;
      }}
    }}

    async function generateAndDownloadAll() {{
      if (!hookEventIds.length) {{
        reportStatusEl.textContent = 'failed: no hook events in this request';
        return;
      }}
      let okCount = 0;
      let failCount = 0;
      reportStatusEl.textContent = `generating all reports (0/${{hookEventIds.length}}) ...`;
      for (let i = 0; i < hookEventIds.length; i += 1) {{
        const eventId = String(hookEventIds[i]);
        try {{
          const data = await fetchReport(eventId);
          downloadMarkdown(String(data.markdown || ''), buildReportFilename(eventId));
          okCount += 1;
        }} catch (_err) {{
          failCount += 1;
        }}
      }}
      reportStatusEl.textContent = `all done: success=${{okCount}}, failed=${{failCount}}`;
    }}

    function openReplayModal(packet) {{
      const modal = document.getElementById('replay-modal');
      const packetNode = document.getElementById('replay-packet');
      packetNode.textContent = String(packet || '(empty packet)');
      modal.classList.add('show');
    }}

    function closeReplayModal() {{
      const modal = document.getElementById('replay-modal');
      modal.classList.remove('show');
    }}

    async function replayRequest() {{
      const requestId = String(requestData.request_id || '');
      if (!requestId) {{
        replayStatusEl.textContent = 'failed: missing request id';
        return;
      }}
      replayStatusEl.textContent = 'replaying on server...';
      try {{
        const replayUrl = `${{base}}/requests/${{encodeURIComponent(requestId)}}/replay`;
        const resp = await fetch(replayUrl, {{ method: 'POST', headers: {{ 'Accept': 'application/json' }} }});
        const data = await resp.json();
        if (!resp.ok) {{
          replayStatusEl.textContent = `failed: ${{resp.status}} ${{data.detail || 'replay error'}}`;
          return;
        }}
        const packet = String(((data || {{}}).response || {{}}).http_packet || '');
        openReplayModal(packet);
        replayStatusEl.textContent = `done: replayed ${{data.request.method}} ${{data.request.path}} -> ${{data.response.status_code}}`;
      }} catch (err) {{
        replayStatusEl.textContent = `failed: ${{String(err)}}`;
      }}
    }}

    async function copyPacket() {{
      const packetNode = document.getElementById('replay-packet');
      const text = String(packetNode.textContent || '');
      try {{
        await navigator.clipboard.writeText(text);
      }} catch (_err) {{
        // ignore clipboard errors
      }}
    }}

    document.getElementById('replay-btn').addEventListener('click', replayRequest);
    document.getElementById('report-download-all-btn').addEventListener('click', generateAndDownloadAll);
    document.getElementById('close-modal-btn').addEventListener('click', closeReplayModal);
    document.getElementById('copy-packet-btn').addEventListener('click', copyPacket);
    document.getElementById('replay-modal').addEventListener('click', (ev) => {{
      if (ev.target && ev.target.id === 'replay-modal') {{
        closeReplayModal();
      }}
    }});
  </script>
</body>
</html>
"""


def _read_int(value: Any, default: int, minimum: int, maximum: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = default
    if parsed < minimum:
        return minimum
    if parsed > maximum:
        return maximum
    return parsed


def observer_payload(
    store: IASTStore, base_path: str, kind: str, query: dict[str, Any] | None = None
) -> tuple[int, dict[str, Any]]:
    params = query or {}
    page = _read_int(params.get("page"), default=1, minimum=1, maximum=100000)
    page_size = _read_int(params.get("page_size"), default=20, minimum=1, maximum=200)

    if kind in ("", "index"):
        return (
            200,
            {
                "ok": True,
                "type": "observer",
                "base_path": base_path,
                "routes": {
                    "summary": f"{base_path}/summary",
                    "traffic": f"{base_path}/traffic",
                    "events": f"{base_path}/events",
                    "findings": f"{base_path}/findings",
                    "request_detail": f"{base_path}/requests/{{request_id}}",
                },
            },
        )

    if kind == "summary":
        return 200, store.dashboard_summary()
    if kind == "traffic":
        return 200, store.list_requests(page=page, page_size=page_size)
    if kind == "events":
        return 200, store.list_events(page=page, page_size=page_size)
    if kind == "findings":
        return 200, store.list_findings(page=page, page_size=page_size)
    if kind.startswith("requests/"):
        request_id = kind.split("/", 1)[1]
        detail = store.get_request_detail(request_id)
        if detail is None:
            return 404, {"detail": "request not found"}
        return 200, detail

    return 404, {"detail": f"unknown observer route: {kind}"}


def print_observer_routes(framework: str, base_path: str) -> None:
    lines = [
        f"[py-rasp] {framework} IAST observer enabled",
        f"[py-rasp] route token: {base_path.split('_')[-1]}",
        f"[py-rasp] base path: {base_path}",
        f"[py-rasp] summary: {base_path}/summary",
        f"[py-rasp] traffic: {base_path}/traffic",
        f"[py-rasp] events: {base_path}/events",
        f"[py-rasp] findings: {base_path}/findings",
        f"[py-rasp] event_report: {base_path}/events/{{event_id}}/report",
    ]
    print("\n".join(lines))


def build_event_report(store: IASTStore, event_id: str) -> tuple[int, dict[str, Any]]:
    event = store.get_event_by_id(event_id)
    if event is None:
        return 404, {"detail": "event not found"}
    request_id = str(event.get("request_id") or "")
    detail = store.get_request_detail(request_id)
    if detail is None:
        return 404, {"detail": "request not found for event"}
    request_row = detail.get("request") or {}
    result = generate_report_markdown(event=event, request_row=request_row)
    return (
        200,
        {
            "event_id": event_id,
            "request_id": request_id,
            "used_llm": bool(result.get("used_llm")),
            "model": result.get("model"),
            "markdown": str(result.get("markdown") or ""),
        },
    )


def _headers_to_dict(headers_obj: Any) -> dict[str, str]:
    if headers_obj is None:
        return {}
    try:
        if isinstance(headers_obj, dict):
            return {str(k): str(v) for k, v in headers_obj.items()}
        if hasattr(headers_obj, "items"):
            return {str(k): str(v) for k, v in headers_obj.items()}
    except Exception:
        return {}
    return {}


def _response_text_from_bytes(body_bytes: bytes) -> str:
    if not body_bytes:
        return ""
    return body_bytes.decode("utf-8", errors="replace")


def _build_http_packet(
    status_code: int, headers: dict[str, str], body_bytes: bytes
) -> str:
    status_line = f"HTTP/1.1 {int(status_code)}"
    header_lines = [f"{k}: {v}" for k, v in headers.items()]
    body_text = _response_text_from_bytes(body_bytes)
    return "\r\n".join([status_line, *header_lines, "", body_text])


def _build_replay_response_payload(
    status_code: int, headers_obj: Any, body_bytes: bytes
) -> dict[str, Any]:
    headers = _headers_to_dict(headers_obj)
    body_text = _response_text_from_bytes(body_bytes)
    return {
        "status_code": int(status_code),
        "headers": headers,
        "body_preview": body_text[:500],
        "body_text": body_text,
        "body_base64": base64.b64encode(body_bytes).decode("ascii")
        if body_bytes
        else "",
        "http_packet": _build_http_packet(
            status_code=int(status_code), headers=headers, body_bytes=body_bytes
        ),
    }


def register_flask_observer(app: Any, store: IASTStore, base_path: str) -> None:
    try:
        from flask import Response, jsonify, request
    except ImportError:
        return

    endpoints = {
        "index": "",
        "summary": "summary",
        "traffic": "traffic",
        "events": "events",
        "findings": "findings",
    }

    for name, kind in endpoints.items():
        rule = base_path if not kind else f"{base_path}/{kind}"
        endpoint_name = f"py_rasp_observer_{name}"
        if endpoint_name in app.view_functions:
            continue

        def _view(kind_name: str = kind):
            if kind_name == "":
                return Response(observer_html(base_path), mimetype="text/html")
            status, payload = observer_payload(
                store=store,
                base_path=base_path,
                kind=kind_name,
                query=dict(request.args),
            )
            return jsonify(payload), status

        app.add_url_rule(rule, endpoint_name, _view, methods=["GET"])

    detail_endpoint = "py_rasp_observer_request_detail"
    detail_rule = f"{base_path}/requests/<request_id>"
    if detail_endpoint not in app.view_functions:

        def _detail(request_id: str):
            detail = store.get_request_detail(request_id)
            if detail is None:
                return jsonify({"detail": "request not found"}), 404
            return Response(
                observer_request_detail_html(base_path, detail), mimetype="text/html"
            )

        app.add_url_rule(detail_rule, detail_endpoint, _detail, methods=["GET"])

    detail_json_endpoint = "py_rasp_observer_request_detail_json"
    detail_json_rule = f"{base_path}/requests/<request_id>/json"
    if detail_json_endpoint not in app.view_functions:

        def _detail_json(request_id: str):
            status, payload = observer_payload(
                store=store,
                base_path=base_path,
                kind=f"requests/{request_id}",
                query=dict(request.args),
            )
            return jsonify(payload), status

        app.add_url_rule(
            detail_json_rule, detail_json_endpoint, _detail_json, methods=["GET"]
        )

    replay_endpoint = "py_rasp_observer_request_replay"
    replay_rule = f"{base_path}/requests/<request_id>/replay"
    if replay_endpoint not in app.view_functions:

        def _replay(request_id: str):
            detail = store.get_request_detail(request_id)
            if detail is None:
                return jsonify({"detail": "request not found"}), 404
            replay_request = _build_replay_request(detail)
            if _is_observer_like_path(replay_request["path"]):
                return jsonify({"detail": "observer path replay is blocked"}), 400

            client = app.test_client()
            for cookie_key, cookie_val in replay_request["cookies"].items():
                try:
                    client.set_cookie(cookie_key, cookie_val)
                except Exception:
                    pass

            body_data = None
            content_type = None
            if replay_request["method"] not in ("GET", "HEAD"):
                if replay_request["raw_body"] is not None:
                    body_data = replay_request["raw_body"]
                    content_type = replay_request[
                        "body_content_type"
                    ] or replay_request["headers"].get("content-type")
                elif replay_request["json_body"] is not None:
                    body_data = json.dumps(
                        replay_request["json_body"], ensure_ascii=False
                    )
                    content_type = "application/json"
                elif replay_request["form_json"]:
                    body_data = _build_query_string(replay_request["form_json"])
                    content_type = "application/x-www-form-urlencoded"

            response = client.open(
                path=replay_request["path_with_query"],
                method=replay_request["method"],
                headers=replay_request["headers"],
                data=body_data,
                content_type=content_type,
            )
            response_payload = _build_replay_response_payload(
                status_code=int(response.status_code),
                headers_obj=response.headers,
                body_bytes=bytes(response.get_data()),
            )
            return (
                jsonify(
                    {
                        "replayed": True,
                        "request": {
                            "method": replay_request["method"],
                            "path": replay_request["path_with_query"],
                        },
                        "response": response_payload,
                    }
                ),
                200,
            )

        app.add_url_rule(replay_rule, replay_endpoint, _replay, methods=["POST"])

    event_report_endpoint = "py_rasp_observer_event_report"
    event_report_rule = f"{base_path}/events/<event_id>/report"
    if event_report_endpoint not in app.view_functions:

        def _event_report(event_id: str):
            status, payload = build_event_report(store=store, event_id=event_id)
            return jsonify(payload), status

        app.add_url_rule(
            event_report_rule,
            event_report_endpoint,
            _event_report,
            methods=["POST"],
        )


def register_fastapi_observer(app: Any, store: IASTStore, base_path: str) -> None:
    try:
        from fastapi import Query
    except ImportError:
        return

    from fastapi.responses import JSONResponse

    existing_paths = {getattr(route, "path", "") for route in app.router.routes}

    if base_path not in existing_paths:
        from fastapi.responses import HTMLResponse

        @app.get(base_path)
        async def _observer_index():
            return HTMLResponse(content=observer_html(base_path), status_code=200)

    if f"{base_path}/summary" not in existing_paths:

        @app.get(f"{base_path}/summary")
        async def _observer_summary():
            status, payload = observer_payload(
                store=store,
                base_path=base_path,
                kind="summary",
                query={},
            )
            return JSONResponse(content=payload, status_code=status)

    if f"{base_path}/traffic" not in existing_paths:

        @app.get(f"{base_path}/traffic")
        async def _observer_traffic(
            page: int = Query(default=1, ge=1),
            page_size: int = Query(default=20, ge=1, le=200),
        ):
            status, payload = observer_payload(
                store=store,
                base_path=base_path,
                kind="traffic",
                query={"page": page, "page_size": page_size},
            )
            return JSONResponse(content=payload, status_code=status)

    if f"{base_path}/events" not in existing_paths:

        @app.get(f"{base_path}/events")
        async def _observer_events(
            page: int = Query(default=1, ge=1),
            page_size: int = Query(default=20, ge=1, le=200),
        ):
            status, payload = observer_payload(
                store=store,
                base_path=base_path,
                kind="events",
                query={"page": page, "page_size": page_size},
            )
            return JSONResponse(content=payload, status_code=status)

    if f"{base_path}/findings" not in existing_paths:

        @app.get(f"{base_path}/findings")
        async def _observer_findings(
            page: int = Query(default=1, ge=1),
            page_size: int = Query(default=20, ge=1, le=200),
        ):
            status, payload = observer_payload(
                store=store,
                base_path=base_path,
                kind="findings",
                query={"page": page, "page_size": page_size},
            )
            return JSONResponse(content=payload, status_code=status)

    detail_path = f"{base_path}/requests/{{request_id}}"
    if detail_path not in existing_paths:

        @app.get(detail_path)
        async def _observer_request_detail(request_id: str):
            from fastapi.responses import HTMLResponse

            detail = store.get_request_detail(request_id)
            if detail is None:
                return JSONResponse(
                    content={"detail": "request not found"}, status_code=404
                )
            return HTMLResponse(
                content=observer_request_detail_html(base_path, detail), status_code=200
            )

    detail_json_path = f"{base_path}/requests/{{request_id}}/json"
    if detail_json_path not in existing_paths:

        @app.get(detail_json_path)
        async def _observer_request_detail_json(request_id: str):
            status, payload = observer_payload(
                store=store,
                base_path=base_path,
                kind=f"requests/{request_id}",
                query={},
            )
            return JSONResponse(content=payload, status_code=status)

    detail_replay_path = f"{base_path}/requests/{{request_id}}/replay"
    if detail_replay_path not in existing_paths:

        @app.post(detail_replay_path)
        async def _observer_request_detail_replay(request_id: str):
            detail = store.get_request_detail(request_id)
            if detail is None:
                return JSONResponse(
                    content={"detail": "request not found"}, status_code=404
                )

            replay_request = _build_replay_request(detail)
            if _is_observer_like_path(replay_request["path"]):
                return JSONResponse(
                    content={"detail": "observer path replay is blocked"},
                    status_code=400,
                )

            try:
                import httpx
            except ImportError:
                return JSONResponse(
                    content={"detail": "httpx is required for replay"}, status_code=500
                )

            content_data: str | bytes | None = None
            request_kwargs: dict[str, Any] = {}
            if replay_request["method"] not in ("GET", "HEAD"):
                if replay_request["raw_body"] is not None:
                    request_kwargs["content"] = replay_request["raw_body"]
                    if replay_request["body_content_type"]:
                        replay_request["headers"]["content-type"] = replay_request[
                            "body_content_type"
                        ]
                elif replay_request["json_body"] is not None:
                    request_kwargs["json"] = replay_request["json_body"]
                elif replay_request["form_json"]:
                    content_data = _build_query_string(replay_request["form_json"])
                    request_kwargs["content"] = content_data
                    replay_request["headers"]["content-type"] = (
                        "application/x-www-form-urlencoded"
                    )

            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://observer.local"
            ) as client:
                for cookie_key, cookie_val in replay_request["cookies"].items():
                    client.cookies.set(cookie_key, cookie_val)
                response = await client.request(
                    method=replay_request["method"],
                    url=replay_request["path_with_query"],
                    headers=replay_request["headers"],
                    **request_kwargs,
                )

            response_payload = _build_replay_response_payload(
                status_code=int(response.status_code),
                headers_obj=response.headers,
                body_bytes=bytes(response.content or b""),
            )

            return JSONResponse(
                content={
                    "replayed": True,
                    "request": {
                        "method": replay_request["method"],
                        "path": replay_request["path_with_query"],
                    },
                    "response": response_payload,
                },
                status_code=200,
            )

    event_report_path = f"{base_path}/events/{{event_id}}/report"
    if event_report_path not in existing_paths:

        @app.post(event_report_path)
        async def _observer_event_report(event_id: str):
            status, payload = build_event_report(store=store, event_id=event_id)
            return JSONResponse(content=payload, status_code=status)


def handle_django_observer_request(
    request: Any, store: IASTStore, base_path: str
) -> Any | None:
    path = str(getattr(request, "path", "") or "")
    if path == base_path:
        kind = "index"
    elif path.startswith(base_path + "/"):
        kind = path[len(base_path) + 1 :]
    else:
        return None

    status, payload = observer_payload(
        store=store, base_path=base_path, kind=kind, query=dict(request.GET.items())
    )
    try:
        from django.http import HttpResponse, JsonResponse
        from django.test import Client
    except ImportError:
        return None
    if kind == "index":
        return HttpResponse(
            observer_html(base_path).encode("utf-8"),
            content_type="text/html; charset=utf-8",
            status=200,
        )
    if (
        kind.startswith("requests/")
        and not kind.endswith("/json")
        and not kind.endswith("/replay")
    ):
        request_id = kind.split("/", 1)[1]
        detail = store.get_request_detail(request_id)
        if detail is None:
            return JsonResponse({"detail": "request not found"}, status=404)
        return HttpResponse(
            observer_request_detail_html(base_path, detail).encode("utf-8"),
            content_type="text/html; charset=utf-8",
            status=200,
        )
    if kind.startswith("requests/") and kind.endswith("/json"):
        request_id = kind.split("/", 1)[1].rsplit("/json", 1)[0]
        detail = store.get_request_detail(request_id)
        if detail is None:
            return JsonResponse({"detail": "request not found"}, status=404)
        return JsonResponse(detail, status=200, safe=isinstance(detail, dict))
    if kind.startswith("requests/") and kind.endswith("/replay"):
        request_id = kind.split("/", 1)[1].rsplit("/replay", 1)[0]
        detail = store.get_request_detail(request_id)
        if detail is None:
            return JsonResponse({"detail": "request not found"}, status=404)

        replay_request = _build_replay_request(detail)
        if _is_observer_like_path(replay_request["path"]):
            return JsonResponse(
                {"detail": "observer path replay is blocked"}, status=400
            )

        client = Client()
        for cookie_key, cookie_val in replay_request["cookies"].items():
            client.cookies[cookie_key] = cookie_val

        body_data: bytes | str | None = None
        content_type: str | None = None
        if replay_request["method"] not in ("GET", "HEAD"):
            if replay_request["raw_body"] is not None:
                body_data = replay_request["raw_body"]
                content_type = replay_request["body_content_type"] or replay_request[
                    "headers"
                ].get("content-type")
            elif replay_request["json_body"] is not None:
                body_data = json.dumps(replay_request["json_body"], ensure_ascii=False)
                content_type = "application/json"
            elif replay_request["form_json"]:
                body_data = _build_query_string(replay_request["form_json"])
                content_type = "application/x-www-form-urlencoded"

        extra_headers = {
            f"HTTP_{key.upper().replace('-', '_')}": value
            for key, value in replay_request["headers"].items()
        }

        data_payload: Any = body_data if body_data is not None else ""
        replay_response = cast(
            Any,
            client.generic(
                method=replay_request["method"],
                path=replay_request["path_with_query"],
                data=data_payload,
                content_type=content_type or "application/octet-stream",
                **extra_headers,
            ),
        )
        response_payload = _build_replay_response_payload(
            status_code=int(replay_response.status_code),
            headers_obj=getattr(replay_response, "headers", {}),
            body_bytes=bytes(getattr(replay_response, "content", b"") or b""),
        )
        return JsonResponse(
            {
                "replayed": True,
                "request": {
                    "method": replay_request["method"],
                    "path": replay_request["path_with_query"],
                },
                "response": response_payload,
            },
            status=200,
        )

    if kind.startswith("events/") and kind.endswith("/report"):
        event_id = kind.split("/", 1)[1].rsplit("/report", 1)[0]
        status, report_payload = build_event_report(store=store, event_id=event_id)
        return JsonResponse(
            report_payload, status=status, safe=isinstance(report_payload, dict)
        )

    return JsonResponse(payload, status=status, safe=isinstance(payload, dict))
