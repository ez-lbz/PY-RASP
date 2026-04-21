from __future__ import annotations

import os
import tempfile
import textwrap
import unittest
from unittest.mock import patch

from py_rasp.llm_report import (
    _normalize_markdown,
    extract_function_snippet,
    generate_report_markdown,
    select_sink_frame,
)


class LLMReportTest(unittest.TestCase):
    def test_select_sink_frame_skips_rasp_frames(self) -> None:
        with tempfile.TemporaryDirectory(prefix="py_rasp_llm_frame_") as temp_dir:
            app_file = os.path.join(temp_dir, "demo_app.py")
            with open(app_file, "w", encoding="utf-8") as handle:
                handle.write("def run_cmd():\n    return 1\n")
            caller = [
                "wrapper@F:/pycharm_workspace/PY-RASP/py_rasp/hook_mixins/processes.py:10",
                f"run_cmd@{app_file}:2",
            ]
            frame = select_sink_frame(caller)
            self.assertIsNotNone(frame)
            assert frame is not None
            self.assertEqual(frame[1], os.path.abspath(app_file))
            self.assertEqual(frame[2], 2)

    def test_extract_function_snippet_returns_full_function(self) -> None:
        with tempfile.TemporaryDirectory(prefix="py_rasp_llm_src_") as temp_dir:
            py_file = os.path.join(temp_dir, "sample.py")
            source = textwrap.dedent(
                """
                def helper():
                    return 1

                def vulnerable(cmd):
                    x = cmd.strip()
                    return x
                """
            ).strip()
            with open(py_file, "w", encoding="utf-8") as handle:
                handle.write(source)

            snippet = extract_function_snippet(py_file, sink_line=5)
            self.assertIsNotNone(snippet)
            assert snippet is not None
            self.assertEqual(snippet.function_name, "vulnerable")
            self.assertIn("def vulnerable", snippet.source)
            self.assertIn("return x", snippet.source)

    def test_generate_report_markdown_fallback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="py_rasp_llm_report_") as temp_dir:
            py_file = os.path.join(temp_dir, "app.py")
            with open(py_file, "w", encoding="utf-8") as handle:
                handle.write(
                    "def vulnerable(cmd):\n"
                    '    query = "select * from t where n=\'" + cmd + "\'"\n'
                    "    return query\n"
                )

            event = {
                "event_id": "e1",
                "request_id": "r1",
                "action": "hook.sql",
                "api": "sqlite3.Cursor.execute",
                "target": "select *",
                "payload_json": {"query": "select * from t"},
                "caller_json": [f"vulnerable@{py_file}:2"],
            }
            request_row = {
                "request_id": "r1",
                "method": "GET",
                "path": "/demo/sql",
                "query_json": {"q": ["1' or 1=1 --"]},
                "form_json": {},
                "json_body": None,
            }
            with patch("py_rasp.llm_report.load_llm_config", return_value=None):
                report = generate_report_markdown(event=event, request_row=request_row)
            self.assertTrue(report.get("ok"))
            markdown = str(report.get("markdown") or "")
            self.assertIn("# Vulnerability Analysis Report", markdown)
            self.assertIn("## 2. Technical Analysis", markdown)
            self.assertIn("def vulnerable", markdown)

    def test_generate_report_markdown_uses_llm_with_mock(self) -> None:
        with tempfile.TemporaryDirectory(prefix="py_rasp_llm_ok_") as temp_dir:
            py_file = os.path.join(temp_dir, "app.py")
            with open(py_file, "w", encoding="utf-8") as handle:
                handle.write(
                    "def vulnerable(cmd):\n"
                    '    query = "select * from t where n=\\\'" + cmd + "\\\'"\n'
                    "    return query\n"
                )

            event = {
                "event_id": "e2",
                "request_id": "r2",
                "action": "hook.sql",
                "api": "sqlite3.Cursor.execute",
                "target": "select *",
                "payload_json": {"query": "select * from t"},
                "caller_json": [f"vulnerable@{py_file}:2"],
            }
            request_row = {
                "request_id": "r2",
                "method": "POST",
                "path": "/demo/sql",
                "query_json": {},
                "form_json": {"n": ["1' or 1=1 --"]},
                "json_body": None,
            }

            with (
                patch(
                    "py_rasp.llm_report.load_llm_config",
                    return_value={
                        "base_url": "https://mock.local/v1",
                        "model": "mock-model",
                        "api_key": "mock-key",
                        "temperature": 0.1,
                        "timeout": 10,
                        "max_tokens": 800,
                    },
                ),
                patch(
                    "py_rasp.llm_report._llm_request",
                    return_value="## 1. Vulnerability Overview\n- mocked",
                ) as mock_call,
            ):
                report = generate_report_markdown(event=event, request_row=request_row)

            self.assertTrue(report.get("ok"))
            self.assertTrue(report.get("used_llm"))
            self.assertEqual(report.get("model"), "mock-model")
            markdown = str(report.get("markdown") or "")
            self.assertTrue(markdown.startswith("# Vulnerability Analysis Report"))
            self.assertIn("## 1. Vulnerability Overview", markdown)
            self.assertEqual(mock_call.call_count, 1)

    def test_normalize_markdown_enforces_required_sections(self) -> None:
        normalized = _normalize_markdown("Risk found in sink")
        self.assertTrue(normalized.startswith("# Vulnerability Analysis Report"))
        self.assertIn("## 1. Vulnerability Overview", normalized)
        self.assertIn("## 2. Technical Analysis", normalized)
        self.assertIn("## 3. Reproduction Notes", normalized)
        self.assertIn("## 4. Impact", normalized)
        self.assertIn("## 5. Remediation", normalized)
        self.assertIn("## 6. Full Fixed Code", normalized)
        self.assertIn("```python", normalized)
