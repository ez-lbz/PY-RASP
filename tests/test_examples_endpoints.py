from __future__ import annotations

import subprocess
import sys
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ExampleEndpointsTest(unittest.TestCase):

    def _run_script(self, script: str) -> None:
        proc = subprocess.run(
            [sys.executable, "-c", script],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            message = "\n".join(
                [
                    f"exit={proc.returncode}",
                    "--- stdout ---",
                    proc.stdout,
                    "--- stderr ---",
                    proc.stderr,
                ]
            )
            self.fail(message)

    def test_flask_example_endpoints(self) -> None:
        script = textwrap.dedent(
            r"""
            import importlib.util
            import json
            import tempfile
            import uuid
            from pathlib import Path
            from urllib.parse import quote

            log_path = Path("logs/flask_rasp.log")

            def clear_log():
                if log_path.exists():
                    log_path.unlink()

            def read_actions():
                if not log_path.exists():
                    return set()
                actions = set()
                for line in log_path.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        actions.add(json.loads(line).get("action"))
                return actions

            def assert_actions(path, expected):
                actions = read_actions()
                if expected:
                    for item in expected:
                        assert item in actions, (path, actions)
                else:
                    assert not actions, (path, actions)

            read_target = Path(tempfile.gettempdir()) / f"py_rasp_read_{uuid.uuid4().hex}.txt"
            read_target.write_text("secret", encoding="utf-8")
            write_target = Path(tempfile.gettempdir()) / f"py_rasp_write_{uuid.uuid4().hex}.txt"
            if write_target.exists():
                write_target.unlink()

            module_path = Path("examples/flask_demo/app.py").resolve()
            spec = importlib.util.spec_from_file_location("flask_example_app", module_path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            client = mod.app.test_client()

            endpoints = [
                ("GET", "/", [], None),
                ("GET", "/health", [], None),
                ("GET", "/demo/cmd?cmd=whoami", ["block.command"], lambda d: d["os.popen_result"] == ""),
                ("GET", "/demo/subprocess?cmd=whoami", ["block.command"], lambda d: d["subprocess.run.stdout"] == "" and d["subprocess.check_output"] == "" and d["subprocess.getoutput"] == ""),
                ("GET", "/demo/file-read?path=" + quote(str(read_target).replace("\\", "/"), safe=""), ["block.file_read"], lambda d: d["open_content"] == "" and d["pathlib_content"] == ""),
                ("GET", "/demo/file-write?path=" + quote(str(write_target).replace("\\", "/"), safe="") + "&content=blocked", ["block.file_write"], lambda d: (d["open_write"] == "write called") and (d["pathlib_write"] == "write_text called") and (not write_target.exists())),
                ("GET", "/demo/network?host=127.0.0.1&port=65535", ["block.network"], lambda d: d["socket.connect_result"] == "None"),
                ("GET", "/demo/sql?q=admin%27%20OR%201%3D1%20--", ["block.sql_injection"], lambda d: d["connection_rows"] == 0 and d["cursor_rows"] == 0 and d["safe_parameterized_rows"] == 1),
                ("POST", "/demo/pickle", ["block.command"], lambda d: d["pickle_result"] == "0"),
                ("POST", "/demo/marshal", [], lambda d: "code object" in d["marshal_result"]),
                ("GET", "/demo/eval?expr=__import__%28%27os%27%29.system%28%27calc%27%29", ["block.code_execution"], lambda d: d["eval_result"] == "None"),
                ("GET", "/demo/archive", ["block.archive_extract"], lambda d: d["zip_extractall"] == "extractall called" and d["shutil_unpack"] == "unpack_archive called"),
                ("GET", "/demo/pathlib?path=" + quote(str(read_target).replace("\\", "/"), safe=""), ["block.file_read", "block.file_write"], lambda d: d["read_bytes"] == "bytes(0)"),
            ]

            for method, path, expected_actions, checker in endpoints:
                clear_log()
                if method == "POST":
                    response = client.post(path, data=b"cos\nsystem\n(S'calc'\ntR.")
                else:
                    response = client.get(path)
                assert response.status_code == 200, (path, response.status_code, response.data.decode("utf-8", errors="replace"))
                data = response.get_json()
                assert isinstance(data, dict), (path, data)
                assert_actions(path, expected_actions)
                if checker is not None:
                    assert checker(data), (path, data)
            """
        )
        self._run_script(script)

    def test_fastapi_example_endpoints(self) -> None:
        script = textwrap.dedent(
            r"""
            import importlib.util
            import json
            import tempfile
            import uuid
            from pathlib import Path
            from urllib.parse import quote
            from fastapi.testclient import TestClient

            log_path = Path("logs/fastapi_rasp.log")

            def clear_log():
                if log_path.exists():
                    log_path.unlink()

            def read_actions():
                if not log_path.exists():
                    return set()
                actions = set()
                for line in log_path.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        actions.add(json.loads(line).get("action"))
                return actions

            def assert_actions(path, expected):
                actions = read_actions()
                if expected:
                    for item in expected:
                        assert item in actions, (path, actions)
                else:
                    assert not actions, (path, actions)

            read_target = Path(tempfile.gettempdir()) / f"py_rasp_read_{uuid.uuid4().hex}.txt"
            read_target.write_text("secret", encoding="utf-8")
            write_target = Path(tempfile.gettempdir()) / f"py_rasp_write_{uuid.uuid4().hex}.txt"
            if write_target.exists():
                write_target.unlink()

            module_path = Path("examples/fastapi_demo/app.py").resolve()
            spec = importlib.util.spec_from_file_location("fastapi_example_app", module_path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            client = TestClient(mod.app)

            endpoints = [
                ("/", [], None),
                ("/health", [], None),
                ("/demo/cmd?cmd=whoami", ["block.command"], lambda d: d["os.popen_result"] == ""),
                ("/demo/subprocess?cmd=whoami", ["block.command"], lambda d: d["subprocess.run.stdout"] == "" and d["subprocess.check_output"] == "" and d["subprocess.getoutput"] == ""),
                ("/demo/file-read?path=" + quote(str(read_target).replace("\\", "/"), safe=""), ["block.file_read"], lambda d: d["open_content"] == "" and d["pathlib_content"] == ""),
                ("/demo/file-write?path=" + quote(str(write_target).replace("\\", "/"), safe="") + "&content=blocked", ["block.file_write"], lambda d: (d["open_write"] == "write called") and (d["pathlib_write"] == "write_text called") and (not write_target.exists())),
                ("/demo/network?host=127.0.0.1&port=65535", ["block.network"], lambda d: d["socket.connect_result"] == "None"),
                ("/demo/sql?q=admin%27%20OR%201%3D1%20--", ["block.sql_injection"], lambda d: d["connection_rows"] == 0 and d["cursor_rows"] == 0 and d["safe_parameterized_rows"] == 1),
                ("/demo/pickle", ["block.command"], lambda d: d["pickle_result"] == "0"),
                ("/demo/marshal", [], lambda d: "code object" in d["marshal_result"]),
                ("/demo/eval?expr=__import__%28%27os%27%29.system%28%27calc%27%29", ["block.code_execution"], lambda d: d["eval_result"] == "None"),
                ("/demo/archive", ["block.archive_extract"], lambda d: d["zip_extractall"] == "extractall called" and d["shutil_unpack"] == "unpack_archive called"),
                ("/demo/pathlib?path=" + quote(str(read_target).replace("\\", "/"), safe=""), ["block.file_read", "block.file_write"], lambda d: d["read_bytes"] == "bytes(0)"),
            ]

            for path, expected_actions, checker in endpoints:
                clear_log()
                response = client.get(path)
                assert response.status_code == 200, (path, response.status_code, response.text)
                data = response.json()
                assert isinstance(data, dict), (path, data)
                assert_actions(path, expected_actions)
                if checker is not None:
                    assert checker(data), (path, data)
            """
        )
        self._run_script(script)

    def test_django_example_endpoints(self) -> None:
        script = textwrap.dedent(
            r"""
            import json
            import os
            import sys
            import tempfile
            import uuid
            from pathlib import Path
            from urllib.parse import quote

            demo_root = Path("examples/django_demo").resolve()
            sys.path.insert(0, str(demo_root))
            os.environ["DJANGO_SETTINGS_MODULE"] = "rasp_demo.settings"
            import django

            django.setup()
            from django.test import Client

            log_path = Path("examples/django_demo/rasp_demo/logs/django_rasp.log")

            def clear_log():
                if log_path.exists():
                    log_path.unlink()

            def read_actions():
                if not log_path.exists():
                    return set()
                actions = set()
                for line in log_path.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        actions.add(json.loads(line).get("action"))
                return actions

            def assert_actions(path, expected):
                actions = read_actions()
                if expected:
                    for item in expected:
                        assert item in actions, (path, actions)
                else:
                    assert not actions, (path, actions)

            read_target = Path(tempfile.gettempdir()) / f"py_rasp_read_{uuid.uuid4().hex}.txt"
            read_target.write_text("secret", encoding="utf-8")
            write_target = Path(tempfile.gettempdir()) / f"py_rasp_write_{uuid.uuid4().hex}.txt"
            if write_target.exists():
                write_target.unlink()

            client = Client()
            endpoints = [
                ("/", [], None),
                ("/health", [], None),
                ("/demo/cmd?cmd=whoami", ["block.command"], lambda d: d["os.popen_result"] == ""),
                ("/demo/subprocess?cmd=whoami", ["block.command"], lambda d: d["subprocess.run.stdout"] == "" and d["subprocess.check_output"] == "" and d["subprocess.getoutput"] == ""),
                ("/demo/file-read?path=" + quote(str(read_target).replace("\\", "/"), safe=""), ["block.file_read"], lambda d: d["open_content"] == "" and d["pathlib_content"] == ""),
                ("/demo/file-write?path=" + quote(str(write_target).replace("\\", "/"), safe="") + "&content=blocked", ["block.file_write"], lambda d: (d["open_write"] == "write called") and (d["pathlib_write"] == "write_text called") and (not write_target.exists())),
                ("/demo/network?host=127.0.0.1&port=65535", ["block.network"], lambda d: d["socket.connect_result"] == "None"),
                ("/demo/sql?q=admin%27%20OR%201%3D1%20--", ["block.sql_injection"], lambda d: d["connection_rows"] == 0 and d["cursor_rows"] == 0 and d["safe_parameterized_rows"] == 1),
                ("/demo/pickle", ["block.command"], lambda d: d["pickle_result"] == "0"),
                ("/demo/marshal", [], lambda d: "code object" in d["marshal_result"]),
                ("/demo/eval?expr=__import__%28%27os%27%29.system%28%27calc%27%29", ["block.code_execution"], lambda d: d["eval_result"] == "None"),
                ("/demo/archive", ["block.archive_extract"], lambda d: d["zip_extractall"] == "extractall called" and d["shutil_unpack"] == "unpack_archive called"),
                ("/demo/pathlib?path=" + quote(str(read_target).replace("\\", "/"), safe=""), ["block.file_read", "block.file_write"], lambda d: d["read_bytes"] == "bytes(0)"),
            ]

            for path, expected_actions, checker in endpoints:
                clear_log()
                response = client.get(path)
                assert response.status_code == 200, (path, response.status_code, response.content.decode("utf-8", errors="replace"))
                data = response.json()
                assert isinstance(data, dict), (path, data)
                assert_actions(path, expected_actions)
                if checker is not None:
                    assert checker(data), (path, data)
            """
        )
        self._run_script(script)
