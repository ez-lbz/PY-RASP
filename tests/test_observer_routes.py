from __future__ import annotations

import importlib
import os
import sys
import tempfile
import types
import unittest
import uuid
from typing import Any
from starlette.requests import Request

from py_rasp import RASP, RASPPolicy


class ObserverRoutesTest(unittest.TestCase):
    @staticmethod
    def _optional_import(name: str):
        try:
            return importlib.import_module(name)
        except ImportError:
            return None

    def test_token_is_8_lowercase_letters(self) -> None:
        policy = RASPPolicy(observer_token=None)
        rasp = RASP(policy=policy)
        self.assertRegex(rasp.policy.observer_token or "", r"^[a-z]{8}$")
        self.assertRegex(
            rasp.policy.observer_base_path or "", r"^/[A-Za-z0-9_\-]+_[a-z]{8}$"
        )

    def test_flask_observer_routes_available(self) -> None:
        flask_mod = self._optional_import("flask")
        if flask_mod is None:
            self.skipTest("flask is not installed")

        store_path = os.path.join(
            tempfile.gettempdir(), f"py_rasp_observer_flask_{uuid.uuid4().hex}.db"
        )
        app = flask_mod.Flask(__name__)

        @app.get("/ping")
        def ping():
            return {"ok": True}

        @app.get("/sink")
        def sink():
            with open(__file__, "r", encoding="utf-8") as handle:
                return {"size": len(handle.read(16))}

        policy = RASPPolicy(
            mode="observe",
            observer_token="abcdefgh",
            console_enabled=False,
            store_path=store_path,
        )
        rasp = RASP(policy=policy).patch_flask(app)
        base = rasp.policy.observer_base_path
        self.assertEqual(base, "/_iast_abcdefgh")

        client = app.test_client()
        response = client.get(base)
        self.assertEqual(response.status_code, 200)
        text = response.get_data(as_text=True)
        self.assertIn("PY-RASP IAST Observer", text)
        self.assertIn(base, text)

        summary = client.get(f"{base}/summary")
        self.assertEqual(summary.status_code, 200)
        summary_json = summary.get_json()
        self.assertIn("total_requests", summary_json)
        self.assertEqual(summary_json.get("total_requests"), 0)

        report_missing = client.post(f"{base}/events/not-found/report")
        self.assertEqual(report_missing.status_code, 404)

        ping_resp = client.get("/ping")
        self.assertEqual(ping_resp.status_code, 200)

        traffic = client.get(f"{base}/traffic")
        self.assertEqual(traffic.status_code, 200)
        items = traffic.get_json().get("items", [])
        self.assertTrue(items)
        request_id = items[0]["request_id"]
        replay = client.post(f"{base}/requests/{request_id}/replay")
        self.assertEqual(replay.status_code, 200)
        self.assertTrue(replay.get_json().get("replayed"))

    def test_fastapi_observer_routes_available(self) -> None:
        fastapi_mod = self._optional_import("fastapi")
        testclient_mod = self._optional_import("fastapi.testclient")
        if fastapi_mod is None or testclient_mod is None:
            self.skipTest("fastapi is not installed")

        store_path = os.path.join(
            tempfile.gettempdir(), f"py_rasp_observer_fastapi_{uuid.uuid4().hex}.db"
        )
        app = fastapi_mod.FastAPI()

        @app.post("/upload")
        async def upload(request: Request):
            body = await request.body()
            return {
                "content_type": request.headers.get("content-type"),
                "body_size": len(body),
            }

        @app.get("/ping")
        def ping():
            return {"ok": True}

        @app.get("/sink")
        def sink():
            with open(__file__, "r", encoding="utf-8") as handle:
                return {"size": len(handle.read(16))}

        policy = RASPPolicy(
            mode="observe",
            observer_token="zxywvuts",
            console_enabled=False,
            store_path=store_path,
        )
        rasp = RASP(policy=policy).patch_fastapi(app)
        base = rasp.policy.observer_base_path
        self.assertEqual(base, "/_iast_zxywvuts")

        client = testclient_mod.TestClient(app)
        index = client.get(base)
        self.assertEqual(index.status_code, 200)
        self.assertIn("PY-RASP IAST Observer", index.text)
        self.assertIn(base, index.text)

        traffic = client.get(f"{base}/traffic")
        self.assertEqual(traffic.status_code, 200)
        payload = traffic.json()
        self.assertIn("items", payload)
        self.assertIn("total", payload)
        self.assertEqual(payload.get("total"), 0)

        summary = client.get(f"{base}/summary")
        self.assertEqual(summary.status_code, 200)
        self.assertEqual(summary.json().get("total_requests"), 0)

        ping = client.get("/ping")
        self.assertEqual(ping.status_code, 200)

        sink_resp = client.get("/sink")
        self.assertEqual(sink_resp.status_code, 200)

        upload = client.post(
            "/upload",
            files={"file": ("a.txt", b"alpha-beta", "text/plain")},
        )
        self.assertEqual(upload.status_code, 200)

        traffic_after_ping = client.get(f"{base}/traffic")
        self.assertEqual(traffic_after_ping.status_code, 200)
        traffic_payload = traffic_after_ping.json()
        self.assertGreaterEqual(traffic_payload.get("total", 0), 1)
        total_before_stale = traffic_payload.get("total", 0)
        first_request_id = traffic_payload["items"][0]["request_id"]

        detail_html = client.get(f"{base}/requests/{first_request_id}")
        self.assertEqual(detail_html.status_code, 200)
        self.assertIn("Request Detail", detail_html.text)
        self.assertIn(first_request_id, detail_html.text)
        self.assertIn("Replay Request", detail_html.text)
        self.assertIn("Generate & Download All", detail_html.text)
        self.assertIn("Generate & Download", detail_html.text)

        detail_json = client.get(f"{base}/requests/{first_request_id}/json")
        self.assertEqual(detail_json.status_code, 200)
        self.assertEqual(detail_json.json()["request"]["request_id"], first_request_id)

        events_resp = client.get(f"{base}/events")
        self.assertEqual(events_resp.status_code, 200)
        hook_events = [
            item
            for item in events_resp.json().get("items", [])
            if str(item.get("action", "")).startswith("hook.")
        ]
        self.assertTrue(hook_events)
        event_id = hook_events[0]["event_id"]

        report_resp = client.post(f"{base}/events/{event_id}/report")
        self.assertEqual(report_resp.status_code, 200)
        report_payload = report_resp.json()
        self.assertIn("markdown", report_payload)
        self.assertIn("# Vulnerability Analysis Report", report_payload["markdown"])

        replay = client.post(f"{base}/requests/{first_request_id}/replay")
        self.assertEqual(replay.status_code, 200)
        replay_payload = replay.json()
        self.assertTrue(replay_payload.get("replayed"))
        self.assertIn("response", replay_payload)
        self.assertIn("http_packet", replay_payload.get("response", {}))

        stale = client.get("/_iast_deadbeef/traffic")
        self.assertEqual(stale.status_code, 404)

        summary_after = client.get(f"{base}/summary")
        self.assertEqual(summary_after.status_code, 200)
        self.assertEqual(
            summary_after.json().get("total_requests"),
            total_before_stale + 1,
        )

        traffic_latest = client.get(f"{base}/traffic")
        upload_rows = [
            item
            for item in traffic_latest.json().get("items", [])
            if item.get("path") == "/upload"
        ]
        self.assertTrue(upload_rows)
        upload_request_id = upload_rows[0]["request_id"]
        upload_replay = client.post(f"{base}/requests/{upload_request_id}/replay")
        self.assertEqual(upload_replay.status_code, 200)
        upload_payload = upload_replay.json()
        self.assertIn(
            "content_type", upload_payload.get("response", {}).get("body_preview", "")
        )
        self.assertIn(
            "multipart/form-data",
            upload_payload.get("response", {}).get("body_preview", ""),
        )

    def test_django_observer_routes_available(self) -> None:
        django_mod = self._optional_import("django")
        django_conf = self._optional_import("django.conf")
        django_test = self._optional_import("django.test")
        django_urls = self._optional_import("django.urls")
        django_http = self._optional_import("django.http")
        if (
            django_mod is None
            or django_conf is None
            or django_test is None
            or django_urls is None
            or django_http is None
        ):
            self.skipTest("django is not installed")

        store_path = os.path.join(
            tempfile.gettempdir(), f"py_rasp_observer_django_{uuid.uuid4().hex}.db"
        )
        policy = RASPPolicy(
            mode="observe",
            observer_token="mnbvcxza",
            console_enabled=False,
            store_path=store_path,
        )
        rasp = RASP(policy=policy).install()
        base = rasp.policy.observer_base_path
        self.assertEqual(base, "/_iast_mnbvcxza")

        module_name = "tests.django_observer_urls"
        urls_module = types.ModuleType(module_name)
        setattr(
            urls_module,
            "urlpatterns",
            [
                django_urls.path(
                    "ok", lambda _request: django_http.JsonResponse({"ok": True})
                )
            ],
        )
        sys.modules[module_name] = urls_module

        settings = django_conf.settings
        if not settings.configured:
            settings.configure(
                SECRET_KEY="observer-test",
                ROOT_URLCONF=module_name,
                ALLOWED_HOSTS=["testserver"],
                MIDDLEWARE=["py_rasp.frameworks.DjangoRASPTracerMiddleware"],
                INSTALLED_APPS=[],
                DATABASES={
                    "default": {
                        "ENGINE": "django.db.backends.sqlite3",
                        "NAME": ":memory:",
                    }
                },
            )
            django_mod.setup()
        else:
            settings.ROOT_URLCONF = module_name
            settings.MIDDLEWARE = ["py_rasp.frameworks.DjangoRASPTracerMiddleware"]

        client = django_test.Client()
        ok_resp = client.get("/ok")
        self.assertEqual(ok_resp.status_code, 200)

        index = client.get(base)
        self.assertEqual(index.status_code, 200)
        self.assertIn("PY-RASP IAST Observer", index.content.decode("utf-8"))
        summary = client.get(f"{base}/summary")
        self.assertEqual(summary.status_code, 200)
        payload = summary.json()
        self.assertIn("total_requests", payload)
        self.assertGreaterEqual(payload.get("total_requests", 0), 1)

        report_missing = client.post(f"{base}/events/not-found/report")
        self.assertEqual(report_missing.status_code, 404)

        traffic = client.get(f"{base}/traffic")
        self.assertEqual(traffic.status_code, 200)
        traffic_items = traffic.json().get("items", [])
        self.assertTrue(traffic_items)
        request_id = traffic_items[0]["request_id"]
        replay = client.post(f"{base}/requests/{request_id}/replay")
        self.assertEqual(replay.status_code, 200)
        self.assertTrue(replay.json().get("replayed"))
