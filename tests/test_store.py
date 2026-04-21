from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest

from py_rasp.context import enter_request_scope, exit_request_scope
from py_rasp.hook_runtime import HookRuntime
from py_rasp.logger import BlockEventLogger
from py_rasp.policy import RASPPolicy
from py_rasp.store import IASTStore
from py_rasp.tracer import RequestTracer
from tests.test_support import clear_store


class StoreBehaviorTest(unittest.TestCase):
    def setUp(self) -> None:
        clear_store()

    def test_store_creates_db_file_on_init(self) -> None:
        with tempfile.TemporaryDirectory(prefix="py_rasp_store_init_") as temp_dir:
            db_path = os.path.join(temp_dir, "iast_init.db")
            self.assertFalse(os.path.exists(db_path))

            store = IASTStore(db_path)
            try:
                self.assertTrue(os.path.exists(db_path))
                conn = sqlite3.connect(db_path)
                try:
                    table_names = {
                        row[0]
                        for row in conn.execute(
                            "select name from sqlite_master where type='table'"
                        ).fetchall()
                    }
                finally:
                    conn.close()
                self.assertIn("requests", table_names)
                self.assertIn("events", table_names)
                self.assertIn("findings", table_names)
            finally:
                store.close()

    def test_event_record_auto_persists_request_row(self) -> None:
        with tempfile.TemporaryDirectory(prefix="py_rasp_store_runtime_") as temp_dir:
            db_path = os.path.join(temp_dir, "runtime_iast.db")
            log_path = os.path.join(temp_dir, "runtime.log")
            policy = RASPPolicy(
                mode="observe", store_path=db_path, log_file_path=log_path
            )
            store = IASTStore(db_path)
            runtime = HookRuntime(
                policy=policy,
                tracer=RequestTracer(capture_trace_calls=False),
                logger=BlockEventLogger(log_path, open),
                store=store,
            )

            token = enter_request_scope(
                framework="unit",
                method="GET",
                path="/store-test",
                request_inputs=("whoami",),
            )
            try:
                runtime.record_hook(
                    "hook.command",
                    {
                        "api": "os.system",
                        "command": "whoami",
                        "target": "whoami",
                    },
                )
            finally:
                exit_request_scope(token)
                store.close()

            conn = sqlite3.connect(db_path)
            try:
                req_count = conn.execute("select count(*) from requests").fetchone()[0]
                evt_count = conn.execute("select count(*) from events").fetchone()[0]
                orphan_event_count = conn.execute(
                    """
                    select count(*)
                    from events e
                    left join requests r on e.request_id = r.request_id
                    where r.request_id is null
                    """
                ).fetchone()[0]
            finally:
                conn.close()

            self.assertGreaterEqual(req_count, 1)
            self.assertGreaterEqual(evt_count, 1)
            self.assertEqual(orphan_event_count, 0)
