from __future__ import annotations

import os
import sys
import importlib
from pathlib import Path

from django.apps import AppConfig

PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


class RaspDemoConfig(AppConfig):
    name = "rasp_demo"
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self) -> None:
        from py_rasp import RASP, RASPPolicy

        importlib.import_module("rasp_demo.urls")
        policy = RASPPolicy(
            mode="block",
            log_file_path=os.path.join(
                os.path.dirname(__file__), "logs", "django_rasp.log"
            ),
            allowed_file_roots=(str(PROJECT_ROOT / "examples" / "django_demo"),),
            protected_sql_apis=(
                "sqlite3.Connection.execute",
                "sqlite3.Cursor.execute",
                "pymysql.Cursor.execute",
                "MySQLdb.Cursor.execute",
                "psycopg2.Cursor.execute",
                "psycopg.Cursor.execute",
            ),
        )
        RASP(policy=policy).install()
