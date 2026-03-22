from __future__ import annotations
import json
import os
import shutil
import tempfile
from typing import Any
from py_rasp import RASP, RASPPolicy
TEST_RUNTIME_DIR = os.path.abspath('tests_runtime')
TEST_LOG_FILE = os.path.join(TEST_RUNTIME_DIR, 'mock.log')
OUTSIDE_RUNTIME_DIR = os.path.join(tempfile.gettempdir(), 'py_rasp_outside_runtime')
_INSTALLED_RASP: RASP | None = None

def ensure_runtime_dir() -> None:
    os.makedirs(TEST_RUNTIME_DIR, exist_ok=True)

def ensure_rasp_installed() -> RASP:
    global _INSTALLED_RASP
    ensure_runtime_dir()
    if _INSTALLED_RASP is None:
        policy = RASPPolicy(log_file_path=TEST_LOG_FILE, allowed_file_roots=(TEST_RUNTIME_DIR,), protected_sql_apis=('sqlite3.Connection.execute', 'sqlite3.Cursor.execute'))
        _INSTALLED_RASP = RASP(policy=policy).install()
    return _INSTALLED_RASP

def clear_log() -> None:
    ensure_runtime_dir()
    if os.path.exists(TEST_LOG_FILE):
        os.remove(TEST_LOG_FILE)

def read_log() -> list[dict[str, Any]]:
    if not os.path.exists(TEST_LOG_FILE):
        return []
    with open(TEST_LOG_FILE, 'r', encoding='utf-8') as handle:
        return [json.loads(line) for line in handle if line.strip()]

def runtime_path(*parts: str) -> str:
    ensure_runtime_dir()
    return os.path.join(TEST_RUNTIME_DIR, *parts)

def cleanup_runtime_dir() -> None:
    if os.path.isdir(TEST_RUNTIME_DIR):
        shutil.rmtree(TEST_RUNTIME_DIR, ignore_errors=True)
    if os.path.isdir(OUTSIDE_RUNTIME_DIR):
        shutil.rmtree(OUTSIDE_RUNTIME_DIR, ignore_errors=True)

def outside_runtime_path(*parts: str) -> str:
    os.makedirs(OUTSIDE_RUNTIME_DIR, exist_ok=True)
    return os.path.join(OUTSIDE_RUNTIME_DIR, *parts)
