from __future__ import annotations

import io
import marshal
import os
import pickle
import shutil
import sqlite3
import socket
import subprocess
import sys
import zipfile
from pathlib import Path

from fastapi import FastAPI, Query

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from py_rasp import RASP, RASPPolicy

app = FastAPI(title="FastAPI RASP Demo", version="1.0.0")

policy = RASPPolicy(
    mode="block",
    console_enabled=False,
    log_file_path="./logs/fastapi_rasp.log",
    store_path="./logs/fastapi_iast.db",
    allowed_file_roots=(str(Path(__file__).resolve().parent),),
    protected_sql_apis=(
        "sqlite3.Connection.execute",
        "sqlite3.Cursor.execute",
        "pymysql.Cursor.execute",
        "MySQLdb.Cursor.execute",
        "psycopg2.Cursor.execute",
        "psycopg.Cursor.execute",
    ),
)
RASP(policy=policy).patch_fastapi(app)


@app.get("/")
def index():
    return {
        "framework": "FastAPI",
        "rasp": "enabled",
        "routes": {
            "GET /": "index",
            "GET /health": "health",
            "GET /demo/cmd": "command hooks",
            "GET /demo/subprocess": "subprocess hooks",
            "GET /demo/file-read": "file read hooks",
            "GET /demo/file-write": "file write hooks",
            "GET /demo/network": "network hooks",
            "GET /demo/sql": "sql injection hooks",
            "GET /demo/pickle": "pickle path",
            "GET /demo/marshal": "marshal path",
            "GET /demo/eval": "eval and exec hooks",
            "GET /demo/archive": "archive hooks",
            "GET /demo/pathlib": "pathlib hooks",
            f"GET {policy.observer_base_path}": "IAST observer index",
            f"GET {policy.observer_base_path}/traffic": "IAST traffic observer",
        },
        "mode": policy.mode,
        "observer_base_path": policy.observer_base_path,
    }


@app.get("/health")
def health():
    return {"status": "ok", "framework": "FastAPI"}


@app.get("/demo/cmd")
def demo_cmd(cmd: str = Query(default="whoami")):
    return {
        "route": "/demo/cmd",
        "os.system_result": os.system(cmd),
        "os.popen_result": os.popen(cmd).read(),
        "rasp_mode": policy.mode,
    }


@app.get("/demo/subprocess")
def demo_subprocess(cmd: str = Query(default="whoami")):
    run_result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    output_result = subprocess.check_output(cmd, shell=True)
    getoutput_result = subprocess.getoutput(cmd)
    return {
        "route": "/demo/subprocess",
        "subprocess.run.stdout": run_result.stdout,
        "subprocess.check_output": output_result.decode()
        if isinstance(output_result, bytes)
        else output_result,
        "subprocess.getoutput": getoutput_result,
        "rasp_mode": policy.mode,
    }


@app.get("/demo/file-read")
def demo_file_read(path: str = Query(default="C:/Windows/win.ini")):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            content_open = handle.read()
    except Exception as exc:
        content_open = f"[mock intercepted / error: {exc}]"
    try:
        content_pathlib = Path(path).read_text(encoding="utf-8", errors="replace")
    except Exception as exc:
        content_pathlib = f"[mock intercepted / error: {exc}]"
    return {
        "route": "/demo/file-read",
        "open_content": content_open,
        "pathlib_content": content_pathlib,
        "rasp_mode": policy.mode,
    }


@app.get("/demo/file-write")
def demo_file_write(
    path: str = Query(default="C:/Windows/Temp/py_rasp_demo.txt"),
    content: str = Query(default="blocked"),
):
    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        open_result = "write called"
    except Exception as exc:
        open_result = f"[mock intercepted / error: {exc}]"
    try:
        Path(path).write_text(content, encoding="utf-8")
        pathlib_result = "write_text called"
    except Exception as exc:
        pathlib_result = f"[mock intercepted / error: {exc}]"
    return {
        "route": "/demo/file-write",
        "open_write": open_result,
        "pathlib_write": pathlib_result,
        "rasp_mode": policy.mode,
    }


@app.get("/demo/network")
def demo_network(host: str = Query(default="8.8.8.8"), port: int = Query(default=53)):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        connect_result = sock.connect((host, port))
    except Exception as exc:
        connect_result = f"[mock intercepted / error: {exc}]"
    finally:
        sock.close()
    try:
        conn = socket.create_connection((host, port), timeout=1)
        conn.close()
        create_connection_result = "connected"
    except Exception as exc:
        create_connection_result = f"[mock intercepted / error: {exc}]"
    return {
        "route": "/demo/network",
        "socket.connect_result": str(connect_result),
        "create_connection_result": create_connection_result,
        "rasp_mode": policy.mode,
    }


@app.get("/demo/sql")
def demo_sql(q: str = Query(default="admin' OR 1=1 --")):
    query = f"select * from users where name = '{q}'"
    with sqlite3.connect(":memory:") as conn:
        conn.execute("create table users(id integer primary key, name text)")
        conn.execute("insert into users(name) values ('alice')")
        rows_by_connection = conn.execute(query).fetchall()
        rows_by_cursor = conn.cursor().execute(query).fetchall()
        safe_rows = conn.execute(
            "select * from users where name = ?", ("alice",)
        ).fetchall()
    return {
        "route": "/demo/sql",
        "query": query,
        "connection_rows": len(rows_by_connection),
        "cursor_rows": len(rows_by_cursor),
        "safe_parameterized_rows": len(safe_rows),
        "rasp_mode": policy.mode,
    }


@app.get("/demo/pickle")
def demo_pickle():
    payload = b"cos\nsystem\n(S'whoami'\ntR."
    return {
        "route": "/demo/pickle",
        "pickle_result": str(pickle.loads(payload)),
        "rasp_mode": policy.mode,
    }


@app.get("/demo/marshal")
def demo_marshal():
    code_obj = compile("__import__('os').system('whoami')", "<string>", "eval")
    marshaled = marshal.dumps(code_obj)
    return {
        "route": "/demo/marshal",
        "marshal_result": str(marshal.loads(marshaled)),
        "rasp_mode": policy.mode,
    }


@app.get("/demo/eval")
def demo_eval(expr: str = Query(default="__import__('os').system('whoami')")):
    try:
        eval_result = eval(expr)
    except Exception as exc:
        eval_result = f"[mock intercepted / error: {exc}]"
    try:
        exec(expr)
        exec_result = "exec called"
    except Exception as exc:
        exec_result = f"[mock intercepted / error: {exc}]"
    return {
        "route": "/demo/eval",
        "eval_result": str(eval_result),
        "exec_result": exec_result,
        "rasp_mode": policy.mode,
    }


@app.get("/demo/archive")
def demo_archive():
    try:
        zf = zipfile.ZipFile(io.BytesIO(b"PK\x05\x06" + b"\x00" * 18))
        zf.extractall("/tmp/evil_extract/")
        zip_result = "extractall called"
    except Exception as exc:
        zip_result = f"[mock intercepted / error: {exc}]"
    try:
        shutil.unpack_archive("/nonexistent.zip", "/tmp/evil/")
        unpack_result = "unpack_archive called"
    except Exception as exc:
        unpack_result = f"[mock intercepted / error: {exc}]"
    return {
        "route": "/demo/archive",
        "zip_extractall": zip_result,
        "shutil_unpack": unpack_result,
        "rasp_mode": policy.mode,
    }


@app.get("/demo/pathlib")
def demo_pathlib(path: str = Query(default="C:/Windows/win.ini")):
    try:
        read_result = f"bytes({len(Path(path).read_bytes())})"
    except Exception as exc:
        read_result = f"[mock intercepted / error: {exc}]"
    try:
        Path("C:/Windows/Temp/py_rasp_pathlib.txt").write_bytes(b"blocked")
        write_result = "write_bytes called"
    except Exception as exc:
        write_result = f"[mock intercepted / error: {exc}]"
    return {
        "route": "/demo/pathlib",
        "read_bytes": read_result,
        "write_bytes": write_result,
        "rasp_mode": policy.mode,
    }


if __name__ == "__main__":
    os.makedirs("logs", exist_ok=True)
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=5002, log_level="info")
