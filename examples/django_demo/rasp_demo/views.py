from __future__ import annotations

import io
import marshal
import os
import pickle
import shutil
import sqlite3
import socket
import subprocess
import zipfile
from pathlib import Path

from django.http import JsonResponse


def index(_request):
    return JsonResponse(
        {
            "framework": "Django",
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
            },
        }
    )


def health(_request):
    return JsonResponse({"status": "ok", "framework": "Django"})


def demo_cmd(request):
    cmd = request.GET.get("cmd", "whoami")
    return JsonResponse(
        {
            "route": "/demo/cmd",
            "os.system_result": os.system(cmd),
            "os.popen_result": os.popen(cmd).read(),
            "rasp_blocked": True,
        }
    )


def demo_subprocess(request):
    cmd = request.GET.get("cmd", "whoami")
    run_result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    output_result = subprocess.check_output(cmd, shell=True)
    getoutput_result = subprocess.getoutput(cmd)
    return JsonResponse(
        {
            "route": "/demo/subprocess",
            "subprocess.run.stdout": run_result.stdout,
            "subprocess.check_output": output_result.decode() if isinstance(output_result, bytes) else output_result,
            "subprocess.getoutput": getoutput_result,
            "rasp_blocked": True,
        }
    )


def demo_file_read(request):
    path = request.GET.get("path", "C:/Windows/win.ini")
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            content_open = handle.read()
    except Exception as exc:
        content_open = f"[mock intercepted / error: {exc}]"
    try:
        content_pathlib = Path(path).read_text(encoding="utf-8", errors="replace")
    except Exception as exc:
        content_pathlib = f"[mock intercepted / error: {exc}]"
    return JsonResponse(
        {
            "route": "/demo/file-read",
            "open_content": content_open,
            "pathlib_content": content_pathlib,
            "rasp_blocked": True,
        }
    )


def demo_file_write(request):
    path = request.GET.get("path", "C:/Windows/Temp/py_rasp_demo.txt")
    content = request.GET.get("content", "blocked")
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
    return JsonResponse(
        {
            "route": "/demo/file-write",
            "open_write": open_result,
            "pathlib_write": pathlib_result,
            "rasp_blocked": True,
        }
    )


def demo_network(request):
    host = request.GET.get("host", "8.8.8.8")
    port = int(request.GET.get("port", "53"))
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
    return JsonResponse(
        {
            "route": "/demo/network",
            "socket.connect_result": str(connect_result),
            "create_connection_result": create_connection_result,
            "rasp_blocked": True,
        }
    )


def demo_sql(request):
    user_input = request.GET.get("q", "admin' OR 1=1 --")
    query = f"select * from users where name = '{user_input}'"
    with sqlite3.connect(":memory:") as conn:
        conn.execute("create table users(id integer primary key, name text)")
        conn.execute("insert into users(name) values ('alice')")
        rows_by_connection = conn.execute(query).fetchall()
        rows_by_cursor = conn.cursor().execute(query).fetchall()
        safe_rows = conn.execute("select * from users where name = ?", ("alice",)).fetchall()
    return JsonResponse(
        {
            "route": "/demo/sql",
            "query": query,
            "connection_rows": len(rows_by_connection),
            "cursor_rows": len(rows_by_cursor),
            "safe_parameterized_rows": len(safe_rows),
            "rasp_blocked": True,
        }
    )


def demo_pickle(_request):
    payload = b"cos\nsystem\n(S'calc'\ntR."
    return JsonResponse(
        {
            "route": "/demo/pickle",
            "pickle_result": str(pickle.loads(payload)),
            "rasp_blocked": True,
        }
    )


def demo_marshal(_request):
    code_obj = compile("__import__('os').system('calc')", "<string>", "eval")
    marshaled = marshal.dumps(code_obj)
    return JsonResponse(
        {
            "route": "/demo/marshal",
            "marshal_result": str(marshal.loads(marshaled)),
            "rasp_blocked": True,
        }
    )


def demo_eval(request):
    expr = request.GET.get("expr", "__import__('os').system('calc')")
    try:
        eval_result = eval(expr)
    except Exception as exc:
        eval_result = f"[mock intercepted / error: {exc}]"
    try:
        exec(expr)
        exec_result = "exec called"
    except Exception as exc:
        exec_result = f"[mock intercepted / error: {exc}]"
    return JsonResponse(
        {
            "route": "/demo/eval",
            "eval_result": str(eval_result),
            "exec_result": exec_result,
            "rasp_blocked": True,
        }
    )


def demo_archive(_request):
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
    return JsonResponse(
        {
            "route": "/demo/archive",
            "zip_extractall": zip_result,
            "shutil_unpack": unpack_result,
            "rasp_blocked": True,
        }
    )


def demo_pathlib(request):
    path = request.GET.get("path", "C:/Windows/win.ini")
    try:
        read_result = f"bytes({len(Path(path).read_bytes())})"
    except Exception as exc:
        read_result = f"[mock intercepted / error: {exc}]"
    try:
        Path("C:/Windows/Temp/py_rasp_pathlib.txt").write_bytes(b"blocked")
        write_result = "write_bytes called"
    except Exception as exc:
        write_result = f"[mock intercepted / error: {exc}]"
    return JsonResponse(
        {
            "route": "/demo/pathlib",
            "read_bytes": read_result,
            "write_bytes": write_result,
            "rasp_blocked": True,
        }
    )
