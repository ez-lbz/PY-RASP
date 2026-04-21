from __future__ import annotations
import builtins
import ctypes
import importlib
import io
import os
import pathlib
import shutil
import socket
import sqlite3
import subprocess
import tarfile
import threading
import zipfile
from typing import Any
from .hook_mixins.archive import ArchiveHookMixin
from .hook_mixins.filesystem import FileSystemHookMixin
from .hook_mixins.processes import ProcessHookMixin
from .hook_mixins.runtime import RuntimeHookMixin
from .hook_mixins.sql import SQLHookMixin
from .hook_runtime import HookRuntime
from .logger import BlockEventLogger
from .policy import RASPPolicy
from .store import IASTStore
from .tracer import RequestTracer

_ORIGINAL_BUILTINS_OPEN = builtins.open


class HookManager(
    FileSystemHookMixin,
    ProcessHookMixin,
    ArchiveHookMixin,
    RuntimeHookMixin,
    SQLHookMixin,
):
    def __init__(self, policy: RASPPolicy, tracer: RequestTracer) -> None:
        self.policy = policy
        self.tracer = tracer
        self._installed = False
        self._lock = threading.Lock()
        self._originals: dict[tuple[Any, str], Any] = {}
        logger = BlockEventLogger(policy.log_file_path, _ORIGINAL_BUILTINS_OPEN)
        self.store = IASTStore(policy.store_path)
        self.runtime = HookRuntime(
            policy=policy, tracer=tracer, logger=logger, store=self.store
        )

    def install(self) -> None:
        with self._lock:
            if self._installed:
                return
            self._install_filesystem_hooks()
            self._install_process_hooks()
            self._install_archive_hooks()
            self._install_runtime_hooks()
            self._install_sql_hooks()
            self._installed = True

    def _patch(self, module: Any, name: str, value: Any) -> None:
        self._originals[module, name] = getattr(module, name)
        setattr(module, name, value)

    def _install_filesystem_hooks(self) -> None:
        self._patch(builtins, "open", self._wrap_open(builtins.open))
        self._patch(io, "open", self._wrap_io_open(io.open))
        self._patch(os, "open", self._wrap_os_open(os.open))
        self._patch(
            pathlib.Path, "read_text", self._wrap_path_read_text(pathlib.Path.read_text)
        )
        self._patch(
            pathlib.Path,
            "read_bytes",
            self._wrap_path_read_bytes(pathlib.Path.read_bytes),
        )
        self._patch(
            pathlib.Path,
            "write_text",
            self._wrap_path_write_text(pathlib.Path.write_text),
        )
        self._patch(
            pathlib.Path,
            "write_bytes",
            self._wrap_path_write_bytes(pathlib.Path.write_bytes),
        )
        self._patch(shutil, "copyfile", self._wrap_shutil_copyfile(shutil.copyfile))
        self._patch(shutil, "copy", self._wrap_shutil_copy(shutil.copy))
        self._patch(shutil, "copy2", self._wrap_shutil_copy2(shutil.copy2))
        self._patch(shutil, "move", self._wrap_shutil_move(shutil.move))

    def _install_process_hooks(self) -> None:
        self._patch(os, "system", self._wrap_os_system(os.system))
        self._patch(os, "popen", self._wrap_os_popen(os.popen))
        self._patch_spawn_functions()
        self._patch_exec_functions()
        self._patch(subprocess, "Popen", self._make_popen_class(subprocess.Popen))
        self._patch(subprocess, "run", self._wrap_run(subprocess.run))
        self._patch(subprocess, "call", self._wrap_call(subprocess.call))
        self._patch(
            subprocess, "check_call", self._wrap_check_call(subprocess.check_call)
        )
        self._patch(
            subprocess, "check_output", self._wrap_check_output(subprocess.check_output)
        )
        self._patch(subprocess, "getoutput", self._wrap_getoutput(subprocess.getoutput))
        self._patch(
            subprocess,
            "getstatusoutput",
            self._wrap_getstatusoutput(subprocess.getstatusoutput),
        )
        self._patch_low_level_process_sinks()

    def _install_archive_hooks(self) -> None:
        self._patch(
            shutil, "unpack_archive", self._wrap_unpack_archive(shutil.unpack_archive)
        )
        self._patch(
            zipfile.ZipFile, "extract", self._wrap_zip_extract(zipfile.ZipFile.extract)
        )
        self._patch(
            zipfile.ZipFile,
            "extractall",
            self._wrap_zip_extractall(zipfile.ZipFile.extractall),
        )
        self._patch(
            tarfile.TarFile, "extract", self._wrap_tar_extract(tarfile.TarFile.extract)
        )
        self._patch(
            tarfile.TarFile,
            "extractall",
            self._wrap_tar_extractall(tarfile.TarFile.extractall),
        )

    def _install_runtime_hooks(self) -> None:
        self._patch(builtins, "eval", self._wrap_eval(builtins.eval))
        self._patch(builtins, "exec", self._wrap_exec(builtins.exec))
        self._patch(builtins, "__import__", self._wrap_import(builtins.__import__))
        self._patch(
            importlib,
            "import_module",
            self._wrap_import_module(importlib.import_module),
        )
        self._patch(
            ctypes, "CDLL", self._wrap_native_loader("ctypes.CDLL", ctypes.CDLL)
        )
        self._patch(
            ctypes, "PyDLL", self._wrap_native_loader("ctypes.PyDLL", ctypes.PyDLL)
        )
        if hasattr(ctypes, "WinDLL"):
            self._patch(
                ctypes,
                "WinDLL",
                self._wrap_native_loader("ctypes.WinDLL", ctypes.WinDLL),
            )
        if hasattr(ctypes, "OleDLL"):
            self._patch(
                ctypes,
                "OleDLL",
                self._wrap_native_loader("ctypes.OleDLL", ctypes.OleDLL),
            )
        self._patch(
            socket.socket, "connect", self._wrap_socket_connect(socket.socket.connect)
        )
        self._patch(
            socket.socket,
            "connect_ex",
            self._wrap_socket_connect_ex(socket.socket.connect_ex),
        )
        self._patch(
            socket,
            "create_connection",
            self._wrap_create_connection(socket.create_connection),
        )

    def _install_sql_hooks(self) -> None:
        self._patch(
            sqlite3, "connect", self._wrap_dbapi_connect("sqlite3", sqlite3.connect)
        )
        optional_connectors: tuple[tuple[str, str, str], ...] = (
            ("pymysql", "connect", "pymysql"),
            ("MySQLdb", "connect", "MySQLdb"),
            ("psycopg2", "connect", "psycopg2"),
            ("psycopg", "connect", "psycopg"),
        )
        for module_name, connect_name, db_label in optional_connectors:
            try:
                module = importlib.import_module(module_name)
            except ImportError:
                continue
            if hasattr(module, connect_name):
                self._patch(
                    module,
                    connect_name,
                    self._wrap_dbapi_connect(db_label, getattr(module, connect_name)),
                )
