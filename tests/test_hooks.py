from __future__ import annotations
import ctypes
import importlib
import io
import os
import pathlib
import sqlite3
import shutil
import socket
import subprocess
import tarfile
import threading
import unittest
import zipfile
from py_rasp.context import enter_request_scope, exit_request_scope
from tests.test_support import clear_log, cleanup_runtime_dir, ensure_rasp_installed, outside_runtime_path, read_log, runtime_path

class HookCoverageTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        ensure_rasp_installed()

    @classmethod
    def tearDownClass(cls) -> None:
        cleanup_runtime_dir()

    def setUp(self) -> None:
        clear_log()

    def _assert_logged(self, action: str, api: str | None=None) -> None:
        logs = read_log()
        self.assertTrue(logs, 'expected at least one mock log entry')
        matched = False
        for item in logs:
            if item['action'] != action:
                continue
            if api is None or item['payload'].get('api') == api:
                matched = True
                break
        self.assertTrue(matched, f'expected {action} log for {api!r}, got {logs!r}')

    def _in_request(self, fn, request_inputs: tuple[str, ...]=()):
        token = enter_request_scope('test', 'GET', '/hooks', request_inputs=request_inputs)
        try:
            return fn()
        finally:
            exit_request_scope(token)

    def _start_server(self) -> tuple[socket.socket, int]:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(('127.0.0.1', 0))
        server.listen(1)
        return (server, server.getsockname()[1])

    def test_open_is_mocked(self) -> None:
        path = outside_runtime_path('read_target.txt')
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write('secret')

        def action():
            with open(path, 'r', encoding='utf-8') as handle:
                return handle.read()
        self.assertEqual(self._in_request(action), '')
        self._assert_logged('block.file_read')

    def test_io_open_is_mocked(self) -> None:
        path = outside_runtime_path('io_read_target.txt')
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write('secret')

        def action():
            with io.open(path, 'r', encoding='utf-8') as handle:
                return handle.read()
        self.assertEqual(self._in_request(action), '')
        self._assert_logged('block.file_read', 'io.open')

    def test_os_open_is_mocked_for_read(self) -> None:
        path = outside_runtime_path('os_open_read.txt')
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write('secret')

        def action():
            fd = os.open(path, os.O_RDONLY)
            try:
                return os.read(fd, 32)
            finally:
                os.close(fd)
        self.assertEqual(self._in_request(action), b'')
        self._assert_logged('block.file_read', 'os.open')

    def test_os_open_is_mocked_for_write(self) -> None:
        path = outside_runtime_path('os_open_write.txt')

        def action():
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
            try:
                return os.write(fd, b'blocked')
            finally:
                os.close(fd)
        self.assertEqual(self._in_request(action), len(b'blocked'))
        self.assertFalse(os.path.exists(path))
        self._assert_logged('block.file_write', 'os.open')

    def test_os_system_is_mocked(self) -> None:
        self.assertEqual(self._in_request(lambda: os.system('whoami')), 0)
        self._assert_logged('block.command', 'os.system')

    def test_os_popen_is_mocked(self) -> None:
        self.assertEqual(self._in_request(lambda: os.popen('whoami').read()), '')
        self._assert_logged('block.command', 'os.popen')

    def test_os_spawnv_is_mocked(self) -> None:
        if not hasattr(os, 'spawnv'):
            self.skipTest('spawnv not available')
        mode = getattr(os, 'P_NOWAIT', getattr(os, 'P_WAIT', 0))
        result = self._in_request(lambda: os.spawnv(mode, 'cmd', ['cmd', '/c', 'echo', 'hello']))
        self.assertEqual(result, 0)
        self._assert_logged('block.command', 'os.spawnv')

    def test_os_execv_is_mocked(self) -> None:
        if not hasattr(os, 'execv'):
            self.skipTest('execv not available')
        result = self._in_request(lambda: os.execv('cmd', ['cmd', '/c', 'echo', 'hello']))
        self.assertEqual(result, 0)
        self._assert_logged('block.command', 'os.execv')

    def test_subprocess_popen_is_mocked(self) -> None:
        proc = self._in_request(lambda: subprocess.Popen(['cmd', '/c', 'echo', 'hello'], stdout=subprocess.PIPE))
        stdout, stderr = proc.communicate()
        self.assertEqual(stdout, b'')
        self.assertEqual(stderr, b'')
        self._assert_logged('block.command', 'subprocess.Popen')

    def test_subprocess_popen_remains_inheritable(self) -> None:

        class DerivedPopen(subprocess.Popen):
            pass
        self.assertTrue(issubclass(DerivedPopen, subprocess.Popen))

    def test_subprocess_run_is_mocked(self) -> None:
        proc = self._in_request(lambda: subprocess.run(['cmd', '/c', 'echo', 'hello'], capture_output=True, text=True))
        self.assertEqual(proc.stdout, '')
        self.assertEqual(proc.stderr, '')
        self._assert_logged('block.command', 'subprocess.run')

    def test_subprocess_call_is_mocked(self) -> None:
        self.assertEqual(self._in_request(lambda: subprocess.call(['cmd', '/c', 'echo', 'hello'])), 0)
        self._assert_logged('block.command', 'subprocess.call')

    def test_subprocess_check_call_is_mocked(self) -> None:
        self.assertEqual(self._in_request(lambda: subprocess.check_call(['cmd', '/c', 'echo', 'hello'])), 0)
        self._assert_logged('block.command', 'subprocess.check_call')

    def test_subprocess_check_output_is_mocked(self) -> None:
        self.assertEqual(self._in_request(lambda: subprocess.check_output(['cmd', '/c', 'echo', 'hello'], text=True)), '')
        self._assert_logged('block.command', 'subprocess.check_output')

    def test_subprocess_getoutput_is_mocked(self) -> None:
        self.assertEqual(self._in_request(lambda: subprocess.getoutput('whoami')), '')
        self._assert_logged('block.command', 'subprocess.getoutput')

    def test_subprocess_getstatusoutput_is_mocked(self) -> None:
        self.assertEqual(self._in_request(lambda: subprocess.getstatusoutput('whoami')), (0, ''))
        self._assert_logged('block.command', 'subprocess.getstatusoutput')

    def test_winapi_create_process_is_mocked(self) -> None:
        try:
            import _winapi
        except ImportError:
            self.skipTest('_winapi not available')

        def action():
            startup = subprocess.STARTUPINFO()
            return _winapi.CreateProcess(None, 'cmd /c echo hello', None, None, 0, 0, None, None, startup)
        self.assertEqual(self._in_request(action), (0, 0, 0, 0))
        self._assert_logged('block.command', '_winapi.CreateProcess')

    def test_path_read_text_is_mocked(self) -> None:
        path = pathlib.Path(outside_runtime_path('path_read.txt'))
        path.write_text('secret', encoding='utf-8')
        self.assertEqual(self._in_request(lambda: path.read_text(encoding='utf-8')), '')
        self._assert_logged('block.file_read', 'pathlib.Path.read_text')

    def test_path_read_bytes_is_mocked(self) -> None:
        path = pathlib.Path(outside_runtime_path('path_read_bytes.bin'))
        path.write_bytes(b'secret')
        self.assertEqual(self._in_request(lambda: path.read_bytes()), b'')
        self._assert_logged('block.file_read', 'pathlib.Path.read_bytes')

    def test_path_write_text_is_mocked(self) -> None:
        path = pathlib.Path(outside_runtime_path('path_write.txt'))
        self.assertEqual(self._in_request(lambda: path.write_text('blocked', encoding='utf-8')), len('blocked'))
        self.assertFalse(path.exists())
        self._assert_logged('block.file_write', 'pathlib.Path.write_text')

    def test_path_write_bytes_is_mocked(self) -> None:
        path = pathlib.Path(outside_runtime_path('path_write.bin'))
        self.assertEqual(self._in_request(lambda: path.write_bytes(b'blocked')), len(b'blocked'))
        self.assertFalse(path.exists())
        self._assert_logged('block.file_write', 'pathlib.Path.write_bytes')

    def test_shutil_copyfile_is_mocked(self) -> None:
        src = runtime_path('copyfile_src.txt')
        dst = outside_runtime_path('copyfile_dst.txt')
        with open(src, 'w', encoding='utf-8') as handle:
            handle.write('payload')
        self.assertEqual(self._in_request(lambda: shutil.copyfile(src, dst)), dst)
        self.assertFalse(os.path.exists(dst))
        self._assert_logged('block.file_write', 'shutil.copyfile')

    def test_shutil_copy_is_mocked(self) -> None:
        src = runtime_path('copy_src.txt')
        dst = outside_runtime_path('copy_dst.txt')
        with open(src, 'w', encoding='utf-8') as handle:
            handle.write('payload')
        self.assertEqual(self._in_request(lambda: shutil.copy(src, dst)), dst)
        self.assertFalse(os.path.exists(dst))
        self._assert_logged('block.file_write', 'shutil.copy')

    def test_shutil_copy2_is_mocked(self) -> None:
        src = runtime_path('copy2_src.txt')
        dst = outside_runtime_path('copy2_dst.txt')
        with open(src, 'w', encoding='utf-8') as handle:
            handle.write('payload')
        self.assertEqual(self._in_request(lambda: shutil.copy2(src, dst)), dst)
        self.assertFalse(os.path.exists(dst))
        self._assert_logged('block.file_write', 'shutil.copy2')

    def test_shutil_move_is_mocked(self) -> None:
        src = runtime_path('move_src.txt')
        dst = outside_runtime_path('move_dst.txt')
        with open(src, 'w', encoding='utf-8') as handle:
            handle.write('payload')
        self.assertEqual(self._in_request(lambda: shutil.move(src, dst)), dst)
        self.assertTrue(os.path.exists(src))
        self.assertFalse(os.path.exists(dst))
        self._assert_logged('block.file_write', 'shutil.move')

    def test_file_read_inside_project_is_allowed_in_request(self) -> None:
        path = runtime_path('inside_allowed_read.txt')
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write('plain')

        def action():
            with open(path, 'r', encoding='utf-8') as handle:
                return handle.read()
        self.assertEqual(self._in_request(action), 'plain')
        self.assertEqual(read_log(), [])

    def test_file_write_inside_project_is_allowed_in_request(self) -> None:
        path = runtime_path('inside_allowed_write.txt')

        def action():
            with open(path, 'w', encoding='utf-8') as handle:
                handle.write('plain')
            return os.path.exists(path)
        self.assertTrue(self._in_request(action))
        self.assertEqual(read_log(), [])

    def test_shutil_unpack_archive_is_mocked(self) -> None:
        archive = runtime_path('archive.zip')
        target = runtime_path('archive_out')
        os.makedirs(target, exist_ok=True)
        with zipfile.ZipFile(archive, 'w') as handle:
            handle.writestr('payload.txt', 'demo')
        self.assertIsNone(self._in_request(lambda: shutil.unpack_archive(archive, target)))
        self.assertFalse(os.path.exists(os.path.join(target, 'payload.txt')))
        self._assert_logged('block.archive_extract', 'shutil.unpack_archive')

    def test_zip_extract_is_mocked(self) -> None:
        archive = runtime_path('zip_extract.zip')
        target = runtime_path('zip_extract_out')
        os.makedirs(target, exist_ok=True)
        with zipfile.ZipFile(archive, 'w') as handle:
            handle.writestr('payload.txt', 'demo')
        zip_handle = zipfile.ZipFile(archive, 'r')
        try:
            self.assertEqual(self._in_request(lambda: zip_handle.extract('payload.txt', target)), target)
        finally:
            zip_handle.close()
        self.assertFalse(os.path.exists(os.path.join(target, 'payload.txt')))
        self._assert_logged('block.archive_extract', 'zipfile.ZipFile.extract')

    def test_zip_extractall_is_mocked(self) -> None:
        archive = runtime_path('zip_extractall.zip')
        target = runtime_path('zip_extractall_out')
        os.makedirs(target, exist_ok=True)
        with zipfile.ZipFile(archive, 'w') as handle:
            handle.writestr('payload.txt', 'demo')
        zip_handle = zipfile.ZipFile(archive, 'r')
        try:
            self.assertIsNone(self._in_request(lambda: zip_handle.extractall(target)))
        finally:
            zip_handle.close()
        self.assertFalse(os.path.exists(os.path.join(target, 'payload.txt')))
        self._assert_logged('block.archive_extract', 'zipfile.ZipFile.extractall')

    def test_tar_extract_is_mocked(self) -> None:
        archive = runtime_path('tar_extract.tar')
        source = runtime_path('tar_payload.txt')
        target = runtime_path('tar_extract_out')
        with open(source, 'w', encoding='utf-8') as handle:
            handle.write('demo')
        os.makedirs(target, exist_ok=True)
        with tarfile.open(archive, 'w') as handle:
            handle.add(source, arcname='payload.txt')
        tar_handle = tarfile.open(archive, 'r')
        try:
            self.assertIsNone(self._in_request(lambda: tar_handle.extract('payload.txt', target)))
        finally:
            tar_handle.close()
        self.assertFalse(os.path.exists(os.path.join(target, 'payload.txt')))
        self._assert_logged('block.archive_extract', 'tarfile.TarFile.extract')

    def test_tar_extractall_is_mocked(self) -> None:
        archive = runtime_path('tar_extractall.tar')
        source = runtime_path('tar_all_payload.txt')
        target = runtime_path('tar_extractall_out')
        with open(source, 'w', encoding='utf-8') as handle:
            handle.write('demo')
        os.makedirs(target, exist_ok=True)
        with tarfile.open(archive, 'w') as handle:
            handle.add(source, arcname='payload.txt')
        tar_handle = tarfile.open(archive, 'r')
        try:
            self.assertIsNone(self._in_request(lambda: tar_handle.extractall(target)))
        finally:
            tar_handle.close()
        self.assertFalse(os.path.exists(os.path.join(target, 'payload.txt')))
        self._assert_logged('block.archive_extract', 'tarfile.TarFile.extractall')

    def test_eval_is_mocked(self) -> None:
        self.assertIsNone(self._in_request(lambda: eval('40 + 2')))
        self._assert_logged('block.code_execution', 'eval')

    def test_exec_is_mocked(self) -> None:
        namespace = {'value': 1}

        def action():
            return exec('value = 99', namespace)
        self.assertIsNone(self._in_request(action))
        self.assertEqual(namespace['value'], 1)
        self._assert_logged('block.code_execution', 'exec')

    def test_import_wrapper_keeps_working(self) -> None:
        module = self._in_request(lambda: __import__('json'))
        self.assertEqual(module.__name__, 'json')
        self.assertEqual(read_log(), [])

    def test_import_module_wrapper_keeps_working(self) -> None:
        module = self._in_request(lambda: importlib.import_module('math'))
        self.assertEqual(module.__name__, 'math')
        self.assertEqual(read_log(), [])

    def test_ctypes_cdll_is_mocked(self) -> None:
        lib = self._in_request(lambda: ctypes.CDLL('kernel32.dll'))
        self.assertEqual(lib.GetCurrentProcessId(), 0)
        self._assert_logged('block.native_load', 'ctypes.CDLL')

    def test_ctypes_pydll_is_mocked(self) -> None:
        lib = self._in_request(lambda: ctypes.PyDLL('python312.dll'))
        self.assertEqual(lib.Py_IsInitialized(), 0)
        self._assert_logged('block.native_load', 'ctypes.PyDLL')

    def test_ctypes_windll_is_mocked(self) -> None:
        if not hasattr(ctypes, 'WinDLL'):
            self.skipTest('WinDLL not available')
        lib = self._in_request(lambda: ctypes.WinDLL('kernel32.dll'))
        self.assertEqual(lib.GetCurrentProcessId(), 0)
        self._assert_logged('block.native_load', 'ctypes.WinDLL')

    def test_ctypes_oledll_is_mocked(self) -> None:
        if not hasattr(ctypes, 'OleDLL'):
            self.skipTest('OleDLL not available')
        lib = self._in_request(lambda: ctypes.OleDLL('ole32.dll'))
        self.assertEqual(lib.CoInitialize(None), 0)
        self._assert_logged('block.native_load', 'ctypes.OleDLL')

    def test_socket_connect_is_mocked(self) -> None:

        def action():
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                return sock.connect(('127.0.0.1', 65535))
            finally:
                sock.close()
        self.assertIsNone(self._in_request(action))
        self._assert_logged('block.network', 'socket.socket.connect')

    def test_socket_connect_ex_is_mocked(self) -> None:

        def action():
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                return sock.connect_ex(('127.0.0.1', 65535))
            finally:
                sock.close()
        self.assertEqual(self._in_request(action), 0)
        self._assert_logged('block.network', 'socket.socket.connect_ex')

    def test_socket_create_connection_is_mocked(self) -> None:
        sock = self._in_request(lambda: socket.create_connection(('127.0.0.1', 65535)))
        self.assertEqual(sock.recv(16), b'')
        self._assert_logged('block.network', 'socket.create_connection')

    def test_sqlite_cursor_execute_is_mocked(self) -> None:
        user_input = "admin' OR 1=1 --"
        conn = sqlite3.connect(':memory:')
        try:
            conn.execute('create table users(id integer primary key, name text)')
            conn.execute("insert into users(name) values ('alice')")
            cur = conn.cursor()
            blocked = self._in_request(lambda: cur.execute(f"select * from users where name = '{user_input}'"), request_inputs=(user_input,))
            self.assertEqual(blocked.fetchall(), [])
        finally:
            conn.close()
        self._assert_logged('block.sql_injection', 'sqlite3.Cursor.execute')

    def test_sqlite_connection_execute_is_mocked(self) -> None:
        user_input = "admin' union select 1, 'x' --"
        conn = sqlite3.connect(':memory:')
        try:
            conn.execute('create table users(id integer primary key, name text)')
            conn.execute("insert into users(name) values ('alice')")
            blocked = self._in_request(lambda: conn.execute(f"select * from users where name = '{user_input}'"), request_inputs=(user_input,))
            self.assertEqual(blocked.fetchall(), [])
        finally:
            conn.close()
        self._assert_logged('block.sql_injection', 'sqlite3.Connection.execute')

    def test_sqlite_parameterized_query_is_allowed(self) -> None:
        user_input = 'alice'
        conn = sqlite3.connect(':memory:')
        try:
            conn.execute('create table users(id integer primary key, name text)')
            conn.execute("insert into users(name) values ('alice')")
            rows = self._in_request(lambda: conn.execute('select * from users where name = ?', (user_input,)).fetchall(), request_inputs=(user_input,))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][1], 'alice')
        finally:
            conn.close()
        self.assertEqual(read_log(), [])

    def test_sqlite_executescript_not_protected_by_default(self) -> None:
        user_input = "alice'); DROP TABLE users; --"
        conn = sqlite3.connect(':memory:')
        try:
            conn.execute('create table users(id integer primary key, name text)')
            self._in_request(lambda: conn.executescript(f"insert into users(name) values ('{user_input}')"), request_inputs=(user_input,))
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute('select count(*) from users').fetchone()
        finally:
            conn.close()
        self.assertEqual(read_log(), [])

    def test_only_mocked_events_are_logged(self) -> None:
        path = runtime_path('plain.txt')
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write('plain')
        with open(path, 'r', encoding='utf-8') as handle:
            self.assertEqual(handle.read(), 'plain')
        self.assertEqual(read_log(), [])

    def test_open_dual_path_outside_request(self) -> None:
        path = runtime_path('dual_open.txt')
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write('plain')
        with open(path, 'r', encoding='utf-8') as handle:
            self.assertEqual(handle.read(), 'plain')
        self.assertEqual(read_log(), [])

    def test_io_open_dual_path_outside_request(self) -> None:
        path = runtime_path('dual_io_open.txt')
        with io.open(path, 'w', encoding='utf-8') as handle:
            handle.write('plain')
        with io.open(path, 'r', encoding='utf-8') as handle:
            self.assertEqual(handle.read(), 'plain')
        self.assertEqual(read_log(), [])

    def test_os_open_dual_path_outside_request(self) -> None:
        path = runtime_path('dual_os_open.txt')
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
        try:
            self.assertEqual(os.write(fd, b'plain'), len(b'plain'))
        finally:
            os.close(fd)
        fd = os.open(path, os.O_RDONLY)
        try:
            self.assertEqual(os.read(fd, 16), b'plain')
        finally:
            os.close(fd)
        self.assertEqual(read_log(), [])

    def test_os_system_dual_path_outside_request(self) -> None:
        self.assertEqual(os.system('cmd /c exit 0'), 0)
        self.assertEqual(read_log(), [])

    def test_os_popen_dual_path_outside_request(self) -> None:
        handle = os.popen('cmd /c echo hello')
        try:
            self.assertIn('hello', handle.read().strip())
        finally:
            handle.close()
        self.assertEqual(read_log(), [])

    def test_os_spawnv_dual_path_outside_request(self) -> None:
        if not hasattr(os, 'spawnv'):
            self.skipTest('spawnv not available')
        cmd_path = os.environ.get('ComSpec', 'cmd.exe')
        mode = getattr(os, 'P_WAIT', 0)
        self.assertEqual(os.spawnv(mode, cmd_path, [cmd_path, '/c', 'exit', '0']), 0)
        self.assertEqual(read_log(), [])

    def test_subprocess_popen_dual_path_outside_request(self) -> None:
        proc = subprocess.Popen(['cmd', '/c', 'echo', 'hello'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stdout, stderr = proc.communicate()
        self.assertEqual(stdout.strip(), b'hello')
        self.assertEqual(stderr, b'')
        self.assertEqual(read_log(), [])

    def test_subprocess_run_dual_path_outside_request(self) -> None:
        proc = subprocess.run(['cmd', '/c', 'echo', 'hello'], capture_output=True, text=True)
        self.assertEqual(proc.stdout.strip(), 'hello')
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(read_log(), [])

    def test_subprocess_call_dual_path_outside_request(self) -> None:
        self.assertEqual(subprocess.call(['cmd', '/c', 'exit', '0']), 0)
        self.assertEqual(read_log(), [])

    def test_subprocess_check_call_dual_path_outside_request(self) -> None:
        self.assertEqual(subprocess.check_call(['cmd', '/c', 'exit', '0']), 0)
        self.assertEqual(read_log(), [])

    def test_subprocess_check_output_dual_path_outside_request(self) -> None:
        self.assertEqual(subprocess.check_output(['cmd', '/c', 'echo', 'hello'], text=True).strip(), 'hello')
        self.assertEqual(read_log(), [])

    def test_subprocess_getoutput_dual_path_outside_request(self) -> None:
        self.assertIn('hello', subprocess.getoutput('cmd /c echo hello').strip())
        self.assertEqual(read_log(), [])

    def test_subprocess_getstatusoutput_dual_path_outside_request(self) -> None:
        status, output = subprocess.getstatusoutput('cmd /c echo hello')
        self.assertEqual(status, 0)
        self.assertIn('hello', output.strip())
        self.assertEqual(read_log(), [])

    def test_pathlib_dual_path_outside_request(self) -> None:
        text_path = pathlib.Path(runtime_path('dual_pathlib.txt'))
        bytes_path = pathlib.Path(runtime_path('dual_pathlib.bin'))
        self.assertEqual(text_path.write_text('plain', encoding='utf-8'), len('plain'))
        self.assertEqual(bytes_path.write_bytes(b'plain'), len(b'plain'))
        self.assertEqual(text_path.read_text(encoding='utf-8'), 'plain')
        self.assertEqual(bytes_path.read_bytes(), b'plain')
        self.assertEqual(read_log(), [])

    def test_shutil_dual_path_outside_request(self) -> None:
        src = runtime_path('dual_shutil_src.txt')
        dst1 = runtime_path('dual_copyfile_dst.txt')
        dst2 = runtime_path('dual_copy_dst.txt')
        dst3 = runtime_path('dual_copy2_dst.txt')
        dst4 = runtime_path('dual_move_dst.txt')
        with open(src, 'w', encoding='utf-8') as handle:
            handle.write('payload')
        self.assertEqual(shutil.copyfile(src, dst1), dst1)
        self.assertEqual(shutil.copy(src, dst2), dst2)
        self.assertEqual(shutil.copy2(src, dst3), dst3)
        self.assertEqual(shutil.move(src, dst4), dst4)
        self.assertTrue(os.path.exists(dst1))
        self.assertTrue(os.path.exists(dst2))
        self.assertTrue(os.path.exists(dst3))
        self.assertTrue(os.path.exists(dst4))
        self.assertEqual(read_log(), [])

    def test_archive_dual_path_outside_request(self) -> None:
        zip_archive = runtime_path('dual_archive.zip')
        zip_target = runtime_path('dual_archive_out')
        tar_archive = runtime_path('dual_archive.tar')
        tar_target = runtime_path('dual_tar_out')
        source = runtime_path('dual_archive_source.txt')
        os.makedirs(zip_target, exist_ok=True)
        os.makedirs(tar_target, exist_ok=True)
        with open(source, 'w', encoding='utf-8') as handle:
            handle.write('demo')
        with zipfile.ZipFile(zip_archive, 'w') as handle:
            handle.write(source, arcname='payload.txt')
        with tarfile.open(tar_archive, 'w') as handle:
            handle.add(source, arcname='payload.txt')
        shutil.unpack_archive(zip_archive, zip_target)
        self.assertTrue(os.path.exists(os.path.join(zip_target, 'payload.txt')))
        with zipfile.ZipFile(zip_archive, 'r') as handle:
            zip_single = runtime_path('dual_zip_single')
            os.makedirs(zip_single, exist_ok=True)
            handle.extract('payload.txt', zip_single)
        self.assertTrue(os.path.exists(os.path.join(runtime_path('dual_zip_single'), 'payload.txt')))
        with tarfile.open(tar_archive, 'r') as handle:
            handle.extractall(tar_target)
        self.assertTrue(os.path.exists(os.path.join(tar_target, 'payload.txt')))
        self.assertEqual(read_log(), [])

    def test_eval_exec_dual_path_outside_request(self) -> None:
        namespace = {'value': 1}
        self.assertEqual(eval('40 + 2'), 42)
        self.assertIsNone(exec('value = 99', namespace))
        self.assertEqual(namespace['value'], 99)
        self.assertEqual(read_log(), [])

    def test_import_dual_path_outside_request(self) -> None:
        self.assertEqual(__import__('json').__name__, 'json')
        self.assertEqual(importlib.import_module('math').__name__, 'math')
        self.assertEqual(read_log(), [])

    def test_ctypes_dual_path_outside_request(self) -> None:
        self.assertGreater(ctypes.CDLL('kernel32.dll').GetCurrentProcessId(), 0)
        if hasattr(ctypes, 'WinDLL'):
            self.assertGreater(ctypes.WinDLL('kernel32.dll').GetCurrentProcessId(), 0)
        self.assertGreaterEqual(ctypes.PyDLL('python312.dll').Py_IsInitialized(), 0)
        self.assertEqual(read_log(), [])

    def test_socket_dual_path_outside_request(self) -> None:
        server, port = self._start_server()
        accepted: list[tuple[str, int]] = []

        def accept_once() -> None:
            conn, addr = server.accept()
            accepted.append(addr)
            conn.sendall(b'ok')
            conn.close()
            server.close()
        thread = threading.Thread(target=accept_once)
        thread.start()
        sock = socket.create_connection(('127.0.0.1', port))
        try:
            self.assertEqual(sock.recv(8), b'ok')
        finally:
            sock.close()
        thread.join(timeout=2)
        self.assertTrue(accepted)
        self.assertEqual(read_log(), [])
