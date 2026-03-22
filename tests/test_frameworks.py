from __future__ import annotations
import ctypes
import importlib
import json
import os
import sqlite3
import shutil
import socket
import subprocess
import sys
import types
import unittest
import uuid
import zipfile
from py_rasp.context import get_request_scope, is_request_thread
from tests.test_support import clear_log, cleanup_runtime_dir, ensure_rasp_installed, outside_runtime_path, read_log, runtime_path

def _echo_command() -> tuple[str, list[str]]:
    if os.name == 'nt':
        return ('cmd /c echo hello', ['cmd', '/c', 'echo', 'hello'])
    return ('echo hello', ['echo', 'hello'])

def _native_missing_library() -> str:
    if os.name == 'nt':
        return '__py_rasp_missing__.dll'
    return '__py_rasp_missing__.so'

class FrameworkIntegrationTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        cls.rasp = ensure_rasp_installed()
        cls.flask_mod = cls._optional_import('flask')
        cls.fastapi_mod = cls._optional_import('fastapi')
        cls.fastapi_testclient = cls._optional_import('fastapi.testclient')
        cls.django_mod = cls._optional_import('django')
        cls.django_conf = cls._optional_import('django.conf')
        cls.django_http = cls._optional_import('django.http')
        cls.django_test = cls._optional_import('django.test')
        cls.django_urls = cls._optional_import('django.urls')

    @classmethod
    def tearDownClass(cls) -> None:
        cleanup_runtime_dir()

    def setUp(self) -> None:
        clear_log()

    @staticmethod
    def _optional_import(name: str):
        try:
            return importlib.import_module(name)
        except ImportError:
            return None

    def _assert_actions_logged(self, *actions: str) -> None:
        records = read_log()
        self.assertTrue(records, 'expected mock log entries')
        got = {item.get('action') for item in records}
        for action in actions:
            self.assertIn(action, got, f'missing {action!r} in logs: {records!r}')

    def _make_probe_paths(self, prefix: str) -> dict[str, str]:
        probe_id = uuid.uuid4().hex[:8]
        base = runtime_path(f'{prefix}_{probe_id}')
        os.makedirs(base, exist_ok=True)
        outside_base = outside_runtime_path(f'{prefix}_{probe_id}')
        os.makedirs(outside_base, exist_ok=True)
        read_path = os.path.join(outside_base, 'read.txt')
        write_path = os.path.join(outside_base, 'write.txt')
        zip_path = os.path.join(base, 'payload.zip')
        extract_dir = os.path.join(base, 'extract')
        extract_marker = os.path.join(extract_dir, 'payload.txt')
        with open(read_path, 'w', encoding='utf-8') as handle:
            handle.write('secret')
        with zipfile.ZipFile(zip_path, 'w') as archive:
            archive.writestr('payload.txt', 'zip-content')
        return {'read_path': read_path, 'write_path': write_path, 'zip_path': zip_path, 'extract_dir': extract_dir, 'extract_marker': extract_marker}

    def _probe_operations(self, paths: dict[str, str]) -> dict[str, object]:
        cmd_text, cmd_argv = _echo_command()
        scope = get_request_scope()
        result: dict[str, object] = {'is_request_thread': is_request_thread(), 'framework': scope.framework if scope else None, 'path': scope.path if scope else None}
        result['os.popen_output'] = os.popen(cmd_text).read().strip()
        result['subprocess.check_output'] = subprocess.check_output(cmd_argv, text=True).strip()
        with open(paths['read_path'], 'r', encoding='utf-8') as handle:
            result['file_read'] = handle.read()
        with open(paths['write_path'], 'w', encoding='utf-8') as handle:
            handle.write('blocked')
        result['file_write_exists'] = os.path.exists(paths['write_path'])
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            result['network_connect_ex'] = sock.connect_ex(('127.0.0.1', 65535))
        finally:
            sock.close()
        result['eval_is_none'] = eval('1 + 1') is None
        user_input = 'fallback'
        if scope and scope.request_inputs:
            user_input = scope.request_inputs[0]
        with sqlite3.connect(':memory:') as conn:
            conn.execute('create table users(id integer primary key, name text)')
            conn.execute("insert into users(name) values ('alice')")
            rows = conn.execute(f"select * from users where name = '{user_input}'").fetchall()
            result['sql_injection_rows'] = len(rows)
        shutil.unpack_archive(paths['zip_path'], paths['extract_dir'])
        result['archive_extract_exists'] = os.path.exists(paths['extract_marker'])
        try:
            lib = ctypes.CDLL(_native_missing_library())
            _ = lib.any_symbol
            result['native_load_blocked'] = True
        except OSError:
            result['native_load_blocked'] = False
        return result

    def _assert_protections(self, data: dict[str, object], framework: str, path: str) -> None:
        self.assertTrue(data['is_request_thread'])
        self.assertEqual(data['framework'], framework)
        self.assertEqual(data['path'], path)
        self.assertEqual(data['os.popen_output'], '')
        self.assertEqual(data['subprocess.check_output'], '')
        self.assertEqual(data['file_read'], '')
        self.assertFalse(data['file_write_exists'])
        self.assertEqual(data['network_connect_ex'], 0)
        self.assertTrue(data['eval_is_none'])
        self.assertEqual(data['sql_injection_rows'], 0)
        self.assertFalse(data['archive_extract_exists'])
        self.assertTrue(data['native_load_blocked'])
        self._assert_actions_logged('block.command', 'block.file_read', 'block.file_write', 'block.network', 'block.code_execution', 'block.sql_injection', 'block.archive_extract', 'block.native_load')

    def test_flask_integration(self) -> None:
        if self.flask_mod is None:
            self.skipTest('flask is not installed')
        Flask = self.flask_mod.Flask
        jsonify = self.flask_mod.jsonify
        app = Flask(__name__)
        self.rasp.patch_flask(app)
        paths = self._make_probe_paths('flask')

        @app.route('/probe')
        def probe():
            return jsonify(self._probe_operations(paths))
        with app.test_client() as client:
            response = client.get('/probe', query_string={'q': "admin' OR 1=1 --"})
        data = response.get_json()
        self._assert_protections(data, framework='flask', path='/probe')

    def test_fastapi_async_integration(self) -> None:
        if self.fastapi_mod is None or self.fastapi_testclient is None:
            self.skipTest('fastapi is not installed')
        FastAPI = self.fastapi_mod.FastAPI
        TestClient = self.fastapi_testclient.TestClient
        app = FastAPI()
        self.rasp.patch_fastapi(app)
        paths = self._make_probe_paths('fastapi_async')

        @app.get('/probe-async')
        async def probe_async():
            return self._probe_operations(paths)
        client = TestClient(app)
        response = client.get('/probe-async?q=admin%27%20OR%201%3D1%20--')
        data = response.json()
        self._assert_protections(data, framework='fastapi', path='/probe-async')

    def test_fastapi_sync_integration(self) -> None:
        if self.fastapi_mod is None or self.fastapi_testclient is None:
            self.skipTest('fastapi is not installed')
        FastAPI = self.fastapi_mod.FastAPI
        TestClient = self.fastapi_testclient.TestClient
        app = FastAPI()
        self.rasp.patch_fastapi(app)
        paths = self._make_probe_paths('fastapi_sync')

        @app.get('/probe-sync')
        def probe_sync():
            return self._probe_operations(paths)
        client = TestClient(app)
        response = client.get('/probe-sync?q=admin%27%20OR%201%3D1%20--')
        data = response.json()
        self._assert_protections(data, framework='fastapi', path='/probe-sync')

    def test_django_integration(self) -> None:
        if self.django_mod is None or self.django_conf is None or self.django_http is None or (self.django_test is None) or (self.django_urls is None):
            self.skipTest('django is not installed')
        django = self.django_mod
        settings = self.django_conf.settings
        JsonResponse = self.django_http.JsonResponse
        Client = self.django_test.Client
        path = self.django_urls.path
        module_name = 'tests.django_test_urls'
        urls_module = types.ModuleType(module_name)
        paths = self._make_probe_paths('django')

        def probe(_request):
            return JsonResponse(self._probe_operations(paths))
        urls_module.urlpatterns = [path('probe', probe)]
        sys.modules[module_name] = urls_module
        if not settings.configured:
            settings.configure(SECRET_KEY='test-secret-key', ROOT_URLCONF=module_name, ALLOWED_HOSTS=['testserver'], MIDDLEWARE=['py_rasp.frameworks.DjangoRASPTracerMiddleware'], INSTALLED_APPS=[], DATABASES={'default': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': ':memory:'}})
            django.setup()
        else:
            settings.ROOT_URLCONF = module_name
            settings.MIDDLEWARE = ['py_rasp.frameworks.DjangoRASPTracerMiddleware']
        client = Client()
        response = client.get('/probe?q=admin%27%20OR%201%3D1%20--')
        data = json.loads(response.content.decode('utf-8'))
        self._assert_protections(data, framework='django', path='/probe')
