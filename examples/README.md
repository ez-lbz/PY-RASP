# PY-RASP 示例项目合集

本目录包含 **三个 Python Web 框架**的 RASP 接入示例，每个示例项目均包含 12 条路由，覆盖所有主要攻击场景。

## 目录结构

```
examples/
├── README.md              # 本文件
├── flask_demo/            # Flask 示例（端口 5001）
│   ├── app.py
│   ├── requirements.txt
│   └── README.md
├── fastapi_demo/          # FastAPI 示例（端口 5002）
│   ├── app.py
│   ├── requirements.txt
│   └── README.md
└── django_demo/           # Django 示例（端口 5003）
    ├── manage.py
    ├── requirements.txt
    ├── README.md
    └── rasp_demo/
        ├── __init__.py
        ├── apps.py        # RASP.install() 在 ready() 中初始化
        ├── settings.py    # DjangoRASPTracerMiddleware 在 MIDDLEWARE 最前
        ├── urls.py
        ├── views_urls.py
        └── views.py
```

## 一键安装 & 启动

> **前提**：先在项目根目录安装 PY-RASP
> ```bash
> pip install -e .           # 在 PY-RASP 根目录执行
> ```

### Flask

```bash
cd examples/flask_demo
pip install -r requirements.txt
python app.py                # → http://127.0.0.1:5001
```

### FastAPI

```bash
cd examples/fastapi_demo
pip install -r requirements.txt
python app.py                # → http://127.0.0.1:5002
                             #   /docs 提供交互式 Swagger UI
```

### Django

```bash
cd examples/django_demo
pip install -r requirements.txt
python manage.py runserver 0.0.0.0:5003   # → http://127.0.0.1:5003
```

## 演示路由一览

各框架路由完全对称，均覆盖以下拦截能力：

| 路由 | 拦截能力 |
|------|---------|
| `GET /` | 首页 / 路由列表 |
| `GET /health` | 健康检查（无危险操作） |
| `GET /demo/cmd` | `os.system` / `os.popen` |
| `GET /demo/subprocess` | `subprocess.run/check_output/getoutput` |
| `GET /demo/file-read` | `open()` / `pathlib.read_text` |
| `GET /demo/file-write` | `open(w)` / `pathlib.write_text` |
| `GET /demo/network` | `socket.connect` / `create_connection` |
| `GET /demo/pickle` | `pickle.loads` |
| `GET /demo/marshal` | `marshal.loads` |
| `GET /demo/eval` | `eval` / `exec` |
| `GET /demo/archive` | `zipfile.extractall` / `shutil.unpack_archive` |
| `GET /demo/pathlib` | `pathlib.read_bytes` / `write_bytes` |

## 快速验证

```bash
# 命令执行拦截
curl "http://127.0.0.1:5001/demo/cmd?cmd=whoami"

# 文件读取拦截
curl "http://127.0.0.1:5002/demo/file-read?path=/etc/passwd"

# eval 拦截
curl "http://127.0.0.1:5003/demo/eval?expr=__import__('os').system('calc')"
```

所有路由返回 JSON，`rasp_blocked: true` 且危险操作返回空值/mock 值，真实系统调用不会执行。
