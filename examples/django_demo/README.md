# Django RASP Demo

演示 **PY-RASP** 在 Django 框架下对各类危险操作的拦截效果。

## 项目结构

```
django_demo/
├── manage.py
├── requirements.txt
└── rasp_demo/
    ├── __init__.py
    ├── apps.py          # AppConfig.ready() 中调用 RASP().install()
    ├── settings.py      # MIDDLEWARE 最前加 DjangoRASPTracerMiddleware
    ├── urls.py          # 根路由
    ├── views_urls.py    # 各演示路由
    └── views.py         # 所有演示视图
```

## 快速启动

```bash
pip install -r requirements.txt

# 启动开发服务器（端口 5003）
python manage.py runserver 0.0.0.0:5003
```

> PY-RASP 安装：在项目根目录 `pip install -e .`

## 演示路由

| 路由 | 方法 | 拦截能力 |
|------|------|---------|
| `/` | GET | 首页，列出所有路由 |
| `/health` | GET | 健康检查 |
| `/demo/cmd?cmd=whoami` | GET | `os.system` / `os.popen` |
| `/demo/subprocess?cmd=id` | GET | `subprocess.run/check_output/getoutput` |
| `/demo/file-read?path=/etc/passwd` | GET | `open()` / `pathlib.Path.read_text` |
| `/demo/file-write?path=/tmp/x&content=hi` | GET | `open(write)` / `pathlib.write_text` |
| `/demo/network?host=evil.com&port=4444` | GET | `socket.connect` / `create_connection` |
| `/demo/pickle` | GET | `pickle.loads` |
| `/demo/marshal` | GET | `marshal.loads` |
| `/demo/eval?expr=__import__('os')...` | GET | `eval` / `exec` |
| `/demo/archive` | GET | `zipfile.extractall` / `shutil.unpack_archive` |
| `/demo/pathlib?path=/etc/shadow` | GET | `pathlib.read_bytes` / `write_bytes` |

## RASP 接入方式说明

Django 的 RASP 接入分两步：

1. **`apps.py` 中 `ready()` 初始化**：Django 启动时调用 `RASP(policy=...).install()`，完成 hooks 安装和全局 tracer 绑定。
2. **`settings.py` 中加中间件**：`DjangoRASPTracerMiddleware` 放在 `MIDDLEWARE` 最前面，负责在每个请求开始时开启线程 tracer，结束时关闭。

## 日志

RASP 拦截日志写入 `rasp_demo/logs/django_rasp.log`（JSON Lines 格式）。
