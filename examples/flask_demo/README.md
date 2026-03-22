# Flask RASP Demo

演示 **PY-RASP** 在 Flask 框架下对各类危险操作的拦截效果。

## 快速启动

```bash
# 安装依赖（Flask + PY-RASP 已在父目录）
pip install -r requirements.txt

# 启动（端口 5001）
python app.py
```

> PY-RASP 安装：在项目根目录 `pip install -e .`（或确保 `py_rasp` 包在 PYTHONPATH 中）

## 演示路由

| 路由 | 方法 | 拦截能力 |
|------|------|---------|
| `/` | GET | 首页，列出所有路由 |
| `/health` | GET | 健康检查（不触发危险操作） |
| `/demo/cmd?cmd=whoami` | GET | `os.system` / `os.popen` |
| `/demo/subprocess?cmd=id` | GET | `subprocess.run/check_output/getoutput` |
| `/demo/file-read?path=/etc/passwd` | GET | `open()` / `pathlib.Path.read_text` |
| `/demo/file-write?path=/tmp/x&content=hi` | GET | `open(write)` / `pathlib.write_text` |
| `/demo/network?host=evil.com&port=4444` | GET | `socket.connect` / `create_connection` |
| `/demo/pickle` | POST | `pickle.loads` |
| `/demo/marshal` | POST | `marshal.loads` |
| `/demo/eval?expr=__import__('os')...` | GET | `eval` / `exec` |
| `/demo/archive` | GET | `zipfile.extractall` / `shutil.unpack_archive` |
| `/demo/pathlib?path=/etc/shadow` | GET | `pathlib.read_bytes` / `write_bytes` |

## 日志

RASP 拦截日志写入 `logs/flask_rasp.log`（JSON Lines 格式），每条记录包含：
- `ts`：时间戳
- `action`：被拦截的函数名
- `framework`：flask
- `method` / `path`：请求信息
- `payload`：传入参数
