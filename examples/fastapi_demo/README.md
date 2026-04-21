# FastAPI RASP Demo

演示 **PY-RASP** 在 FastAPI 框架下的 IAST 观测能力，默认运行在 observe 模式（记录请求、事件、发现）。

## 快速启动

```bash
pip install -r requirements.txt

# 启动（端口 5002）
python app.py

# 或直接用 uvicorn
uvicorn app:app --host 0.0.0.0 --port 5002
```

> 内置交互文档：http://127.0.0.1:5002/docs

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

## 存储

- 兼容 JSONL: `logs/fastapi_rasp.log`
- IAST SQLite: `logs/fastapi_iast.db`

主要观测路由（启动时会在控制台打印随机 token，例如 `/_iast_abcdwxyz`）：

- `/{prefix}_{token}`
- `/{prefix}_{token}/summary`
- `/{prefix}_{token}/traffic`
- `/{prefix}_{token}/events`
- `/{prefix}_{token}/findings`
