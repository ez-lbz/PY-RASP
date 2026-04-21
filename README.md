# PY-RASP

面向 Flask / FastAPI / Django 的 Python IAST + RASP 运行时。

项目目标不是替代 SAST/DAST，而是补上请求真实执行路径里的**运行时可观测性**：

- 在请求进入时建立上下文
- 在关键 sink 上统一 hook
- 记录 request / event / finding 证据
- 通过 `observe` 与 `block` 两种模式兼容接入

## 1. 运行模式

`RASPPolicy.mode` 支持两种模式：

- `observe`：只记录，不拦截（IAST 默认）
- `block`：命中策略时拦截并 mock（兼容原 RASP 行为）

```python
from py_rasp import RASP, RASPPolicy

policy = RASPPolicy(
    mode="observe",            # observe | block
    log_file_path="./logs/rasp.log",
    store_path="./logs/iast.db",
)

RASP(policy=policy).patch_fastapi(app)
```

## 2. 数据存储与持久化

IAST 记录默认通过 SQLite 落盘（`store_path`）实现持久化：

- `requests`：请求级数据（方法、路径、状态码、耗时、上下文）
- `events`：hook 与 block 事件
- `findings`：按规则提炼的发现

同时保留 JSONL 兼容日志（`log_file_path`），主要用于 block 事件追踪。

说明：

- 只要 `store_path` 指向本地文件（默认即文件路径），重启后数据仍在
- 当前初始化使用 SQLite WAL 模式，便于并发读取控制台页面

## 3. 观测入口（默认）

默认观测入口为**随机路由**（跨 Flask / FastAPI / Django），避免和业务路由冲突。

固定 `/console` 与 `/api/*` 仅作为可选能力，不作为默认入口。

## 3.1 随机观测路由（跨框架）

为了避免和业务路由冲突，注册 RASP 后会自动挂载一组低冲突观测路由：

- 基础路径格式：`/<prefix>_<token>`
- 默认示例：`/_iast_abcdwxyz`（`token` 为随机 8 位小写字母）
- 控制台会打印实际 token 和完整路由

可用路由：

- `/<prefix>_<token>`
- `/<prefix>_<token>/summary`
- `/<prefix>_<token>/traffic`
- `/<prefix>_<token>/events`
- `/<prefix>_<token>/findings`
- `/<prefix>_<token>/requests/{request_id}`
- `POST /<prefix>_<token>/requests/{request_id}/replay`
- `POST /<prefix>_<token>/events/{event_id}/report`

可通过策略固定 token（便于压测或集成）：

```python
policy = RASPPolicy(
    observer_token="abcdefgh",    # 固定 8 位小写字母
    observer_route_prefix="_iast",# 路由前缀
)
```

## 4. 快速开始

### 3.2 Request 详情页与自动报告

在 request 详情页（`/<prefix>_<token>/requests/{request_id}`）中，Hook Points 列表包含：

- `Generate Report`：针对对应 `event_id` 调用 `POST /events/{event_id}/report`
- `Replay Request`：调用 `POST /requests/{request_id}/replay`

`/events/{event_id}/report` 的行为：

- 优先从 `caller_json` 选取**非 `py_rasp` 内部**调用帧
- 依据 sink 行号，从业务源码中提取“包含该行的完整函数代码块”（不切分函数）
- 调用 OpenAI-compatible Chat Completions 生成 Markdown 漏洞分析与修复代码
- 当 LLM 配置缺失或请求失败时，返回结构化 fallback Markdown（接口仍返回 `200`）

LLM 配置文件：`py_rasp/config.json`

```json
{
  "base_url": "https://api.openai.com/v1",
  "model": "gpt-4o-mini",
  "api_key": "",
  "temperature": 0.1,
  "timeout": 60
}
```

说明：

- `api_key` 为空时，不会调用外部 LLM，自动返回 fallback Markdown
- `base_url` 支持 OpenAI-compatible 服务（自动拼接到 `/v1/chat/completions`）

### 4.1 安装

```bash
pip install -e .
```

按需安装示例依赖：

```bash
pip install -r examples/flask_demo/requirements.txt
pip install -r examples/fastapi_demo/requirements.txt
pip install -r examples/django_demo/requirements.txt
```

### 4.2 启动示例

Flask：

```bash
cd examples/flask_demo
python app.py
```

FastAPI：

```bash
cd examples/fastapi_demo
python app.py
```

或

```bash
cd examples/fastapi_demo
uvicorn app:app --host 0.0.0.0 --port 5002
```

Django：

```bash
cd examples/django_demo
python manage.py runserver 0.0.0.0:5003
```

## 5. 三个示例的定位

- `examples/flask_demo`：偏 `block` 行为演示
- `examples/django_demo`：偏 `block` 行为演示 + 中间件接入
- `examples/fastapi_demo`：偏 `observe` 的 IAST 演示（默认随机观测路由）

## 6. Hook 覆盖范围（核心）

- 进程执行：`os.system` / `os.popen` / `subprocess.*` / 底层 spawn/exec
- 文件访问：`open` / `io.open` / `os.open` / `pathlib.*` / `shutil.copy*`
- 网络外连：`socket.connect` / `socket.connect_ex` / `socket.create_connection`
- 动态执行：`eval` / `exec`
- SQL 执行：`Connection.execute` / `Cursor.execute` 等受保护 API
- 解压相关：`zipfile` / `tarfile` / `shutil.unpack_archive`

在 `observe` 下这些 sink 会产生事件与发现；在 `block` 下按策略触发拦截。

## 7. 测试

完整测试：

```bash
python -m pytest -q
```

只跑三套示例端到端验证（Flask / FastAPI / Django）：

```bash
python -m pytest tests/test_examples_endpoints.py -q
```

## 8. 目录结构

```text
py_rasp/
├─ core.py                # RASP 入口
├─ policy.py              # 策略与模式
├─ frameworks.py          # Flask/FastAPI/Django 接入
├─ hook_runtime.py        # 事件、拦截、finding 聚合
├─ store.py               # SQLite 持久化
├─ console_api.py         # 控制台 JSON API
├─ console_views.py       # 控制台 SSR 页面
├─ console_templates/     # 页面模板
└─ hook_mixins/           # 各类 sink hook
```

## 9. 相关文档

- `examples/README.md`
- `examples/flask_demo/README.md`
- `examples/fastapi_demo/README.md`
- `examples/django_demo/README.md`
