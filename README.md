# ops-diag-agent

面向 OpenClaw 的只读故障诊断服务。输入一个域名和现象，服务按固定工作流查询网关、后端指标与日志，并返回结论、证据、缺失项和诊断轨迹。不执行限流、封禁、重启或配置变更。

## 快速开始（本地模拟）

需要 Python 3.11+。从仓库根目录运行：

```bash
cp .env.example .env   # 首次配置；已有 .env 时不要覆盖
uv sync --extra test
MOCK_MODE=true uv run --no-sync uvicorn app.main:app --host 127.0.0.1 --port 8000
```

不用 uv 也可以在已激活的 Python 虚拟环境里执行 `python -m pip install -e '.[test]'`，然后运行 `MOCK_MODE=true python -m uvicorn app.main:app --host 127.0.0.1 --port 8000`。

在另一个终端验证：

```bash
curl -fsS http://127.0.0.1:8000/health

curl -fsS http://127.0.0.1:8000/api/v1/diagnose \
  -H 'Content-Type: application/json' \
  --data '{"domain":"shop.example.test","symptom":"疑似攻击"}'
```

模拟攻击应返回 `status=conclusive`、`verdict=gateway_attack_confirmed` 和 `backend_query=skipped_attack_confirmed`。用同一个域名，把现象改为「正常」或「不明确」可覆盖其他模拟分支。模拟结果标记为 `evidence.source=mock`，不能当作生产证据。接口文档见本地 `http://127.0.0.1:8000/docs`。

## 工作流

1. **解析拓扑。** 按域名合并自动与手工配置。未知域名直接返回，不查询上游。
2. **并发采集网关指标。** 查询 QPS、历史基线倍率、来源 IP 集中度、HTTP 错误和 WAF 拦截。
3. **用规则判定。** 满足攻击规则就跳过后端与故障定位，直接出报告。可选 LLM 只解释模糊的网关信号，不能确认攻击或改变分支。
4. **按需查询后端。** 采集适用的 CPU、HTTP、TCP 指标和 ERROR 日志，再尝试用网关、Nginx 和应用证据定位故障层。关联不足时保留未知。
5. **报告与留痕。** 返回结构化 JSON，并按请求写入 `data/trajectories/*.jsonl`（可配置）。

## 接入真实数据

以 [`.env.example`](.env.example) 和 [`app/config.py`](app/config.py) 为准。生产环境先用只读凭据和少量已知域名验证采集口径，再接入 OpenClaw。

| 配置 | 用途 |
| --- | --- |
| `MOCK_MODE=false` | 开启真实采集；当前启动校验要求同时配置 `PROMETHEUS_URL` 和 `LOKI_URL`。 |
| `PROMETHEUS_BEARER_TOKEN`、`LOKI_BEARER_TOKEN`、`LOKI_TENANT_ID` | 按实际数据源配置鉴权与租户。 |
| `GATEWAY_BACKEND=prometheus\|loki` | 网关指标来源，默认 Prometheus；使用 Loki 时核对访问日志与 WAF 日志的标签和字段。 |
| `GRAFANA_URL`、`GRAFANA_BEARER_TOKEN`、`GATEWAY_LOKI_UID`、`NGINX_LOKI_UID`、`BUSINESS_LOKI_UID` | 通过 Grafana 访问对应 Loki 数据源；不同域名可在拓扑中覆盖相应 UID。 |
| `DIAG_API_KEY` | 设置后，诊断接口需携带 `Authorization: Bearer <key>`。共享部署应设置密钥，并将服务放在私网或受控入口后。 |
| `TOPOLOGY_DIR`、`TRAJECTORY_DIR`、`UPSTREAM_TIMEOUT_SECONDS` | 配置目录、轨迹目录和单次上游查询超时。单次查询超时不等于整个诊断的耗时上限。 |
| `LLM_BASE_URL`、`LLM_API_KEY`、`LLM_MODEL` | 可选，三项一起设置或全部留空。`LLM_ERROR_ANALYSIS_ENABLED` 默认关闭；只有确认数据传输策略允许后才开启日志样本分析。 |

拓扑以 [`topology_auto.yaml`](config/topology_auto.yaml) 为底，[`topology_manual.yaml`](config/topology_manual.yaml) 按域名覆盖；显式 `null` 可移除继承的字段。网关和后端分别配置查询标签，后端可指定 CPU 指标或表达式、TCP 标签和日志数据源。**共用后端的两个域名仍可有不同的网关 Host 口径**，不要为了填补缺数而合并流量。日志噪声过滤见 [`error_exclusions.yaml`](config/error_exclusions.yaml)。

## API 与报告

- `GET /health`：检查服务进程是否响应，不代表 Prometheus、Loki 或目标站点可达。
- `POST /api/v1/diagnose`：提交 `domain`（仅 DNS 域名）和 `symptom`（一句话描述现象）。事件回放可额外传 `at`，使用带时区的 ISO 8601 时间，例如 `2026-12-17T07:58:12Z`；不允许未来时间。
- 先看 `status`、`verdict`、`backend_query`，再看 `fault_point`、`evidence` 与 `trace_steps`。**`conclusive` 只针对对应结论，不代表整站健康或已找到根因。**
- `no_data` / 查询失败不等于零。网关错误率若作为后端指标的替代证据，也不能当作实测后端错误率。ERROR 日志条数不是请求错误率；网关和后端日志未关联到同一请求前，不据此划分责任。报告也不等同于端到端可达性探测。

## OpenClaw 接入

[`openclaw_adapter/skill_spec.json`](openclaw_adapter/skill_spec.json) 是 HTTP 工具契约，不是自动加载的原生 `SKILL.md`。通过可信插件或工具桥接注册 `ops_diagnose`，设置 `OPS_DIAG_BASE_URL`；服务启用鉴权时，`OPS_DIAG_API_KEY` 必须与服务端 `DIAG_API_KEY` 一致。如果两者运行在不同容器，使用网关容器实际可达的服务地址，而不是它自己的 `127.0.0.1`。

`/ops` 的推荐行为：每次只调用一次诊断接口，直接返回结果；即使是 `inconclusive` 也先说明已知证据和缺失项，不自动重试或启动子 agent。只有用户明确要求才补查。契约中的 70 秒是 HTTP 超时，不是首条回复的承诺；命令分派和回复时限由 OpenClaw 部署侧配置。

## 测试与数据安全

```bash
uv run --no-sync python -m pytest -q
```

测试使用模拟数据或模拟 HTTP 响应，不应连接生产数据源。上线前分别验证攻击短路、缺数、历史回放，以及一次真实 `/ops` 调用是否只发出一条诊断请求。

不要提交 `.env`、生产日志、轨迹或密钥。限制轨迹访问权限并设保留周期；日志样本遮罩不能替代数据分级和复核。用于 SFT/DPO 前，从原始轨迹单独生成训练数据，脱敏、去重并用人工确认的标签，不把服务的推断直接当作真值。
