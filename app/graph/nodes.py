import asyncio
from datetime import datetime, timezone
import json
from time import monotonic
from typing import Any

import httpx

from app.config import Settings
from app.core.topology import TopologyResolver
from app.core.trajectory import TrajectoryWriter
from app.graph.state import DiagnosisState, Probe
from app.tools.logs import Logs
from app.tools.prometheus import Prometheus, headers


ATTACK_THRESHOLDS = {
    "qps_now": 50.0,
    "qps_multiplier": 3.0,
    "top_ip_share": .55,
    "http_4xx_ratio": .30,
    "waf_block_count": 100.0,
}


def value(metrics: dict[str, Probe], key: str) -> float | None:
    return metrics.get(key, {}).get("value")


def assess_gateway(metrics: dict[str, Probe]) -> str:
    qps = value(metrics, "qps_now")
    multiplier = value(metrics, "qps_multiplier")
    ip_share = value(metrics, "top_ip_share")
    four = value(metrics, "http_4xx_ratio")
    five = value(metrics, "http_5xx_ratio")
    waf = value(metrics, "waf_block_count")
    t = ATTACK_THRESHOLDS

    def ge(number, name):
        return number is not None and number >= t[name]

    if (ge(qps, "qps_now") and ge(multiplier, "qps_multiplier") and
            ge(waf, "waf_block_count") and (ge(ip_share, "top_ip_share") or ge(four, "http_4xx_ratio"))):
        return "attack_confirmed"
    if None not in (qps, multiplier, ip_share, four, five, waf) and (
        multiplier < 2 and ip_share < .40 and four < .10 and five < .03 and waf < 10
    ):
        return "normal"
    return "ambiguous"


def with_step(state: DiagnosisState, name: str, start: float, result: dict[str, Any]) -> dict:
    return {"trace_steps": [*state.get("trace_steps", []), {
        "node": name, "elapsed_ms": round((monotonic() - start) * 1000, 2), "result": result,
    }]}


class Nodes:
    def __init__(self, settings: Settings, resolver: TopologyResolver, client: httpx.AsyncClient):
        self.settings = settings
        self.resolver = resolver
        self.client = client
        self.prometheus = Prometheus(settings, client)
        self.logs = Logs(settings, client)
        self.trajectory = TrajectoryWriter(settings.trajectory_dir)

    def resolve_topology_node(self, state: DiagnosisState) -> dict:
        start = monotonic()
        found = self.resolver.resolve_topology(state["domain"])
        topology = found.model_dump() if found else None
        return {"topology": topology, **with_step(state, "resolve_topology_node", start, {"topology": topology})}

    async def gateway_collect_node(self, state: DiagnosisState) -> dict:
        start = monotonic()
        timestamp = datetime.fromisoformat(state["started_at"]).timestamp()
        metrics = await self.prometheus.gateway(state["topology"]["gateway"]["prom_selector"], timestamp, state["symptom"])
        return {"gateway_metrics": metrics,
                **with_step(state, "gateway_collect_node", start, {"prometheus_gateway": metrics})}

    async def _llm_advice(self, metrics: dict[str, Probe]) -> dict:
        settings = self.settings
        if settings.mock_mode or not settings.llm_model:
            return {"status": "skipped"}
        metrics_only = {key: item["value"] for key, item in metrics.items()}
        # The advisory cannot set attack_confirmed, trigger tools or affect routing.
        prompt = (
            'Summarize numeric gateway telemetry. Reply with exactly a JSON object '
            'with a single key "assessment": "likely_traffic_anomaly", '
            '"possibly_backend_related", or "insufficient_data". Never confirm an attack.'
        )
        try:
            async with asyncio.timeout(min(2.0, settings.upstream_timeout_seconds)):
                response = await self.client.post(
                    str(settings.llm_base_url).rstrip("/") + "/chat/completions",
                    headers=headers(settings.llm_api_key),
                    json={"model": settings.llm_model, "messages": [
                        {"role": "system", "content": prompt},
                        {"role": "user", "content": json.dumps(metrics_only)},
                    ], "stream": False},
                )
                response.raise_for_status()
                answer = json.loads(response.json()["choices"][0]["message"]["content"])
                if not isinstance(answer, dict) or answer.get("assessment") not in (
                    "likely_traffic_anomaly", "possibly_backend_related", "insufficient_data"
                ):
                    raise ValueError("unexpected advisory")
                return {"status": "ok", "assessment": answer["assessment"]}
        except (TimeoutError, httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as exc:
            return {"status": "unavailable", "error": type(exc).__name__}

    async def gateway_judge_node(self, state: DiagnosisState) -> dict:
        start = monotonic()
        metrics = state["gateway_metrics"]
        assessment = assess_gateway(metrics)
        advice = await self._llm_advice(metrics) if assessment == "ambiguous" else {"status": "skipped"}
        result = {"gateway_assessment": assessment, "attack_confirmed": assessment == "attack_confirmed",
                  "llm_assessment": advice}
        return {**result, **with_step(state, "gateway_judge_node", start, result)}

    async def backend_collect_node(self, state: DiagnosisState) -> dict:
        start = monotonic()
        if state.get("attack_confirmed"):
            raise RuntimeError("backend query forbidden after a conclusive gateway attack")
        timestamp = datetime.fromisoformat(state["started_at"]).timestamp()
        topology = state["topology"]["backend"]
        metrics, logs = await asyncio.gather(
            self.prometheus.backend(topology["prom_selector"], timestamp, state["symptom"]),
            self.logs.summary(topology["log_selector"], timestamp, state["symptom"]),
        )
        result = {"backend_metrics": metrics, "backend_logs": logs}
        return {**result, **with_step(state, "backend_collect_node", start, result)}

    async def report_node(self, state: DiagnosisState) -> dict:
        start = monotonic()
        topology = state.get("topology")
        attack = state.get("attack_confirmed", False)
        ran_backend = "backend_metrics" in state
        if topology is None:
            verdict, conclusive = "topology_not_found", False
            conclusion = "拓扑未找到，未发起任何上游查询。"
            recommendations = ["核对域名并补充 topology_manual.yaml 后重试。"]
        elif attack:
            verdict, conclusive = "gateway_attack_confirmed", True
            conclusion = "网关指标满足已配置的攻击判定规则；已短路，未查询后端。"
            recommendations = ["复核 WAF 规则命中及影响范围。", "由人工确认后按预案限流或拦截，并持续观察误伤。"]
        else:
            five = value(state.get("backend_metrics", {}), "http_5xx_ratio")
            errors = value(state.get("backend_logs", {}), "error_events_5m")
            conclusive = five is not None and errors is not None and five >= .05 and errors >= 10
            verdict = "backend_error_observed" if conclusive else "insufficient_evidence"
            conclusion = ("已发现后端高错误率与错误日志积聚；尚未定位具体根因。" if conclusive
                          else "现有证据不足以确认攻击或后端异常。")
            recommendations = (["核对相同时间窗的最近发布、依赖及容量。"] if conclusive
                               else ["核对采集覆盖、信号缺失与事发时间，再由值班人员决定是否扩大范围。"])
        status = "conclusive" if conclusive else "inconclusive"
        disposition = "collected" if ran_backend else ("skipped_attack_confirmed" if attack else "skipped_topology_not_found")
        trace = with_step(state, "report_node", start, {"verdict": verdict, "status": status})["trace_steps"]
        report = {
            "request_id": state["request_id"], "domain": state["domain"], "status": status,
            "verdict": verdict, "conclusion": conclusion, "is_conclusive": conclusive,
            "attack_confirmed": attack, "backend_query": disposition, "recommendations": recommendations,
            "evidence": {"source": "mock" if self.settings.mock_mode else "live",
                         "evaluation_at": state["started_at"], "cluster": topology["cluster"] if topology else None,
                         "gateway_assessment": state.get("gateway_assessment"),
                         "gateway_metrics": state.get("gateway_metrics", {}),
                         "attack_thresholds": ATTACK_THRESHOLDS,
                         "llm_assessment": state.get("llm_assessment"),
                         "backend_metrics": state.get("backend_metrics", {}),
                         "backend_logs": state.get("backend_logs", {})},
            "trace_steps": trace,
        }
        await self.trajectory.append(state["request_id"], {
            "schema_version": 1, "request_id": state["request_id"], "started_at": state["started_at"],
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "elapsed_ms": round((monotonic() - state["started_monotonic"]) * 1000, 2),
            "input": {"domain": state["domain"], "symptom": state["symptom"]},
            "trace_steps": trace, "report": report,
        })
        return {"verdict": verdict, "is_conclusive": conclusive, "trace_steps": trace, "report": report}
