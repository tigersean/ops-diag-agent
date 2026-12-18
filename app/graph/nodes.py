import asyncio
import re
from datetime import datetime, timezone
import json
from time import monotonic
from typing import Any

import httpx

from app.config import Settings
from app.core.topology import TopologyResolver
from app.core.trajectory import TrajectoryWriter
from app.graph.state import DiagnosisState, Probe
from app.tools.fault_point import FaultPointLocator
from app.tools.logs import Logs
from app.tools.loki_gateway import LokiGateway
from app.tools.prometheus import Prometheus, headers


ATTACK_THRESHOLDS = {
    "qps_now": 50.0,
    "qps_multiplier": 3.0,
    "top_ip_share": .55,
    "http_4xx_ratio": .30,
    "waf_block_count": 100.0,
}

ANOMALY_THRESHOLDS = {
    "http_4xx_ratio": .13,  # above the designed ambiguous boundary (12%), below real incident signatures (14.9%+)
    "qps_now": 10.0,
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
    # Client-abandonment / gateway-error storm WITHOUT WAF involvement (e.g. the
    # 12/13 message-bus hang): elevated 4xx share over meaningful traffic. The
    # qps multiplier is deliberately NOT used — long incidents contaminate the 1h
    # baseline, so it stays near 1 exactly when it matters (replay-verified).
    if (four is not None and four >= ANOMALY_THRESHOLDS["http_4xx_ratio"] and
            qps is not None and qps >= ANOMALY_THRESHOLDS["qps_now"]):
        return "gateway_anomaly"
    # A single concentrated client IP (top_ip_share >= .40) is NOT enough to call a
    # traffic anomaly on its own: an established integration partner calls from a
    # small IP pool all day long. Only treat the concentration as suspicious when
    # traffic actually spiked (multiplier >= 1.3). Owner decision 2026-12-17.
    if None not in (qps, multiplier, ip_share, four, five, waf) and (
        multiplier < 2 and four < .10 and five < .03 and waf < 10
        and (ip_share < .40 or multiplier < 1.3)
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
        self.loki_gateway = LokiGateway(settings, client)
        self.fault_point = FaultPointLocator(settings, client)
        self.trajectory = TrajectoryWriter(settings.trajectory_dir)

    def resolve_topology_node(self, state: DiagnosisState) -> dict:
        start = monotonic()
        found = self.resolver.resolve_topology(state["domain"])
        topology = found.model_dump() if found else None
        return {"topology": topology, **with_step(state, "resolve_topology_node", start, {"topology": topology})}

    async def gateway_collect_node(self, state: DiagnosisState) -> dict:
        start = monotonic()
        timestamp = datetime.fromisoformat(state["query_at"]).timestamp()
        labels = state["topology"]["gateway"]["prom_selector"]
        if self.settings.gateway_backend == "loki":
            metrics = await self.loki_gateway.gateway(labels, timestamp, state["symptom"],
                                                      state["topology"]["gateway"].get("loki_uid"))
        else:
            metrics = await self.prometheus.gateway(labels, timestamp, state["symptom"])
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
            async with asyncio.timeout(settings.llm_timeout_seconds):
                payload = {"model": settings.llm_model, "messages": [
                    {"role": "system", "content": prompt},
                    {"role": "user", "content": json.dumps(metrics_only)},
                ], "stream": False}
                if settings.llm_request_extra:
                    payload.update(json.loads(settings.llm_request_extra))
                response = await self.client.post(
                    str(settings.llm_base_url).rstrip("/") + "/chat/completions",
                    headers=headers(settings.llm_api_key),
                    json=payload,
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

    def _with_ratios(self, metrics: dict[str, Probe]) -> dict[str, Probe]:
        """Derive 4xx/5xx ratios from raw counts + qps_now.

        Missing counts (status=no_data/error) stay missing: a missing series is NOT zero.
        Filling them with 0 would fabricate a healthy gateway assessment. Prometheus
        gateway mode emits ratios directly (no count probes) and is kept as-is."""
        qps = value(metrics, "qps_now")
        total = qps * 300 if qps is not None else None
        out = dict(metrics)
        for count_key, ratio_key in (("http_4xx_count", "http_4xx_ratio"), ("http_5xx_count", "http_5xx_ratio")):
            if count_key not in metrics:
                continue  # Prometheus gateway mode emits ratios directly; nothing to derive
            probe = metrics[count_key]
            if probe.get("status") != "ok" or probe.get("value") is None:
                out[ratio_key] = {"status": probe.get("status", "no_data"), "value": None,
                                  "elapsed_ms": 0.0}
                continue
            if total:
                out[ratio_key] = {"status": "ok", "value": probe["value"] / total, "elapsed_ms": 0.0}
            else:
                out[ratio_key] = {"status": "no_data", "value": None, "elapsed_ms": 0.0}
        # A no_data WAF probe may mean "no Blocked rows" or a missing log category; do
        # not guess. Keep the probe as no_data so the assessment treats it as unknown.
        return out

    async def gateway_judge_node(self, state: DiagnosisState) -> dict:
        start = monotonic()
        metrics = self._with_ratios(state["gateway_metrics"])
        assessment = assess_gateway(metrics)
        advice = await self._llm_advice(metrics) if assessment == "ambiguous" else {"status": "skipped"}
        result = {"gateway_metrics": metrics, "gateway_assessment": assessment, "attack_confirmed": assessment == "attack_confirmed",
                  "llm_assessment": advice}
        return {**result, **with_step(state, "gateway_judge_node", start, result)}

    async def backend_collect_node(self, state: DiagnosisState) -> dict:
        start = monotonic()
        if state.get("attack_confirmed"):
            raise RuntimeError("backend query forbidden after a conclusive gateway attack")
        timestamp = datetime.fromisoformat(state["query_at"]).timestamp()
        topology = state["topology"]["backend"]
        metrics, logs, samples = await asyncio.gather(
            self.prometheus.backend(topology, timestamp, state["symptom"]),
            self.logs.summary(topology["log_selector"], timestamp, state["symptom"], topology.get("loki_uid")),
            self.logs.samples(topology["log_selector"], timestamp, state["symptom"], topology.get("loki_uid")),
        )
        result = {"backend_metrics": metrics, "backend_logs": logs, "error_samples": samples}
        return {**result, **with_step(state, "backend_collect_node", start, result)}

    async def fault_point_node(self, state: DiagnosisState) -> dict:
        start = monotonic()
        timestamp = datetime.fromisoformat(state["query_at"]).timestamp()
        point = await self.fault_point.locate(
            state["topology"], timestamp, state["domain"], state.get("gateway_assessment") or "unknown",
            value(state.get("gateway_metrics", {}), "http_5xx_count"), bool(state.get("attack_confirmed")),
        )
        return {"fault_point": point, **with_step(state, "fault_point_node", start, {"fault_point": point})}

    def _related_domains(self, samples: dict, domain: str) -> list[str]:
        """Owner 2026-12-18: only follow domains that explicitly appear in ERROR logs."""
        found: list[str] = []
        for tpl in samples.get("templates") or []:
            for match in re.findall(r"\b((?:[a-z0-9][a-z0-9-]*\.)+dragonpass(?:go)?\.(?:com|cn))\b", tpl.get("sample") or "", flags=re.I):
                host = match.lower()
                if host not in (domain.lower(), f"www.{domain.lower()}") and host not in found:
                    found.append(host)
        return found[:5]

    async def _llm_error_analysis(self, domain: str, samples: dict, errors: float | None) -> dict:
        settings = self.settings
        if (settings.mock_mode or not settings.llm_error_analysis_enabled or not settings.llm_model
                or samples.get("status") != "ok" or not samples.get("templates")):
            return {"status": "skipped"}
        prompt = (
            "你是运维故障定位助手，只做故障点定位（层/服务/接口/错误形态），不要做代码级根因或修复方案。"
            "只输出 JSON：{\"error_form\": \"错误形态一句话\", \"layer\": \"gateway|app|db|mq|third_party|unknown\", \"summary\": \"中文摘要\", \"next_step\": \"下一步一级建议\"}。"
            "不要编造日志里没出现的服务名；信息不足时 layer 填 unknown。"
        )
        user = json.dumps({"domain": domain, "error_log_count_5m": errors,
                           "error_templates_15m": [{"count": t.get("count"), "sample": (t.get("sample") or "")[:200]}
                                                    for t in samples.get("templates") or []][:5]}, ensure_ascii=False)
        try:
            async with asyncio.timeout(settings.llm_timeout_seconds):
                payload = {"model": settings.llm_model, "messages": [
                    {"role": "system", "content": prompt}, {"role": "user", "content": user}], "stream": False}
                if settings.llm_request_extra:
                    payload.update(json.loads(settings.llm_request_extra))
                response = await self.client.post(
                    str(settings.llm_base_url).rstrip("/") + "/chat/completions",
                    headers=headers(settings.llm_api_key), json=payload,
                )
                response.raise_for_status()
                content = response.json()["choices"][0]["message"]["content"]
                start, end = content.find("{"), content.rfind("}")
                answer = json.loads(content[start:end + 1]) if start >= 0 and end > start else {}
                if not isinstance(answer, dict) or not answer:
                    raise ValueError("unexpected analysis")
                return {"status": "ok", "error_form": str(answer.get("error_form", ""))[:120],
                        "layer": str(answer.get("layer", "unknown"))[:32],
                        "summary": str(answer.get("summary", ""))[:300],
                        "next_step": str(answer.get("next_step", ""))[:200]}
        except (TimeoutError, httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as exc:
            return {"status": "unavailable", "error": type(exc).__name__}

    async def report_node(self, state: DiagnosisState) -> dict:
        start = monotonic()
        topology = state.get("topology")
        attack = state.get("attack_confirmed", False)
        anomaly = state.get("gateway_assessment") == "gateway_anomaly"
        ran_backend = "backend_metrics" in state
        lfm = None
        five_source = None
        if topology is None:
            verdict, conclusive = "topology_not_found", False
            conclusion = "拓扑未找到，未发起任何上游查询。"
            recommendations = ["核对域名并补充 topology_manual.yaml 后重试。"]
        elif attack:
            verdict, conclusive = "gateway_attack_confirmed", True
            conclusion = "网关指标满足已配置的攻击判定规则；已短路，未查询后端。"
            recommendations = ["复核 WAF 规则命中及影响范围。", "由人工确认后按预案限流或拦截，并持续观察误伤。"]
        elif anomaly:
            verdict, conclusive = "gateway_anomaly_observed", True
            conclusion = "网关 4xx 占比异常升高且流量倍数上升，非 WAF 拦截特征；疑似后端或依赖异常导致客户端放弃/失败响应。"
            recommendations = ["排查后端依赖（消息队列/数据库）与应用线程状态。",
                               "核对 4xx 明细（status/URI/client）确认影响面与来源。"]
        else:
            five = value(state.get("backend_metrics", {}), "http_5xx_ratio")
            five_source = "backend_http_5xx_ratio"
            if five is None:
                # Owner 2026-12-18: nginx is unchanged, so AGW 5xx tracks backend 5xx
                # closely; use the gateway ratio as the backend 5xx proxy when the backend
                # metric source is absent. Keep the source explicit in the report.
                gw_five = value(state.get("gateway_metrics", {}), "http_5xx_ratio")
                if gw_five is not None:
                    five, five_source = gw_five, "gateway_http_5xx_ratio_proxy"
            errors = value(state.get("backend_logs", {}), "error_events_5m")
            errors_observed = errors is not None and errors >= 10
            # ERROR log volume is NOT a request error rate. Confirm a backend error only
            # when the http_5xx_ratio signal exists AND the ERROR log stream corroborates;
            # otherwise report the observations separately and stay inconclusive.
            conclusive = five is not None and five >= .05 and errors_observed
            verdict = "backend_error_observed" if conclusive else "insufficient_evidence"
            gaps = []
            if five is None:
                gaps.append("后端 http_5xx_ratio 缺数据且网关 5xx 不可用，请求错误率未知")
            elif five_source != "backend_http_5xx_ratio":
                gaps.append(f"后端 http_5xx_ratio 缺数据，使用网关 5xx 比例代理（{five:.2%}）")
            gw_5xx = value(state.get("gateway_metrics", {}), "http_5xx_count")
            if gw_5xx:
                gaps.append(f"网关仍有 5xx（{int(gw_5xx)} 条/5m）")
            if errors_observed and not conclusive:
                gaps.append(f"观察到后端 ERROR 日志 {int(errors)} 条/5m（未经错误率确认）")
            samples = state.get("error_samples") or {}
            lfm = None
            if conclusive and samples.get("templates"):
                lfm = await self._llm_error_analysis(state["domain"], samples, errors)
                if lfm.get("status") == "ok" and lfm.get("summary"):
                    conclusion = f"已发现后端高错误率与错误日志积聚，初步错误形态：{lfm['summary']}（尚未定位具体根因）。"
                else:
                    lfm = None
            # Deliberately NOT conclusive healthy: a non-zero 5xx stream plus a missing
            # backend 5xx ratio means the failure layer is unconfirmed.
            if conclusive and lfm:
                conclusion = (f"已发现后端高错误率与错误日志积聚，初步错误形态：{lfm.get('summary')}"
                              f"（尚未定位具体根因）。")
            elif conclusive:
                conclusion = "已发现后端高错误率与错误日志积聚；尚未定位具体根因。"
            elif errors_observed and five is None:
                conclusion = (f"观察到后端 ERROR 日志 {int(errors)} 条/5m；请求错误率未知，"
                              "暂不能归因为后端异常。")
            else:
                conclusion = "现有证据不足以确认攻击或后端异常" + (f"（{'；'.join(gaps)}）。" if gaps else "。")
            recommendations = (["核对相同时间窗的最近发布、依赖及容量。"] if conclusive
                               else ["核对采集覆盖、信号缺失与事发时间，再由值班人员决定是否扩大范围。"] + gaps[:1])
        status = "conclusive" if conclusive else "inconclusive"
        disposition = "collected" if ran_backend else ("skipped_attack_confirmed" if attack else "skipped_topology_not_found")
        trace = with_step(state, "report_node", start, {"verdict": verdict, "status": status})["trace_steps"]
        report = {
            "request_id": state["request_id"], "domain": state["domain"], "status": status,
            "verdict": verdict, "conclusion": conclusion, "is_conclusive": conclusive,
            "attack_confirmed": attack, "backend_query": disposition, "recommendations": recommendations,
            "fault_point": state.get("fault_point") or ({
                "layer": "gateway", "service": None, "interface": None, "error_form": "WAF 拦截 / 攻击特征",
                "origin": "gateway", "confidence": "high", "note": "网关判定为攻击，已短路后端查询",
                "next_hop": "人工复核 WAF 规则与影响面"} if attack else None),
            "evidence": {"source": "mock" if self.settings.mock_mode else "live",
                         "evaluation_at": state["started_at"], "query_at": state["query_at"], "cluster": topology["cluster"] if topology else None,
                         "gateway_assessment": state.get("gateway_assessment"),
                         "gateway_metrics": state.get("gateway_metrics", {}),
                         "attack_thresholds": ATTACK_THRESHOLDS,
                         "anomaly_thresholds": ANOMALY_THRESHOLDS,
                         "llm_assessment": state.get("llm_assessment"),
                         "backend_metrics": state.get("backend_metrics", {}),
                         "backend_http_5xx_ratio_source": five_source,
                         "backend_logs": state.get("backend_logs", {}),
                         "error_samples": state.get("error_samples", {}),
                         "llm_error_analysis": lfm,
                         "related_domains": self._related_domains(state.get("error_samples") or {}, state["domain"])},
            "trace_steps": trace,
        }
        await self.trajectory.append(state["request_id"], {
            "schema_version": 1, "request_id": state["request_id"], "started_at": state["started_at"],
            "query_at": state["query_at"],
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "elapsed_ms": round((monotonic() - state["started_monotonic"]) * 1000, 2),
            "input": {"domain": state["domain"], "symptom": state["symptom"]},
            "trace_steps": trace, "report": report,
        })
        return {"verdict": verdict, "is_conclusive": conclusive, "trace_steps": trace, "report": report}
