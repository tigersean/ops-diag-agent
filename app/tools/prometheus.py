import asyncio
import json
import math
from time import monotonic
from typing import Awaitable

import httpx

from app.config import Settings
from app.core.topology import checked_selector
from app.graph.state import Probe

ATTACK = dict(qps_now=360, qps_multiplier=12, top_ip_share=.83, http_4xx_ratio=.68,
              http_5xx_ratio=.01, waf_block_count=1100, http_4xx_count=73440, http_5xx_count=1080)
NORMAL = dict(qps_now=35, qps_multiplier=1.05, top_ip_share=.12, http_4xx_ratio=.03,
              http_5xx_ratio=.006, waf_block_count=0, http_4xx_count=315, http_5xx_count=63)
AMBIGUOUS = dict(qps_now=100, qps_multiplier=4, top_ip_share=.15, http_4xx_ratio=.12,
                 http_5xx_ratio=.07, waf_block_count=0, http_4xx_count=3600, http_5xx_count=2100)


REGEX_CHARS = set("|*+?()[]{}^$\\")


def selector(labels: dict[str, str], extra: str = "") -> str:
    # Values come from validated topology, not directly from a request.
    # Values containing regex metachars (e.g. host alternation) use =~; plain values stay exact =.
    checked_selector(labels)
    terms = []
    for name, value in sorted(labels.items()):
        op = "=~" if any(char in REGEX_CHARS for char in value) else "="
        terms.append(f"{name}{op}{json.dumps(value, ensure_ascii=False)}")
    return "{" + ",".join(terms + ([extra] if extra else [])) + "}"


def headers(token) -> dict[str, str]:
    return {"Authorization": "Bearer " + token.get_secret_value()} if token else {}


def synthetic_case(symptom: str) -> str:
    text = symptom.casefold()
    if "ambiguous" in text or "不明确" in text:
        return "ambiguous"
    if "normal" in text or "正常" in text:
        return "normal"
    return "attack"


async def collect_probes(queries: dict[str, Awaitable[float | None]]) -> dict[str, Probe]:
    async def one(query) -> Probe:
        started = monotonic()
        try:
            value = await query
            if value is not None and (not math.isfinite(value) or value < 0):
                value = None
            return {"status": "ok" if value is not None else "no_data", "value": value,
                    "elapsed_ms": round((monotonic() - started) * 1000, 2)}
        except (httpx.HTTPError, TimeoutError, TypeError, ValueError, KeyError, IndexError) as exc:
            # Never log raw URLs, tokens, response bodies, or tool exception messages.
            reason = str(exc.response.status_code) if isinstance(exc, httpx.HTTPStatusError) else type(exc).__name__
            return {"status": "error", "value": None, "error": reason,
                    "elapsed_ms": round((monotonic() - started) * 1000, 2)}

    results = await asyncio.gather(*(one(query) for query in queries.values()))
    return dict(zip(queries, results, strict=True))


def parse_vector_value(payload: dict) -> float | None:
    if payload["status"] != "success" or payload.get("warnings") or payload.get("infos"):
        raise ValueError("upstream returned errors or warnings")
    data = payload["data"]
    if data["resultType"] != "vector":
        raise ValueError("expected an instant vector")
    samples = data["result"]
    if not samples:
        return None
    if len(samples) != 1:
        raise ValueError("expected one aggregate series")
    return float(samples[0]["value"][1])


class Prometheus:
    def __init__(self, settings: Settings, client: httpx.AsyncClient):
        self.settings = settings
        self.client = client

    async def _instant(self, expr: str, timestamp: float, mock_value: float) -> float | None:
        if self.settings.mock_mode:
            return mock_value
        endpoint = str(self.settings.prometheus_url).rstrip("/") + "/api/v1/query"
        async with asyncio.timeout(self.settings.upstream_timeout_seconds):
            response = await self.client.get(endpoint, params={"query": expr, "time": timestamp},
                                             headers=headers(self.settings.prometheus_bearer_token))
            response.raise_for_status()
            return parse_vector_value(response.json())

    async def gateway(self, labels: dict[str, str], timestamp: float, symptom: str) -> dict[str, Probe]:
        req = "gateway_http_requests_total"
        scope = selector(labels)
        now = f"sum(rate({req}{scope}[5m]))"
        # Non-overlapping baseline from [65m,5m] before the instant.
        base = f"sum(rate({req}{scope}[1h] offset 5m))"
        by_ip = selector(labels, 'client_ip!=""')
        by_status = selector(labels, 'status=~"[1-5][0-9]{2}"')
        status_total = f"sum(rate({req}{by_status}[5m]))"
        four = selector(labels, 'status=~"4.."')
        five = selector(labels, 'status=~"5.."')
        expr = {
            "qps_now": now,
            "qps_multiplier": f"({now}) / ({base} > 0)",
            "top_ip_share": f"max(sum by (client_ip) (rate({req}{by_ip}[5m]))) / ({now} > 0)",
            "http_4xx_ratio": f"sum(rate({req}{four}[5m])) / clamp_min({status_total}, 1e-6)",
            "http_5xx_ratio": f"sum(rate({req}{five}[5m])) / clamp_min({status_total}, 1e-6)",
            "waf_block_count": f"sum(increase(gateway_waf_blocked_total{scope}[5m]))",
        }
        mock = {"attack": ATTACK, "normal": NORMAL, "ambiguous": AMBIGUOUS}[synthetic_case(symptom)]
        return await collect_probes({key: self._instant(query, timestamp, mock[key]) for key, query in expr.items()})

    async def backend(self, backend_cfg: dict, timestamp: float, symptom: str) -> dict[str, Probe]:
        labels = backend_cfg.get("prom_selector") or {}
        scope = selector(labels)
        by_status = selector(labels, 'status=~"[1-5][0-9]{2}"')
        five = selector(labels, 'status=~"5.."')
        total = f"sum(rate(backend_http_requests_total{by_status}[5m]))"
        cpu_metric = backend_cfg.get("cpu_metric")
        normal = synthetic_case(symptom) == "normal"
        error = .12 if normal else .015
        probes: dict[str, Awaitable[float | None]] = {
            "http_5xx_ratio": self._instant(
                f"sum(rate(backend_http_requests_total{five}[5m])) / clamp_min({total}, 1e-6)",
                timestamp, error,
            ),
        }
        if cpu_metric:
            cpu_selector = backend_cfg.get("cpu_selector") or labels
            # Azure Monitor gauge (percent 0-100); rate() is for counters, use the instant average.
            probes["cpu_percent"] = self._instant(
                f"avg({cpu_metric}{selector(cpu_selector)})", timestamp, 45.0
            )
        elif backend_cfg.get("cpu_expr"):
            # k8s pods: no percent gauge; full PromQL supplied in topology (rate(container_cpu_usage_seconds_total)*100)
            probes["cpu_percent"] = self._instant(str(backend_cfg["cpu_expr"]), timestamp, 45.0)
        else:
            cpu = 1.25 if normal else 2.1
            probes["cpu_cores"] = self._instant(
                f"sum(rate(process_cpu_seconds_total{scope}[5m]))", timestamp, cpu
            )
        tcp_selector = backend_cfg.get("tcp_selector")
        if tcp_selector:
            tcp_sel = selector(tcp_selector)
            probes["tcp_established"] = self._instant(
                f"sum(node_netstat_Tcp_CurrEstab{tcp_sel})", timestamp, 200.0 if normal else 900.0
            )
            probes["retrans_ratio"] = self._instant(
                f'sum(rate(node_netstat_Tcp_RetransSegs{tcp_sel}[5m])) / clamp_min(sum(rate(node_netstat_Tcp_OutSegs{tcp_sel}[5m])), 1e-6)',
                timestamp, 0.0004 if normal else 0.006,
            )
        return await collect_probes(probes)
