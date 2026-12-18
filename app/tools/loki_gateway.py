import asyncio

import httpx

from app.config import Settings
from app.graph.state import Probe
from app.tools.prometheus import (
    ATTACK,
    AMBIGUOUS,
    NORMAL,
    collect_probes,
    headers,
    parse_vector_value,
    selector,
    synthetic_case,
)


class LokiGateway:
    """Gateway metrics from AGW access logs via Loki metric queries.

    Same Probe contract as Prometheus.gateway; chosen by GATEWAY_BACKEND=loki.
    Stream labels come from validated topology; log lines are JSON and parsed
    inside LogQL with `| json` (httpStatus, clientIP). Raw lines never leave Loki.
    """

    def __init__(self, settings: Settings, client: httpx.AsyncClient):
        self.settings = settings
        self.client = client

    def _endpoint(self, loki_uid: str | None = None) -> tuple[str, dict[str, str]]:
        uid = loki_uid or self.settings.gateway_loki_uid
        if self.settings.grafana_url and uid:
            base = str(self.settings.grafana_url).rstrip("/")
            endpoint = base + f"/api/datasources/proxy/uid/{uid}/loki/api/v1/query"
            return endpoint, headers(self.settings.grafana_bearer_token)
        return str(self.settings.loki_url).rstrip("/") + "/loki/api/v1/query", headers(self.settings.loki_bearer_token)

    @staticmethod
    def build_queries(labels: dict[str, str]) -> dict[str, str]:
        sel = selector(labels)
        waf_sel = selector({**labels, "category": "ApplicationGatewayFirewallLog"})
        total5 = f"sum(count_over_time({sel}[5m]))"
        total1h = f"sum(count_over_time({sel}[1h] offset 5m))"
        return {
            "qps_now": f"({total5}) / 300",
            "qps_multiplier": f"(({total5}) / 300) / (({total1h}) / 3600 > 0)",
            "top_ip_share": f"max(sum by (clientIP) (count_over_time({sel} | json [5m]))) / ({total5} > 0)",
            "http_4xx_count": f'sum(count_over_time({sel} | json sc="status_class" | sc="4xx" [5m]))',
            "http_5xx_count": f'sum(count_over_time({sel} | json sc="status_class" | sc="5xx" [5m]))',
            "waf_block_count": (
                f'sum(count_over_time({waf_sel} | json act="properties.action" | act="Blocked" [5m]))'
            ),
        }

    async def _instant(self, expr: str, timestamp: float, mock_value: float, loki_uid: str | None = None) -> float | None:
        if self.settings.mock_mode:
            return mock_value
        endpoint, request_headers = self._endpoint(loki_uid)
        async with asyncio.timeout(self.settings.upstream_timeout_seconds):
            response = await self.client.get(
                endpoint, params={"query": expr, "time": str(int(timestamp * 1e9))}, headers=request_headers
            )
            response.raise_for_status()
            return parse_vector_value(response.json())

    async def gateway(self, labels: dict[str, str], timestamp: float, symptom: str,
                      loki_uid: str | None = None) -> dict[str, Probe]:
        queries = self.build_queries(labels)
        mock = {"attack": ATTACK, "normal": NORMAL, "ambiguous": AMBIGUOUS}[synthetic_case(symptom)]
        probes = await collect_probes(
            {key: self._instant(query, timestamp, mock[key], loki_uid) for key, query in queries.items()}
        )
        return self._resolve_empty_status_counts(probes)

    @staticmethod
    def _resolve_empty_status_counts(probes: dict[str, Probe]) -> dict[str, Probe]:
        """Empty 5xx vector on a proven-working stream means zero events, not missing data.

        Loki returns an empty result for both "no matching rows" and a broken query, so only
        infer zero when sibling queries on the same selector/JSON path succeeded with traffic.
        When every status-class count is missing, keep no_data (never fabricate a healthy
        gateway). WAF uses a separate log category and is left untouched.
        """
        five = probes.get("http_5xx_count")
        four = probes.get("http_4xx_count") or {}
        qps = probes.get("qps_now") or {}
        if (five and five.get("status") == "no_data" and four.get("status") == "ok"
                and qps.get("status") == "ok" and (qps.get("value") or 0) > 0):
            probes["http_5xx_count"] = {"status": "ok", "value": 0.0, "elapsed_ms": 0.0}
        return probes
