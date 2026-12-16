import asyncio

import httpx

from app.config import Settings
from app.graph.state import Probe
from app.tools.prometheus import collect_probes, headers, parse_vector_value, selector, synthetic_case


class Logs:
    """Loki aggregate query only. No raw lines or client identifiers are fetched."""

    def __init__(self, settings: Settings, client: httpx.AsyncClient):
        self.settings = settings
        self.client = client

    async def _count(self, labels: dict[str, str], timestamp: float, symptom: str) -> float | None:
        if self.settings.mock_mode:
            return 35.0 if synthetic_case(symptom) == "normal" else 2.0
        labels = {"level": "error", **labels}
        query = f"sum(count_over_time({selector(labels)}[5m]))"
        endpoint = str(self.settings.loki_url).rstrip("/") + "/loki/api/v1/query"
        request_headers = headers(self.settings.loki_bearer_token)
        if self.settings.loki_tenant_id:
            request_headers["X-Scope-OrgID"] = self.settings.loki_tenant_id
        async with asyncio.timeout(self.settings.upstream_timeout_seconds):
            response = await self.client.get(endpoint, params={"query": query, "time": str(int(timestamp * 1e9))},
                                             headers=request_headers)
            response.raise_for_status()
            return parse_vector_value(response.json())

    async def summary(self, labels: dict[str, str], timestamp: float, symptom: str) -> dict[str, Probe]:
        return await collect_probes({"error_events_5m": self._count(labels, timestamp, symptom)})
