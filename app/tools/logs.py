import asyncio
import json
import re

import httpx
import yaml

from app.config import Settings
from app.graph.state import Probe
from app.tools.prometheus import collect_probes, headers, parse_vector_value, selector, synthetic_case


class Logs:
    """Loki aggregate query only. No raw lines or client identifiers are fetched."""

    def __init__(self, settings: Settings, client: httpx.AsyncClient):
        self.settings = settings
        self.client = client
        self.exclusions = self._load_exclusions(settings)

    @staticmethod
    def _load_exclusions(settings: Settings) -> list[str]:
        """Noise filter list (config/error_exclusions.yaml): log-component's own failures
        (e.g. plumelog write errors) must not count as business ERROR logs."""
        path = settings.error_exclusions_file or (settings.topology_dir / "error_exclusions.yaml")
        try:
            data = yaml.safe_load(open(path)) or {}
        except (OSError, yaml.YAMLError):
            return []
        patterns = data.get("patterns") if isinstance(data, dict) else None
        return [str(p) for p in patterns if str(p).strip()][:20] if isinstance(patterns, list) else []

    def _noise_filter(self) -> str:
        """LogQL line filters (no `or` — the WAF in front of Grafana blocks it).
        Patterns are matched case-insensitively: log text casing varies by service."""
        return "".join(
            f" !~ {json.dumps('(?i)' + re.escape(p), ensure_ascii=False)}" for p in self.exclusions
        )

    async def _count_via_ds_query(self, uid: str, query: str, timestamp: float) -> float | None:
        """Instant query through Grafana's unified /api/ds/query.

        The legacy /api/datasources/proxy/<uid>/loki/api/v1/query path answers 308 for
        some datasources (e.g. hrC30i8Vk redirects to the upstream Loki FQDN), which an
        httpx client that does not follow redirects surfaces as an error. /api/ds/query
        resolves the datasource server-side and works for every uid we use.
        """
        start_ms = int((timestamp - 60) * 1000)
        end_ms = int(timestamp * 1000)
        payload = {
            "queries": [{
                "refId": "A", "datasource": {"type": "loki", "uid": uid}, "expr": query,
                "queryType": "instant", "start": str(start_ms), "end": str(end_ms),
                "time": str(int(timestamp * 1000)),
            }],
            "from": str(start_ms), "to": str(end_ms),
        }
        response = await self.client.post(
            str(self.settings.grafana_url).rstrip("/") + "/api/ds/query",
            headers=headers(self.settings.grafana_bearer_token), json=payload,
        )
        response.raise_for_status()
        result = response.json().get("results", {}).get("A", {})
        if result.get("error"):
            raise ValueError(str(result["error"])[:200])
        for frame in result.get("frames") or []:
            fields = frame.get("schema", {}).get("fields") or []
            names = [f.get("name") for f in fields]
            idx = names.index("Value") if "Value" in names else (len(names) - 1 if names else 0)
            values = frame.get("data", {}).get("values") or []
            if len(values) > idx and values[idx]:
                return float(values[idx][-1])
        return None

    async def _count(self, labels: dict[str, str], timestamp: float, symptom: str,
                     loki_uid: str | None = None) -> float | None:
        if self.settings.mock_mode:
            return 35.0 if synthetic_case(symptom) == "normal" else 2.0
        labels = dict(labels)
        # Loki label values are case-sensitive: ERROR vs error appears across services.
        level = labels.get("level", "error")
        labels["level"] = f"(?i){re.escape(str(level))}"
        query = f"sum(count_over_time({selector(labels)}{self._noise_filter()}[5m]))"
        if loki_uid and self.settings.grafana_url:
            async with asyncio.timeout(self.settings.upstream_timeout_seconds):
                return await self._count_via_ds_query(loki_uid, query, timestamp)
        endpoint = str(self.settings.loki_url).rstrip("/") + "/loki/api/v1/query"
        request_headers = headers(self.settings.loki_bearer_token)
        if self.settings.loki_tenant_id:
            request_headers["X-Scope-OrgID"] = self.settings.loki_tenant_id
        async with asyncio.timeout(self.settings.upstream_timeout_seconds):
            response = await self.client.get(endpoint, params={"query": query, "time": str(int(timestamp * 1e9))},
                                             headers=request_headers)
            response.raise_for_status()
            return parse_vector_value(response.json())

    async def summary(self, labels: dict[str, str], timestamp: float, symptom: str,
                      loki_uid: str | None = None) -> dict[str, Probe]:
        return await collect_probes({"error_events_5m": self._count(labels, timestamp, symptom, loki_uid)})

    @staticmethod
    def _scrub(line: str) -> str:
        """Mask identifiers that can appear in free-text log lines. Never returns raw text."""
        head = line.split("\n", 1)[0][:400]
        head = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "<email>", head)
        head = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<ip>", head)
        head = re.sub(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+", "Bearer <redacted>", head)
        head = re.sub(
            r"(?i)\b(password|passwd|secret|token|api[_-]?key|authorization)(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;}]+)",
            r"\1\2<redacted>",
            head,
        )
        head = re.sub(r"[0-9a-fA-F]{8,}", "<hex>", head)
        head = re.sub(r"\b\d{7,}\b", "<num>", head)
        return head.strip()

    @staticmethod
    def _template(line: str) -> str:
        head = Logs._scrub(line)
        head = re.sub(r"traceId:\[\s*\]", "traceId:[]", head)
        head = re.sub(r"\[http-nio-\d+-exec-\d+\]", "[thread]", head)
        head = re.sub(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+", "<ts>", head)
        head = re.sub(r"\d+", "<n>", head)
        return head.strip()

    async def samples(self, labels: dict[str, str], timestamp: float, symptom: str,
                      loki_uid: str | None = None, limit: int = 200, keep: int = 5,
                      window_seconds: int = 900) -> dict:
        """Fetch recent ERROR log lines, dedupe into templates, keep the top `keep`.

        Owner 2026-12-18: backend http_5xx_ratio has no data source; use ERROR log counts
        as the backend evidence and hand a small set of log samples to the LLM.
        Raw lines never leave the process except as truncated, identifier-scrubbed text.
        """
        if self.settings.mock_mode:
            return {"status": "ok", "window_seconds": window_seconds, "total_lines": 0, "templates": []}
        uid = loki_uid or self.settings.business_loki_uid
        if not self.settings.grafana_url or not uid:
            return {"status": "skipped", "window_seconds": window_seconds}
        merged = {"level": "error", **labels}
        query = f"{selector(merged)}{self._noise_filter()}"
        start_ms = int((timestamp - window_seconds) * 1000)
        end_ms = int(timestamp * 1000)
        payload = {
            "queries": [{
                "refId": "A", "datasource": {"type": "loki", "uid": uid},
                "expr": query, "queryType": "range", "limit": limit,
                "start": str(start_ms), "end": str(end_ms),
            }],
            "from": str(start_ms), "to": str(end_ms),
        }
        try:
            response = await self.client.post(
                str(self.settings.grafana_url).rstrip("/") + "/api/ds/query",
                headers=headers(self.settings.grafana_bearer_token), json=payload,
            )
            response.raise_for_status()
            result = response.json().get("results", {}).get("A", {})
            if result.get("error"):
                raise ValueError(str(result["error"])[:200])
            lines: list[str] = []
            for frame in result.get("frames") or []:
                names = [f.get("name") for f in frame.get("schema", {}).get("fields") or []]
                if "Line" not in names:
                    continue
                idx = names.index("Line")
                columns = frame.get("data", {}).get("values") or []
                if idx < len(columns):
                    column = columns[idx]
                    if isinstance(column, str):
                        lines.append(column)
                    else:
                        lines.extend(item for item in column if isinstance(item, str))
        except (httpx.HTTPError, TimeoutError, ValueError, KeyError) as exc:
            return {"status": "error", "error": type(exc).__name__, "window_seconds": window_seconds}
        counts: dict[str, int] = {}
        seen_text: dict[str, str] = {}
        for line in lines:
            tpl = self._template(line)
            counts[tpl] = counts.get(tpl, 0) + 1
            # Only masked text leaves this method; raw log lines never do.
            seen_text.setdefault(tpl, self._scrub(line)[:300])
        ranked = sorted(counts.items(), key=lambda kv: -kv[1])[:keep]
        return {
            "status": "ok", "window_seconds": window_seconds, "total_lines": len(lines),
            "templates": [{"count": c, "sample": seen_text[t][:300]} for t, c in ranked],
        }
