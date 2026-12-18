"""Fault-point localisation (ops level).

Answers one question: which hop/interface/error-form is failing, and is the error
raised by the service itself or returned by a downstream hop. No code-level root
cause analysis.

Evidence sources (read-only, Grafana data-source proxy):
  - AGW access log (gateway_loki_uid): 5xx rows -> requestUri / serverStatus / serverRouted
  - Nginx access log (nginx_loki_uid): 5xx rows -> upstream_status / upstream_addr / uri
  - business log (business_loki_uid): rows carrying exceptionClassName -> exception + app label

All queries run in parallel with a hard per-query timeout and degrade to
status="partial" instead of failing the diagnosis.
"""
import asyncio
import json
import re
from collections import Counter

import httpx

from app.config import Settings
from app.tools.prometheus import headers, selector

WINDOW_SECONDS = 300
ROW_LIMIT = 60


class FaultPointLocator:
    def __init__(self, settings: Settings, client: httpx.AsyncClient):
        self.settings = settings
        self.client = client

    # ---------- transport ----------
    async def _rows(self, uid: str, expr: str, start: float, end: float, limit: int = ROW_LIMIT):
        if not self.settings.grafana_url or not uid:
            return []
        payload = {
            "queries": [{"refId": "A", "datasource": {"type": "loki", "uid": uid}, "expr": expr,
                         "queryType": "range", "start": str(int(start * 1000)), "end": str(int(end * 1000)),
                         "limit": limit}],
            "from": str(int(start * 1000)), "to": str(int(end * 1000)),
        }
        async with asyncio.timeout(self.settings.upstream_timeout_seconds):
            response = await self.client.post(
                str(self.settings.grafana_url).rstrip("/") + "/api/ds/query",
                headers=headers(self.settings.grafana_bearer_token), json=payload,
            )
            response.raise_for_status()
            data = response.json()
        out = []
        for frame in (data.get("results", {}).get("A", {}).get("frames") or []):
            fields = frame.get("schema", {}).get("fields", [])
            names = [f.get("name") for f in fields]
            if "Line" not in names:
                continue
            li = names.index("Line")
            labels_idx = names.index("labels") if "labels" in names else None
            values = frame.get("data", {}).get("values", [])
            lines = values[li]
            labels = values[labels_idx] if labels_idx is not None else [{}] * len(lines)
            for i, line in enumerate(lines):
                lab = labels[i] if isinstance(labels, list) and i < len(labels) else {}
                out.append((lab if isinstance(lab, dict) else {}, str(line)))
        return out

    # ---------- queries ----------
    @staticmethod
    def _agw_expr(labels: dict[str, str]) -> str:
        return selector(labels) + ' | json | status_class="5xx"'

    @staticmethod
    def _nginx_expr(domain: str) -> str:
        return '{job="ngx-access"} |= "%s" |~ "status=5[0-9][0-9] "' % domain

    @staticmethod
    def _biz_expr(log_selector: dict[str, str]) -> str:
        labels = {k: v for k, v in log_selector.items() if k != "level"}
        return selector(labels) + ' |= "exceptionClassName"'

    # ---------- parsing ----------
    @staticmethod
    def _parse_agw(rows) -> dict:
        uris, routed, statuses, pools = Counter(), Counter(), Counter(), Counter()
        for _lab, line in rows:
            try:
                doc = json.loads(line)
            except (ValueError, TypeError):
                continue
            props = doc.get("properties") or {}
            uris[props.get("requestUri") or doc.get("requestUri")] += 1
            routed[props.get("serverRouted")] += 1
            statuses[doc.get("serverStatus") or props.get("serverStatus")] += 1
            pools[doc.get("backendPoolName")] += 1
        return {"samples": len(rows), "uris": uris, "routed": routed, "statuses": statuses, "pools": pools}

    @staticmethod
    def _parse_nginx(rows) -> dict:
        up_status, up_addr, uris, hosts = Counter(), Counter(), Counter(), Counter()
        for lab, line in rows:
            for pattern, bucket in ((r'upstream_status="([^"]*)"', up_status), (r'upstream_addr="([^"]*)"', up_addr),
                                    (r'uri="([^"]*)"', uris)):
                m = re.search(pattern, line)
                bucket[m.group(1) if m else "?"] += 1
            m = re.search(r'domain="([^"]+)"', line)
            hosts[m.group(1) if m else lab.get("host") or "?"] += 1
        return {"samples": len(rows), "upstream_status": up_status, "upstream_addr": up_addr, "uris": uris,
                "hosts": hosts}

    @staticmethod
    def _parse_biz(rows) -> dict:
        exceptions, apps = Counter(), Counter()
        for lab, line in rows:
            m = re.search(r'"exceptionClassName"\s*:\s*"([^"]+)"', line)
            if m:
                exceptions[m.group(1)] += 1
            if lab.get("app"):
                apps[lab["app"]] += 1
        return {"samples": len(rows), "exceptions": exceptions, "apps": apps}

    # ---------- main ----------
    async def locate(self, topology: dict, timestamp: float, domain: str, gateway_assessment: str,
                     gateway_5xx_count: float | None, attack_confirmed: bool) -> dict:
        base = {"layer": "unknown", "service": None, "interface": None, "error_form": "未知",
                "origin": "unknown", "confidence": "low", "note": "", "next_hop": None,
                "observations": {}}
        if attack_confirmed:
            base.update({"layer": "gateway", "error_form": "WAF 拦截 / 攻击特征", "origin": "gateway",
                         "confidence": "high", "note": "网关判定为攻击，已短路后端查询",
                         "next_hop": "人工复核 WAF 规则与影响面"})
            return base
        if self.settings.mock_mode:
            base.update({"layer": "mock", "interface": "/mock", "error_form": "HTTP 500",
                         "origin": "self", "confidence": "low", "note": "mock 模式占位"})
            return base
        if gateway_5xx_count is None:
            base.update({"error_form": "无 5xx", "note": "网关 5xx 计数缺失，未做关联"})
            return base
        if gateway_5xx_count == 0:
            base.update({"error_form": "无 5xx", "note": "网关 5xx 计数为 0（AGW，5 分钟窗口），未做关联"})
            return base

        gateway = topology.get("gateway", {})
        labels = gateway.get("prom_selector") or {}
        backend = topology.get("backend") or {}
        log_selector = backend.get("log_selector") or {}
        gateway_uid = gateway.get("loki_uid") or self.settings.gateway_loki_uid or ""
        nginx_uid = backend.get("nginx_loki_uid") or self.settings.nginx_loki_uid or ""
        business_uid = backend.get("loki_uid") or self.settings.business_loki_uid or ""
        start, end = timestamp - WINDOW_SECONDS, timestamp
        tasks = [
            self._rows(gateway_uid, self._agw_expr(labels), start, end),
            self._rows(nginx_uid, self._nginx_expr(domain), start, end),
            self._rows(business_uid, self._biz_expr(log_selector), start, end),
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        partial = any(isinstance(r, Exception) for r in results)
        rows = [r if isinstance(r, list) else [] for r in results]

        agw, nginx, biz = self._parse_agw(rows[0]), self._parse_nginx(rows[1]), self._parse_biz(rows[2])
        uri = agw["uris"].most_common(1)[0][0] if agw["uris"] else None
        status = agw["statuses"].most_common(1)[0][0] if agw["statuses"] else None
        up5_counter = Counter({s: c for s, c in nginx["upstream_status"].items() if str(s).startswith("5")})
        up5 = list(up5_counter)
        exception = biz["exceptions"].most_common(1)[0][0] if biz["exceptions"] else None
        app = biz["apps"].most_common(1)[0][0] if biz["apps"] else None
        agw_uris = {u for u in agw["uris"] if u}
        nginx_uris = {u for u in nginx["uris"] if u and u != "?"}
        matched_uris = agw_uris & nginx_uris
        base["observations"] = {
            "gateway": {"5xx_samples": agw["samples"], "top_uri": uri, "status": status,
                        "uris": dict(agw["uris"].most_common(5))},
            "nginx": {"5xx_samples": nginx["samples"], "upstream_5xx": dict(up5_counter),
                      "uris": dict(nginx["uris"].most_common(5))},
            "app": {"exception_samples": biz["samples"], "top_exception": exception, "top_app": app},
        }

        if uri:
            base["interface"] = uri
        if status:
            base["error_form"] = f"HTTP {status}"
        if matched_uris and up5:
            # Only attribute to the backend when AGW and Nginx saw 5xx on the same URI
            # within the same window. App exceptions have no request-level join, so they
            # are reported as an observation — never as proof of a self-fault.
            base["interface"] = max(matched_uris, key=lambda u: agw["uris"][u])
            base["layer"] = "backend"
            base["origin"] = "unknown"
            base["service"] = app if exception else None
            base["confidence"] = "medium" if exception else "low"
            addr = nginx["upstream_addr"].most_common(1)[0][0] if nginx["upstream_addr"] else None
            base["note"] = (f"AGW {status} 与 Nginx upstream {up5[0]} 在接口 {base['interface']} 上同时出现 5xx；"
                            f"upstream={addr}；"
                            + (f"应用侧观察到异常 {exception}（未与同一请求关联，未归因）" if exception
                               else "应用异常未观察到或未关联"))
            base["next_hop"] = "结合请求级 trace/日志确认是否应用自身故障"
        elif agw["samples"]:
            base["layer"] = "unknown"
            base["origin"] = "unknown"
            base["confidence"] = "low"
            if not nginx["samples"]:
                base["note"] = (f"AGW 观察到 {status}（接口 {uri}）；Nginx 侧无 5xx 样本"
                               "（样本 0，可能覆盖缺失），仅报告各层观察，未归因")
            else:
                nginx_top = nginx["uris"].most_common(1)[0][0] if nginx["uris"] else "?"
                base["note"] = (f"AGW 5xx 集中于 {uri}，Nginx 5xx 集中于 {nginx_top}，"
                               "接口无交集，仅报告各层观察，未归因")
        else:
            base["note"] = f"网关 5xx 计数 {gateway_5xx_count}，但 5 分钟窗口内未取到 5xx 样本"
        if partial:
            base["confidence"] = "low" if base["confidence"] == "medium" else base["confidence"]
            base["note"] = (base["note"] + "；部分查询超时/失败").strip("；")
        if gateway_assessment == "gateway_anomaly" and base["layer"] == "unknown":
            base.update({"layer": "gateway", "error_form": "4xx 异常升高", "confidence": "medium"})
        return base
