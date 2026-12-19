import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.core.topology import TopologyResolver
from app.graph.nodes import Nodes
from app.main import create_app
from app.tools.logs import Logs
from app.tools.prometheus import Prometheus


ROOT = Path(__file__).resolve().parents[1]
DOMAIN = "shop.example.test"


def settings(tmp_path, **kwargs):
    return Settings(_env_file=None, mock_mode=True, topology_dir=ROOT / "config",
                    trajectory_dir=tmp_path, **kwargs)


def run(client, symptom="疑似攻击", domain=DOMAIN, **kwargs):
    return client.post("/api/v1/diagnose", json={"domain": domain, "symptom": symptom}, **kwargs)


def trace(tmp_path, report):
    records = (tmp_path / (report["request_id"] + ".jsonl")).read_text().splitlines()
    assert len(records) == 1
    event = json.loads(records[0])
    assert event["report"] == report
    assert event["elapsed_ms"] >= 0
    assert all(s["elapsed_ms"] >= 0 for s in event["trace_steps"])
    return event


def test_loki_gateway_query_shapes():
    from app.tools.loki_gateway import LokiGateway

    labels = {"environment": "hk-prd", "gateway_name": "EA-APPGW-PRD",
              "category": "ApplicationGatewayAccessLog", "host": "global-payment.dragonpass.com"}
    queries = LokiGateway.build_queries(labels)
    assert 'category="ApplicationGatewayAccessLog"' in queries["qps_now"]
    assert 'category="ApplicationGatewayFirewallLog"' in queries["waf_block_count"]
    assert '| json sc="status_class" | sc="4xx"' in queries["http_4xx_count"]
    assert 'properties.action' in queries["waf_block_count"]
    assert '"Blocked"' in queries["waf_block_count"]
    assert "http_4xx_ratio" not in queries
    assert " or " not in queries["qps_now"] + queries["waf_block_count"]
    assert "offset 5m" in queries["qps_multiplier"]
    assert 'sum by (clientIP)' in queries["top_ip_share"]
    assert 'host="global-payment.dragonpass.com"' in queries["qps_now"]


ANOMALY_METRICS = {
    "qps_now": {"status": "ok", "value": 27.0, "elapsed_ms": 1},
    "qps_multiplier": {"status": "ok", "value": 1.26, "elapsed_ms": 1},
    "top_ip_share": {"status": "ok", "value": 0.63, "elapsed_ms": 1},
    "http_4xx_ratio": {"status": "ok", "value": 0.18, "elapsed_ms": 1},
    "http_5xx_ratio": {"status": "ok", "value": 0.009, "elapsed_ms": 1},
    "waf_block_count": {"status": "ok", "value": 3, "elapsed_ms": 1},
}

CONTROL_METRICS = {
    "qps_now": {"status": "ok", "value": 16.7, "elapsed_ms": 1},
    "qps_multiplier": {"status": "ok", "value": 1.04, "elapsed_ms": 1},
    "top_ip_share": {"status": "ok", "value": 0.78, "elapsed_ms": 1},
    "http_4xx_ratio": {"status": "ok", "value": 0.02, "elapsed_ms": 1},
    "http_5xx_ratio": {"status": "ok", "value": 0.011, "elapsed_ms": 1},
    "waf_block_count": {"status": "ok", "value": 7, "elapsed_ms": 1},
}


def test_gateway_anomaly_observed(tmp_path):
    with (patch.object(Prometheus, "gateway", new_callable=AsyncMock) as gw,
          patch.object(Prometheus, "backend", new_callable=AsyncMock) as metrics,
          patch.object(Logs, "summary", new_callable=AsyncMock) as logs,
          TestClient(create_app(settings(tmp_path))) as client):
        gw.return_value = ANOMALY_METRICS
        metrics.return_value = {"cpu_cores": {"status": "ok", "value": 2.1, "elapsed_ms": 1},
                                "http_5xx_ratio": {"status": "ok", "value": 0.015, "elapsed_ms": 1}}
        logs.return_value = {"error_events_5m": {"status": "ok", "value": 12, "elapsed_ms": 1}}
        response = run(client, symptom="4xx 异常升高")
        assert response.status_code == 200, response.text
        report = response.json()
        assert report["status"] == "conclusive"
        assert report["verdict"] == "gateway_anomaly_observed"
        assert report["attack_confirmed"] is False
        assert report["backend_query"] == "collected"


def test_control_window_does_not_fire_anomaly(tmp_path):
    with (patch.object(Prometheus, "gateway", new_callable=AsyncMock) as gw,
          patch.object(Prometheus, "backend", new_callable=AsyncMock) as metrics,
          patch.object(Logs, "summary", new_callable=AsyncMock) as logs,
          TestClient(create_app(settings(tmp_path))) as client):
        gw.return_value = CONTROL_METRICS
        metrics.return_value = {"cpu_cores": {"status": "ok", "value": 2.1, "elapsed_ms": 1},
                                "http_5xx_ratio": {"status": "ok", "value": 0.015, "elapsed_ms": 1}}
        logs.return_value = {"error_events_5m": {"status": "ok", "value": 12, "elapsed_ms": 1}}
        response = run(client, symptom="例行检查")
        assert response.status_code == 200, response.text
        report = response.json()
        assert report["verdict"] != "gateway_anomaly_observed"
        assert report["attack_confirmed"] is False


def test_attack_short_circuits_both_backend_tools(tmp_path):
    with (patch.object(Prometheus, "backend", new_callable=AsyncMock) as metrics,
          patch.object(Logs, "summary", new_callable=AsyncMock) as logs,
          patch.object(Nodes, "_llm_advice", new_callable=AsyncMock) as llm,
          TestClient(create_app(settings(tmp_path))) as client):
        response = run(client, domain="SHOP.EXAMPLE.TEST.")
        assert response.status_code == 200, response.text
        report = response.json()
        assert report["attack_confirmed"] and report["status"] == "conclusive"
        assert report["backend_query"] == "skipped_attack_confirmed"
        metrics.assert_not_called()
        logs.assert_not_called()
        llm.assert_not_called()
        event = trace(tmp_path, report)
        assert event["input"] == {"domain": DOMAIN, "symptom": "疑似攻击"}
        assert [s["node"] for s in event["trace_steps"]] == [
            "resolve_topology_node", "gateway_collect_node", "gateway_judge_node", "report_node",
        ]
        assert event["trace_steps"][1]["result"]["prometheus_gateway"]["waf_block_count"]["value"] == 1100


@pytest.mark.parametrize("symptom,verdict,status", [
    ("normal", "backend_error_observed", "conclusive"),
    ("ambiguous", "insufficient_evidence", "inconclusive"),
])
def test_fallback_collects_both_backend_sources(tmp_path, symptom, verdict, status):
    with TestClient(create_app(settings(tmp_path))) as client:
        response = run(client, symptom)
        assert response.status_code == 200
        report = response.json()
    assert report["backend_query"] == "collected"
    assert report["verdict"] == verdict and report["status"] == status
    assert report["evidence"]["backend_metrics"]["cpu_cores"]["status"] == "ok"
    assert report["evidence"]["backend_logs"]["error_events_5m"]["status"] == "ok"
    trace(tmp_path, report)


def test_unknown_domain_has_no_probes_and_is_recorded(tmp_path):
    with (patch.object(Prometheus, "gateway", new_callable=AsyncMock) as gateway,
          patch.object(Prometheus, "backend", new_callable=AsyncMock) as backend,
          patch.object(Logs, "summary", new_callable=AsyncMock) as logs,
          TestClient(create_app(settings(tmp_path))) as client):
        report = run(client, domain="unknown.example.test").json()
    assert report["status"] == "inconclusive"
    assert [s["node"] for s in report["trace_steps"]] == ["resolve_topology_node", "report_node"]
    gateway.assert_not_called()
    backend.assert_not_called()
    logs.assert_not_called()
    trace(tmp_path, report)


def test_topology_merges_labels_without_broadening_domain_lookup():
    topology = TopologyResolver(ROOT / "config").resolve_topology(DOMAIN)
    assert topology.gateway.prom_selector == {
        "cluster": "aks-uat", "ingress": "public", "virtual_host": DOMAIN,
    }
    assert topology.backend.prom_selector["service"] == "checkout"
    assert topology.backend.log_selector == {
        "cluster": "aks-uat", "namespace": "commerce", "service_name": "checkout",
    }


def test_auth_and_validation(tmp_path):
    with TestClient(create_app(settings(tmp_path, diag_api_key="test-auth"))) as client:
        assert client.get("/health").json() == {"status": "ok"}
        assert run(client).status_code == 401
        headers = {"Authorization": "Bearer test-auth"}
        assert run(client, domain="https://example.test/path", headers=headers).status_code == 422
        assert run(client, headers=headers).status_code == 200
    assert len(list(tmp_path.glob("*.jsonl"))) == 1


def test_live_mode_http_contract_and_parallel_gateway_collection(tmp_path):
    seen = []
    all_arrived = None

    async def handler(request):
        nonlocal all_arrived
        if all_arrived is None:
            all_arrived = asyncio.Event()
        q = request.url.params["query"]
        seen.append(q)
        assert request.url.host == "prom.example.test"
        assert request.url.path == "/api/v1/query"
        assert 'virtual_host="shop.example.test"' in q and 'host="shop.example.test"' not in q.replace("virtual_host", "virtual")
        assert request.headers["Authorization"] == "Bearer prom-test"
        if len(seen) == 6:
            all_arrived.set()
        await asyncio.wait_for(all_arrived.wait(), timeout=1.0)
        result = 1100 if "increase(" in q else 12 if "offset" in q else .83 if "client_ip" in q else (
            .68 if 'status=~"4.."' in q else .01 if 'status=~"5.."' in q else 360
        )
        return httpx.Response(200, json={"status": "success", "data": {
            "resultType": "vector", "result": [{"metric": {}, "value": [0, str(result)]}],
        }})

    real = Settings(_env_file=None, mock_mode=False, topology_dir=ROOT / "config",
                    trajectory_dir=tmp_path, prometheus_url="https://prom.example.test",
                    prometheus_bearer_token="prom-test", loki_url="https://loki.example.test")
    with TestClient(create_app(real, httpx.MockTransport(handler))) as client:
        response = run(client)
    assert response.status_code == 200
    assert response.json()["backend_query"] == "skipped_attack_confirmed"
    assert len(seen) == 6


def test_metric_failure_and_llm_cannot_establish_attack(tmp_path):
    seen = []

    async def handler(request):
        seen.append(request.url.host)
        if request.url.host == "llm.example.test":
            payload = json.loads(request.content)
            assert request.url.path == "/v1/chat/completions"
            assert "私人备注" not in str(payload)
            content = json.dumps({"assessment": "likely_traffic_anomaly", "attack_confirmed": True})
            return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})
        if request.url.host == "loki.example.test":
            assert request.url.path == "/loki/api/v1/query"
            assert 'level=~"(?i)error"' in request.url.params["query"]
            return httpx.Response(200, json={"status": "success", "data": {"resultType": "vector", "result": []}})
        return httpx.Response(503)

    real = Settings(_env_file=None, mock_mode=False, topology_dir=ROOT / "config",
                    trajectory_dir=tmp_path, prometheus_url="https://prom.example.test",
                    loki_url="https://loki.example.test", llm_base_url="https://llm.example.test/v1",
                    llm_api_key="llm-test", llm_model="test-model")
    with TestClient(create_app(real, httpx.MockTransport(handler))) as client:
        response = run(client, "私人备注")
    report = response.json()
    assert response.status_code == 200
    assert report["status"] == "inconclusive" and not report["attack_confirmed"]
    assert report["backend_query"] == "collected"
    assert report["evidence"]["gateway_metrics"]["qps_now"]["error"] == "503"
    assert report["evidence"]["backend_logs"]["error_events_5m"]["status"] == "no_data"
    assert seen.count("llm.example.test") == seen.count("loki.example.test") == 1


CONCENTRATED_NO_SPIKE = {
    "qps_now": {"status": "ok", "value": 21.9, "elapsed_ms": 1},
    "qps_multiplier": {"status": "ok", "value": 1.01, "elapsed_ms": 1},
    "top_ip_share": {"status": "ok", "value": 0.71, "elapsed_ms": 1},
    "http_4xx_ratio": {"status": "ok", "value": 0.016, "elapsed_ms": 1},
    "http_5xx_ratio": {"status": "ok", "value": 0.008, "elapsed_ms": 1},
    "waf_block_count": {"status": "ok", "value": 6, "elapsed_ms": 1},
    "http_5xx_count": {"status": "ok", "value": 54, "elapsed_ms": 1},
}


def test_concentrated_ip_without_spike_is_not_ambiguous(tmp_path):
    """高 IP 集中但无突增、4xx 低 → 不判 ambiguous；5xx 缺数时不得用 ERROR 日志数替代错误率。"""
    from app.graph.nodes import assess_gateway

    assert assess_gateway(CONCENTRATED_NO_SPIKE) == "normal"
    with (patch.object(Prometheus, "gateway", new_callable=AsyncMock) as gw,
          patch.object(Prometheus, "backend", new_callable=AsyncMock) as metrics,
          patch.object(Logs, "summary", new_callable=AsyncMock) as logs,
          TestClient(create_app(settings(tmp_path))) as client):
        gw.return_value = CONCENTRATED_NO_SPIKE
        metrics.return_value = {
            "cpu_cores": {"status": "ok", "value": 13.6, "elapsed_ms": 1},
            "http_5xx_ratio": {"status": "no_data", "value": None, "elapsed_ms": 1},
            "tcp_established": {"status": "ok", "value": 1168, "elapsed_ms": 1},
        }
        logs.return_value = {"error_events_5m": {"status": "ok", "value": 285, "elapsed_ms": 1}}
        response = run(client, symptom="健康体检")
        assert response.status_code == 200, response.text
        report = response.json()
    assert report["status"] == "inconclusive"
    assert report["verdict"] == "insufficient_evidence"
    assert report["evidence"]["gateway_assessment"] == "normal"
    assert "比例代理" in report["conclusion"]
    assert "ERROR 日志" in report["conclusion"]


def test_fault_point_is_a_fixed_report_field(tmp_path):
    with TestClient(create_app(settings(tmp_path))) as client:
        report = run(client, "normal").json()
    point = report.get("fault_point")
    assert isinstance(point, dict)
    for key in ("layer", "service", "interface", "error_form", "origin", "confidence", "note", "next_hop"):
        assert key in point


def test_naive_at_is_normalized_before_future_check(tmp_path):
    with TestClient(create_app(settings(tmp_path))) as client:
        ok = client.post("/api/v1/diagnose", json={
            "domain": DOMAIN, "symptom": "normal", "at": "2026-01-05T10:00:00"})
        assert ok.status_code == 200, ok.text
        future = client.post("/api/v1/diagnose", json={
            "domain": DOMAIN, "symptom": "normal", "at": "2999-01-01T00:00:00"})
        assert future.status_code == 422


def test_missing_gateway_counts_stay_unknown_not_zero(tmp_path):
    from app.graph.nodes import assess_gateway

    nodes = Nodes(settings(tmp_path), TopologyResolver(ROOT / "config"), httpx.AsyncClient())
    metrics = {
        "qps_now": {"status": "ok", "value": 10.0, "elapsed_ms": 1},
        "http_4xx_count": {"status": "no_data", "value": None, "elapsed_ms": 1},
        "http_5xx_count": {"status": "no_data", "value": None, "elapsed_ms": 1},
        "waf_block_count": {"status": "no_data", "value": None, "elapsed_ms": 1},
    }
    out = nodes._with_ratios(metrics)
    assert out["http_4xx_ratio"] == {"status": "no_data", "value": None, "elapsed_ms": 0.0}
    assert out["http_5xx_ratio"] == {"status": "no_data", "value": None, "elapsed_ms": 0.0}
    assert out["waf_block_count"]["status"] == "no_data"
    assert assess_gateway(out) == "ambiguous"


def test_error_sample_text_is_masked(tmp_path):
    line = "2026-12-18 10:00:00.123 ERROR user alice@example.com token=abc123 ip 10.1.2.3"
    template = Logs._template(line)
    for secret in ("alice@example.com", "abc123", "10.1.2.3"):
        assert secret not in template
    scrubbed = Logs._scrub(line)
    for secret in ("alice@example.com", "abc123", "10.1.2.3"):
        assert secret not in scrubbed

    async def handler(request):
        return httpx.Response(200, json={"results": {"A": {"frames": [{
            "schema": {"fields": [{"name": "Line"}]},
            "data": {"values": [[line]]},
        }]}}})

    real = Settings(_env_file=None, mock_mode=False, topology_dir=ROOT / "config", trajectory_dir=tmp_path,
                    prometheus_url="https://prom.example.test", loki_url="https://loki.example.test",
                    grafana_url="https://grafana.example.test", grafana_bearer_token="g",
                    error_exclusions_file=tmp_path / "none.yaml")

    async def collect():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await Logs(real, client).samples({"app": "checkout"}, 1_700_000_000, "5xx", loki_uid="biz")

    result = asyncio.run(collect())
    assert result["status"] == "ok" and result["templates"]
    sample = result["templates"][0]["sample"]
    for secret in ("alice@example.com", "abc123", "10.1.2.3"):
        assert secret not in sample


def test_fault_point_does_not_join_unrelated_layers(tmp_path):
    from app.tools.fault_point import FaultPointLocator

    agw_line = json.dumps({"properties": {"requestUri": "/one"}, "serverStatus": 500,
                           "backendPoolName": "pool"})
    nginx_line = 'upstream_status="502" upstream_addr="10.0.0.1:8080" uri="/two" domain="shop.example.test"'
    biz_line = '{"exceptionClassName":"java.lang.NullPointerException","message":"boom"}'
    nginx_rows = [nginx_line]

    async def handler(request):
        expr = json.loads(request.content)["queries"][0]["expr"]
        if "status_class" in expr:
            rows, labels = [agw_line], [{}]
        elif "ngx-access" in expr:
            rows, labels = nginx_rows, [{}]
        else:
            rows, labels = [biz_line], [{"app": "other-app"}]
        return httpx.Response(200, json={"results": {"A": {"frames": [{
            "schema": {"fields": [{"name": "Line"}, {"name": "labels"}]},
            "data": {"values": [rows, labels]},
        }]}}})

    real = Settings(_env_file=None, mock_mode=False, topology_dir=ROOT / "config", trajectory_dir=tmp_path,
                    prometheus_url="https://prom.example.test", loki_url="https://loki.example.test",
                    grafana_url="https://grafana.example.test", grafana_bearer_token="g",
                    gateway_loki_uid="gw", nginx_loki_uid="ng", business_loki_uid="biz")
    topology = {
        "gateway": {"prom_selector": {"cluster": "uat"}, "loki_uid": "gw"},
        "backend": {"log_selector": {"service_name": "checkout"}, "nginx_loki_uid": "ng", "loki_uid": "biz"},
    }

    async def locate():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await FaultPointLocator(real, client).locate(
                topology, 1_700_000_000, DOMAIN, "normal", 10.0, False)

    point = asyncio.run(locate())
    assert point["layer"] == "unknown"
    assert point["origin"] == "unknown"
    assert point["confidence"] == "low"
    assert "无交集" in point["note"]
    assert point["observations"]["gateway"]["top_uri"] == "/one"
    assert point["observations"]["nginx"]["uris"] == {"/two": 1}

    nginx_rows = []
    point = asyncio.run(locate())
    assert point["layer"] == "unknown"
    assert "Nginx 侧无 5xx 样本" in point["note"]


def test_empty_5xx_on_working_stream_is_zero_not_missing():
    from app.tools.loki_gateway import LokiGateway

    probes = {
        "qps_now": {"status": "ok", "value": 86.0, "elapsed_ms": 1},
        "http_4xx_count": {"status": "ok", "value": 640.0, "elapsed_ms": 1},
        "http_5xx_count": {"status": "no_data", "value": None, "elapsed_ms": 1},
        "waf_block_count": {"status": "no_data", "value": None, "elapsed_ms": 1},
    }
    out = LokiGateway._resolve_empty_status_counts(dict(probes))
    assert out["http_5xx_count"]["status"] == "ok" and out["http_5xx_count"]["value"] == 0.0
    assert out["waf_block_count"]["status"] == "no_data"

    # Every status signal missing: never fabricate zero/healthy.
    missing = {k: {"status": "no_data", "value": None, "elapsed_ms": 1} for k in probes}
    missing["qps_now"] = {"status": "ok", "value": 86.0, "elapsed_ms": 1}
    out = LokiGateway._resolve_empty_status_counts(dict(missing))
    assert out["http_5xx_count"]["status"] == "no_data"


def test_backend_ratio_falls_back_to_gateway_proxy(tmp_path):
    gw = dict(CONCENTRATED_NO_SPIKE)
    gw["http_5xx_ratio"] = {"status": "ok", "value": 0.02, "elapsed_ms": 1}
    with (patch.object(Prometheus, "gateway", new_callable=AsyncMock) as gateway,
          patch.object(Prometheus, "backend", new_callable=AsyncMock) as metrics,
          patch.object(Logs, "summary", new_callable=AsyncMock) as logs,
          TestClient(create_app(settings(tmp_path))) as client):
        gateway.return_value = gw
        metrics.return_value = {
            "cpu_cores": {"status": "ok", "value": 13.6, "elapsed_ms": 1},
            "http_5xx_ratio": {"status": "no_data", "value": None, "elapsed_ms": 1},
        }
        logs.return_value = {"error_events_5m": {"status": "ok", "value": 12, "elapsed_ms": 1}}
        report = run(client, symptom="健康体检").json()
    assert report["evidence"]["backend_http_5xx_ratio_source"] == "gateway_http_5xx_ratio_proxy"
    assert "网关 5xx 比例代理" in report["conclusion"]
