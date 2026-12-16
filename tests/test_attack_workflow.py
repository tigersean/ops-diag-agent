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
            assert 'level="error"' in request.url.params["query"]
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
