from contextlib import asynccontextmanager
from datetime import datetime, timezone
from secrets import compare_digest
from time import monotonic
from typing import Annotated, Any, Literal
from uuid import uuid4

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from app.config import Settings, get_settings
from app.core.topology import TopologyResolver, normalize_domain
from app.graph.nodes import Nodes
from app.graph.state import TraceStep
from app.graph.workflow import build_workflow


class DiagnoseInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domain: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=254)]
    symptom: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
    at: datetime | None = None  # optional historical instant (ISO 8601) for incident replay
    _normalize = field_validator("domain")(normalize_domain)


class DiagnoseReport(BaseModel):
    request_id: str
    domain: str
    status: Literal["conclusive", "inconclusive"]
    verdict: str
    conclusion: str
    is_conclusive: bool
    attack_confirmed: bool
    backend_query: Literal["collected", "skipped_attack_confirmed", "skipped_topology_not_found"]
    recommendations: list[str]
    fault_point: dict[str, Any] | None = None
    evidence: dict[str, Any]
    trace_steps: list[TraceStep] = Field(default_factory=list)


def create_app(settings: Settings | None = None, transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(api: FastAPI):
        config = settings or get_settings()
        resolver = TopologyResolver(config.topology_dir)
        async with httpx.AsyncClient(
            timeout=config.upstream_timeout_seconds, follow_redirects=False, trust_env=False,
            limits=httpx.Limits(max_connections=40, max_keepalive_connections=20), transport=transport,
        ) as client:
            api.state.config = config
            api.state.workflow = build_workflow(Nodes(config, resolver, client))
            yield

    api = FastAPI(title="ops-diag-agent", version="0.1.0", lifespan=lifespan)

    @api.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @api.post("/api/v1/diagnose", response_model=DiagnoseReport)
    async def diagnose(
        body: DiagnoseInput, request: Request, authorization: Annotated[str | None, Header()] = None,
    ):
        secret = request.app.state.config.diag_api_key
        if secret:
            expected = f"Bearer {secret.get_secret_value()}".encode()
            if not compare_digest((authorization or "").encode(), expected):
                raise HTTPException(status_code=401, detail="Unauthorized", headers={"WWW-Authenticate": "Bearer"})
        request_id = str(uuid4())
        now_dt = datetime.now(timezone.utc)
        at = body.at
        if at is not None and at.tzinfo is None:
            at = at.replace(tzinfo=timezone.utc)  # naive ISO treated as UTC
        if at is not None and at > now_dt:
            raise HTTPException(status_code=422, detail="at cannot be in the future")
        query_at = (at or now_dt).astimezone(timezone.utc)
        try:
            state = await request.app.state.workflow.ainvoke({
                "domain": body.domain, "symptom": body.symptom,
                "request_id": request_id,
                "started_at": now_dt.isoformat(),
                "query_at": query_at.isoformat(),
                "started_monotonic": monotonic(), "trace_steps": [],
            })
        except OSError:
            raise HTTPException(status_code=503, detail={
                "message": "diagnosis trajectory could not be recorded", "request_id": request_id,
            }) from None
        return state["report"]

    return api


app = create_app()
