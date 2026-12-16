from typing_extensions import NotRequired, TypedDict
from typing import Any


class Probe(TypedDict):
    status: str
    value: float | None
    elapsed_ms: float
    error: NotRequired[str]


class TraceStep(TypedDict):
    node: str
    elapsed_ms: float
    result: dict[str, Any]


class DiagnosisState(TypedDict, total=False):
    request_id: str
    started_at: str
    started_monotonic: float
    domain: str
    symptom: str
    topology: dict[str, Any] | None
    gateway_metrics: dict[str, Probe]
    backend_metrics: dict[str, Probe]
    backend_logs: dict[str, Probe]
    attack_confirmed: bool
    gateway_assessment: str
    llm_assessment: dict[str, Any]
    verdict: str
    is_conclusive: bool
    trace_steps: list[TraceStep]
    report: dict[str, Any]
