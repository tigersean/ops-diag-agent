"""Rule engine for ERROR-log driven diagnosis triggers.

Pure logic (no I/O) so the alert path and the optional periodic scanner share
exactly the same decision. Rules are documented in config/log_diag_triggers.yaml.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


DEFAULTS: dict[str, Any] = {
    "immediate": {
        "error_events_5m": 100,
        "gateway_5xx_ratio": 0.05,
    },
    "suspected": {
        "error_events_5m": 30,
        "baseline_multiplier": 3.0,
        "consecutive_polls": 2,
        "gateway_5xx_ratio": 0.02,
        "gateway_4xx_ratio": 0.05,
        "gateway_4xx_ratio_multiplier": 1.5,
    },
    "observe": {"error_events_5m": 10},
    "ignore_below": 10,
}


@dataclass(frozen=True)
class TriggerDecision:
    action: str  # diagnose | observe | ignore
    level: str | None  # immediate | suspected
    reason: str


def _merge(overrides: dict[str, Any] | None) -> dict[str, Any]:
    merged = {key: dict(value) if isinstance(value, dict) else value for key, value in DEFAULTS.items()}
    for key, value in (overrides or {}).items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key].update(value)
        else:
            merged[key] = value
    return merged


def evaluate(
    error_count_5m: float | None,
    *,
    baseline_5m: float | None = None,
    gateway_5xx_ratio: float | None = None,
    gateway_4xx_ratio: float | None = None,
    gateway_4xx_baseline_ratio: float | None = None,
    consecutive_polls: int = 1,
    cooldown_active: bool = False,
    config: dict[str, Any] | None = None,
) -> TriggerDecision:
    """Decide what an ERROR-log signal should do.

    Cross-evidence is mandatory: log volume alone never triggers a diagnosis.
    Missing gateway ratios are treated as "unknown", not as passing evidence.
    """
    c = _merge(config)
    if cooldown_active:
        return TriggerDecision("ignore", None, "cooldown_active")
    if error_count_5m is None:
        return TriggerDecision("ignore", None, "error_count_missing")

    errors = float(error_count_5m)
    if errors < c["ignore_below"]:
        return TriggerDecision("ignore", None, f"error_events_5m={errors:.0f}<{c['ignore_below']}")

    imm = c["immediate"]
    if (
        errors >= imm["error_events_5m"]
        and gateway_5xx_ratio is not None
        and gateway_5xx_ratio >= imm["gateway_5xx_ratio"]
    ):
        return TriggerDecision(
            "diagnose",
            "immediate",
            f"error_events_5m={errors:.0f}>={imm['error_events_5m']} "
            f"and gateway_5xx_ratio={gateway_5xx_ratio:.2%}>={imm['gateway_5xx_ratio']:.0%}",
        )

    sus = c["suspected"]
    multiplier_ok = baseline_5m is not None and baseline_5m > 0 and errors >= baseline_5m * sus["baseline_multiplier"]
    if baseline_5m is not None and baseline_5m <= 0 and errors >= sus["error_events_5m"]:
        # No baseline history (e.g. first run): require the absolute floor.
        multiplier_ok = True
    gateway_5xx_ok = gateway_5xx_ratio is not None and gateway_5xx_ratio >= sus["gateway_5xx_ratio"]
    four_x_multiplier_ok = (
        gateway_4xx_ratio is not None
        and gateway_4xx_ratio >= sus["gateway_4xx_ratio"]
        and (
            gateway_4xx_baseline_ratio is None
            or gateway_4xx_ratio >= gateway_4xx_baseline_ratio * sus["gateway_4xx_ratio_multiplier"]
        )
    )
    gateway_ok = gateway_5xx_ok or four_x_multiplier_ok
    sustained = consecutive_polls >= sus["consecutive_polls"]
    if errors >= sus["error_events_5m"] and multiplier_ok and gateway_ok and sustained:
        return TriggerDecision(
            "diagnose",
            "suspected",
            f"error_events_5m={errors:.0f}>=baseline*{sus['baseline_multiplier']} "
            f"for {consecutive_polls} consecutive polls with gateway cross-evidence",
        )

    if errors >= c["observe"]["error_events_5m"]:
        detail = (
            f"error_events_5m={errors:.0f} observe-only "
            f"(multiplier_ok={multiplier_ok}, gateway_ok={gateway_ok}, sustained={sustained})"
        )
        return TriggerDecision("observe", None, detail)
    return TriggerDecision("ignore", None, f"error_events_5m={errors:.0f} below observe floor")
