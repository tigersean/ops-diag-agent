import pytest

from app.tools.log_triggers import evaluate


def test_ignore_small_or_missing():
    assert evaluate(None).action == "ignore"
    assert evaluate(0).action == "ignore"
    assert evaluate(9).action == "ignore"
    assert evaluate(15, gateway_5xx_ratio=.0).action == "observe"


def test_immediate_requires_gateway_5xx():
    assert evaluate(150, gateway_5xx_ratio=.06).action == "diagnose"
    decision = evaluate(150, gateway_5xx_ratio=None)
    assert decision.action == "observe"


def test_suspected_requires_baseline_gateway_and_sustain():
    kwargs = dict(baseline_5m=5, gateway_5xx_ratio=.03, consecutive_polls=2)
    assert evaluate(40, **kwargs).action == "diagnose"
    assert evaluate(40, baseline_5m=20, gateway_5xx_ratio=.03, consecutive_polls=2).action == "observe"
    assert evaluate(40, baseline_5m=5, gateway_5xx_ratio=.01, consecutive_polls=2).action == "observe"
    assert evaluate(40, baseline_5m=5, gateway_5xx_ratio=.03, consecutive_polls=1).action == "observe"


def test_4xx_cross_evidence():
    decision = evaluate(40, baseline_5m=5, gateway_5xx_ratio=.001, gateway_4xx_ratio=.06,
                        gateway_4xx_baseline_ratio=.02, consecutive_polls=2)
    assert decision.action == "diagnose"
    # 4xx high but not above its own baseline -> no cross-evidence
    assert evaluate(40, baseline_5m=5, gateway_5xx_ratio=.001, gateway_4xx_ratio=.06,
                    gateway_4xx_baseline_ratio=.05, consecutive_polls=2).action == "observe"


def test_cooldown_blocks():
    assert evaluate(500, gateway_5xx_ratio=.5, cooldown_active=True).action == "ignore"
