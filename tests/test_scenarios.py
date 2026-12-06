"""The most important tests: every attack is detected, normal traffic is not."""

from collections import Counter

import pytest

from nightwatch.detection.engine import DetectionEngine, load_rules
from nightwatch.generator import SCENARIOS, generate
from nightwatch.parsers import ParseStats, parse_line

from .conftest import ROOT

RULES = load_rules([ROOT / "rules"])


def run(lines):
    eng = DetectionEngine(RULES)
    stats = ParseStats()
    events = []
    for i, ln in enumerate(lines):
        stats.total += 1
        e = parse_line(ln.line, hint=ln.hint)
        if e:
            stats.parsed += 1
            e["_id"] = i
            events.append(e)
    return Counter(d.rule.id for d in eng.run(events)), stats


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5])
def test_background_noise_raises_no_alerts(seed):
    fired, stats = run(generate(minutes=240, scenarios=[], seed=seed))
    assert stats.failed == 0
    assert stats.total > 3000
    assert fired == Counter(), f"false positives on clean traffic: {dict(fired)}"


@pytest.mark.parametrize("scenario_id", list(SCENARIOS))
@pytest.mark.parametrize("seed", [7, 99])
def test_scenario_is_fully_detected(scenario_id, seed):
    sc = SCENARIOS[scenario_id]
    fired, stats = run(generate(minutes=90, scenarios=[scenario_id], seed=seed, noise_level=1.0))
    assert stats.failed == 0
    missing = [r for r in sc.expected_rules if r not in fired]
    assert not missing, f"{scenario_id}: rules that did not fire: {missing}"
    unexpected = [r for r in fired if r not in sc.expected_rules]
    assert not unexpected, f"{scenario_id}: unexpected detections: {unexpected}"


def test_every_rule_is_exercised_by_some_scenario():
    """Each alerting rule is covered by at least one scenario (no dead rules)."""
    expected = {r for sc in SCENARIOS.values() for r in sc.expected_rules}
    eng = DetectionEngine(RULES)
    alerting = {r.id for r in RULES if r.id not in eng.suppressed}
    untested = alerting - expected
    # rules kept for real-world data but not part of a scenario yet
    allowed = {"ssh_root_login", "web_shell", "linux_firewall_disabled", "win_account_lockout"}
    assert untested <= allowed | expected, untested
