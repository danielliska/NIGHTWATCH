"""Streaming evaluation of Sigma correlation rules.

A single failed SSH login is noise; fifty of them from the same address in two
minutes is a brute-force attack.  Correlation rules express exactly that kind
of "many events / several different events within a time window" logic.

Supported correlation types (Sigma v2 specification):

``event_count``
    N matches of the referenced rule(s) within ``timespan``, per ``group-by``.
``value_count``
    N *distinct* values of ``condition.field`` within ``timespan`` - e.g. one
    source address trying many different user names (password spraying).
``temporal``
    All referenced rules matched within ``timespan`` (any order).
``temporal_ordered``
    All referenced rules matched within ``timespan`` in the listed order -
    e.g. "brute force, *then* a successful login from the same IP".

State is kept in sliding windows (deques) keyed by rule and group value.  When
a correlation fires its window is cleared, so the next alert needs a fresh set
of evidence; alert *aggregation* on top of that is handled by the alert store.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, List, Optional, Tuple

from ..schema import Event
from .sigma import CorrelationRule, resolve_field

MAX_EVIDENCE = 500


@dataclass
class _Entry:
    ts: float
    rule_id: str
    event_ids: Tuple[int, ...]
    value: Any = None


@dataclass
class CorrelationHit:
    rule: CorrelationRule
    group: Dict[str, Any]
    event_ids: List[int]
    details: Dict[str, Any]


def _compare(value: float, condition: Dict[str, Any]) -> bool:
    checks = []
    if "gt" in condition:
        checks.append(value > float(condition["gt"]))
    if "gte" in condition:
        checks.append(value >= float(condition["gte"]))
    if "lt" in condition:
        checks.append(value < float(condition["lt"]))
    if "lte" in condition:
        checks.append(value <= float(condition["lte"]))
    if "eq" in condition:
        checks.append(value == float(condition["eq"]))
    return bool(checks) and all(checks)


class Correlator:
    def __init__(self) -> None:
        self._windows: Dict[Tuple[str, Tuple[Any, ...]], Deque[_Entry]] = {}
        self._last_seen: Dict[Tuple[str, Tuple[Any, ...]], float] = {}
        self._updates = 0

    def reset(self) -> None:
        self._windows.clear()
        self._last_seen.clear()

    def _gc(self, now: float, max_span: int) -> None:
        stale = [k for k, ts in self._last_seen.items() if ts < now - max_span]
        for k in stale:
            self._windows.pop(k, None)
            self._last_seen.pop(k, None)

    def update(self, rule: CorrelationRule, matched_rule_id: str, event: Event,
               event_ids: List[int], ts: float, rule_aliases: Dict[str, str]) -> Optional[CorrelationHit]:
        group_values = tuple(resolve_field(event, f) for f in rule.group_by)
        if any(v is None or v == "" for v in group_values):
            return None
        key = (rule.id, group_values)
        window = self._windows.setdefault(key, deque())
        self._last_seen[key] = ts

        value = None
        if rule.type == "value_count":
            value = resolve_field(event, rule.condition["field"])
            if value is None:
                return None

        window.append(_Entry(ts, matched_rule_id, tuple(event_ids), value))
        while window and window[0].ts < ts - rule.timespan:
            window.popleft()

        self._updates += 1
        if self._updates % 5000 == 0:
            self._gc(ts, 86400)

        group = dict(zip(rule.group_by, group_values))
        fired, details = self._evaluate(rule, window, rule_aliases)
        if not fired:
            return None
        evidence: List[int] = []
        for entry in window:
            evidence.extend(entry.event_ids)
        evidence = list(dict.fromkeys(evidence))[-MAX_EVIDENCE:]
        details["window_start"] = window[0].ts
        details["window_end"] = window[-1].ts
        window.clear()
        return CorrelationHit(rule=rule, group=group, event_ids=evidence, details=details)

    @staticmethod
    def _evaluate(rule: CorrelationRule, window: Deque[_Entry],
                  aliases: Dict[str, str]) -> Tuple[bool, Dict[str, Any]]:
        if rule.type == "event_count":
            count = len(window)
            return _compare(count, rule.condition), {"count": count}

        if rule.type == "value_count":
            distinct = {str(e.value).lower() for e in window}
            ok = _compare(len(distinct), rule.condition)
            return ok, {"distinct_count": len(distinct), "field": rule.condition["field"],
                        "values": sorted(distinct)[:50]}

        wanted = [aliases[r] for r in rule.rules]
        if rule.type == "temporal":
            present = {e.rule_id for e in window}
            ok = all(w in present for w in wanted)
            return ok, {"rules_matched": [w for w in wanted if w in present]}

        # temporal_ordered: find the wanted rules as a subsequence of the window
        idx = 0
        for entry in window:
            if idx < len(wanted) and entry.rule_id == wanted[idx]:
                idx += 1
        return idx == len(wanted), {"sequence": wanted[:idx]}
