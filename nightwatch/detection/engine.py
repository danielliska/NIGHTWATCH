"""Detection engine: runs every enabled rule against a stream of events.

Flow for each event::

    event --> base Sigma rules --match--> Detection (alert candidate)
                                   \\--> correlation rules consuming that rule
                                             \\--fire--> Detection
                                                  \\--> correlations consuming *that* correlation

Base rules that are only building blocks of a correlation (e.g. "single failed
SSH login") are *suppressed*: they feed the correlation but do not raise alerts
of their own, unless the correlation sets ``generate: true``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Union

from ..schema import Event, parse_iso
from .correlation import Correlator
from .sigma import CorrelationRule, RuleMeta, SigmaError, SigmaRule, load_rule_file

AnyRule = Union[SigmaRule, CorrelationRule]

LEVEL_SCORE = {"informational": 10, "low": 25, "medium": 50, "high": 75, "critical": 95}
DEFAULT_ENTITY_FIELDS = ("source.ip", "user.name", "host.name", "destination.ip", "user.target.name")


@dataclass
class Detection:
    rule: RuleMeta
    timestamp: str
    event_ids: List[int]
    trigger: Event
    group: Dict[str, Any] = field(default_factory=dict)
    details: Dict[str, Any] = field(default_factory=dict)

    @property
    def kind(self) -> str:
        return self.rule.kind

    @property
    def score(self) -> int:
        return LEVEL_SCORE.get(self.rule.level, 50)

    def entities(self) -> Dict[str, Any]:
        """Entities (IPs, users, hosts) the alert is about - used for grouping into cases."""
        fields = self.rule.entity_fields or list(DEFAULT_ENTITY_FIELDS)
        ents: Dict[str, Any] = {}
        for f in fields:
            v = self.group.get(f, self.trigger.get(f))
            if v not in (None, ""):
                ents[f] = v
        for k, v in self.group.items():
            ents.setdefault(k, v)
        return ents

    def dedup_key(self) -> str:
        ents = self.entities()
        keys = self.rule.entity_fields or sorted(ents)
        parts = [f"{k}={ents.get(k)}" for k in keys]
        return self.rule.id + "|" + "|".join(parts)


def discover_rule_files(paths: Iterable[Union[str, Path]]) -> List[Path]:
    files: List[Path] = []
    for p in paths:
        p = Path(p)
        if p.is_dir():
            files.extend(sorted(x for x in p.rglob("*") if x.suffix in (".yml", ".yaml")))
        elif p.exists():
            files.append(p)
    return files


def load_rules(paths: Iterable[Union[str, Path]]) -> List[AnyRule]:
    rules: List[AnyRule] = []
    seen: Set[str] = set()
    for f in discover_rule_files(paths):
        for rule in load_rule_file(f):
            if rule.id in seen:
                raise SigmaError(f"duplicate rule id '{rule.id}' in {f}")
            seen.add(rule.id)
            rules.append(rule)
    return rules


class DetectionEngine:
    def __init__(self, rules: Iterable[AnyRule]):
        self.correlator = Correlator()
        self.set_rules(list(rules))

    # ------------------------------------------------------------------ setup
    def set_rules(self, rules: List[AnyRule]) -> None:
        self.rules: Dict[str, AnyRule] = {r.id: r for r in rules}
        self.aliases: Dict[str, str] = {}
        for r in rules:
            for alias in (r.id, r.name, r.title):
                if alias:
                    self.aliases[str(alias)] = r.id

        self.base_rules: List[SigmaRule] = [r for r in rules if isinstance(r, SigmaRule)]
        self.correlations: List[CorrelationRule] = [r for r in rules if isinstance(r, CorrelationRule)]
        self.consumers: Dict[str, List[CorrelationRule]] = {}
        self.suppressed: Set[str] = set()

        for corr in self.correlations:
            for ref in corr.rules:
                target = self.aliases.get(ref)
                if target is None:
                    raise SigmaError(f"correlation '{corr.id}' references unknown rule '{ref}'")
                if target == corr.id:
                    raise SigmaError(f"correlation '{corr.id}' references itself")
                self.consumers.setdefault(target, []).append(corr)
                if isinstance(self.rules[target], SigmaRule) and not corr.generate:
                    self.suppressed.add(target)
        self._check_cycles()
        self.correlator.reset()

    def _check_cycles(self) -> None:
        def visit(rid: str, stack: Set[str]) -> None:
            if rid in stack:
                raise SigmaError(f"correlation cycle involving '{rid}'")
            stack.add(rid)
            for c in self.consumers.get(rid, []):
                visit(c.id, stack)
            stack.discard(rid)
        for r in self.rules:
            visit(r, set())

    def set_enabled(self, rule_id: str, enabled: bool) -> None:
        self.rules[rule_id].enabled = enabled

    # ------------------------------------------------------------- execution
    def process(self, event: Event) -> List[Detection]:
        out: List[Detection] = []
        ts_iso = event["@timestamp"]
        ts = parse_iso(ts_iso).timestamp()
        eid = event.get("_id")
        ids = [eid] if eid is not None else []
        for rule in self.base_rules:
            if not rule.enabled:
                continue
            try:
                hit = rule.matches(event)
            except Exception:  # a broken rule must never stop the pipeline
                hit = False
            if not hit:
                continue
            if rule.id not in self.suppressed:
                out.append(Detection(rule=rule, timestamp=ts_iso, event_ids=list(ids), trigger=event))
            self._feed(rule.id, event, ids, ts, out)
        return out

    def _feed(self, rule_id: str, event: Event, ids: List[int], ts: float,
              out: List[Detection], depth: int = 0) -> None:
        if depth > 8:
            return
        for corr in self.consumers.get(rule_id, []):
            if not corr.enabled:
                continue
            hit = self.correlator.update(corr, rule_id, event, ids, ts, self.aliases)
            if hit is None:
                continue
            det = Detection(rule=corr, timestamp=event["@timestamp"], event_ids=hit.event_ids,
                            trigger=event, group=hit.group, details=hit.details)
            out.append(det)
            self._feed(corr.id, event, hit.event_ids, ts, out, depth + 1)

    def run(self, events: Iterable[Event]) -> List[Detection]:
        out: List[Detection] = []
        for e in events:
            out.extend(self.process(e))
        return out

    def summaries(self) -> List[Dict[str, Any]]:
        out = []
        for r in self.rules.values():
            d = r.summary()
            d["suppressed"] = r.id in self.suppressed
            out.append(d)
        return sorted(out, key=lambda d: (d["kind"], d["title"]))

    def get(self, rule_id: str) -> Optional[AnyRule]:
        return self.rules.get(rule_id)
