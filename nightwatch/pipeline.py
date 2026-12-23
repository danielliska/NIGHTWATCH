"""The processing pipeline that ties every component together.

    raw lines --parse--> normalized events --store--> SQLite
                                        \\--detect--> detections
        detection --> alert (dedup/aggregate) --> enrichment + risk score
                  --> case (auto-grouping) --> SOAR playbooks --> live feed

Ingestion is serialized with a lock because correlation rules keep in-memory
sliding windows that must see events in time order.
"""

from __future__ import annotations

import logging
import threading
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from .alerts import AlertManager
from .cases import CaseManager
from .detection.engine import DetectionEngine, load_rules
from .detection.sigma import SigmaError, SigmaRule, parse_rule
from .enrichment import Enricher
from .generator import RawLine, generate
from .parsers import ParseStats, parse_line, parse_lines
from .schema import Event
from .soar import PlaybookEngine, load_playbooks
from .storage import Store

log = logging.getLogger(__name__)
Listener = Callable[[str, Dict[str, Any]], None]


class Pipeline:
    def __init__(self, db_path: str = "data/nightwatch.db", rules_dir: str = "rules",
                 playbooks_dir: str = "playbooks", assets_path: Optional[str] = None,
                 providers: Optional[List[Any]] = None):
        self.rules_dir = rules_dir
        self.playbooks_dir = playbooks_dir
        self.store = Store(db_path)
        self.enricher = Enricher(self.store, assets_path=assets_path, providers=providers)
        self.alerts = AlertManager(self.store)
        self.cases = CaseManager(self.store, self.enricher)
        self.engine = DetectionEngine(load_rules([rules_dir]))
        self._apply_rule_state()
        self.soar = PlaybookEngine(self.store, self.cases, self.enricher, load_playbooks(playbooks_dir))
        self.listeners: List[Listener] = []
        self._lock = threading.RLock()

    # ------------------------------------------------------------- plumbing
    def subscribe(self, fn: Listener) -> None:
        self.listeners.append(fn)

    def unsubscribe(self, fn: Listener) -> None:
        if fn in self.listeners:
            self.listeners.remove(fn)

    def _emit(self, kind: str, payload: Dict[str, Any]) -> None:
        for fn in list(self.listeners):
            try:
                fn(kind, payload)
            except Exception:  # a broken listener must never break ingestion
                log.exception("listener failed")

    def _apply_rule_state(self) -> None:
        for rule_id, enabled in self.store.rule_states().items():
            if rule_id in self.engine.rules:
                self.engine.set_enabled(rule_id, enabled)

    def reload(self) -> Dict[str, int]:
        with self._lock:
            self.engine.set_rules(load_rules([self.rules_dir]))
            self._apply_rule_state()
            self.soar.playbooks = load_playbooks(self.playbooks_dir)
        return {"rules": len(self.engine.rules), "playbooks": len(self.soar.playbooks)}

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> None:
        if rule_id not in self.engine.rules:
            raise KeyError(rule_id)
        self.engine.set_enabled(rule_id, enabled)
        self.store.set_rule_state(rule_id, enabled)

    # ------------------------------------------------------------ ingestion
    def ingest_lines(self, lines: Iterable[str], hint: Optional[str] = None, **opts: Any) -> Dict[str, Any]:
        stats = ParseStats()
        events = list(parse_lines(lines, hint=hint, stats=stats, **opts))
        summary = self.ingest_events(events)
        summary["parse"] = stats.as_dict()
        return summary

    def ingest_raw(self, raw: Sequence[RawLine]) -> Dict[str, Any]:
        """Ingest generator output (each line carries its own parser hint)."""
        stats = ParseStats()
        events: List[Event] = []
        for r in raw:
            stats.total += 1
            e = parse_line(r.line, hint=r.hint)
            if e is None:
                continue
            stats.parsed += 1
            stats.by_source[e["log.source"]] = stats.by_source.get(e["log.source"], 0) + 1
            events.append(e)
        summary = self.ingest_events(events)
        summary["parse"] = stats.as_dict()
        return summary

    def ingest_events(self, events: List[Event]) -> Dict[str, Any]:
        events.sort(key=lambda e: e["@timestamp"])
        counters = {"events": len(events), "detections": 0, "alerts_new": 0, "alerts_updated": 0,
                    "cases_new": 0, "playbook_runs": 0}
        with self._lock:
            for i in range(0, len(events), 2000):
                self.store.insert_events(events[i:i + 2000])
            for e in events:
                for det in self.engine.process(e):
                    counters["detections"] += 1
                    self._handle(det, counters)
        if events:
            self._emit("ingest", {k: v for k, v in counters.items()})
        return counters

    def _handle(self, det, counters: Dict[str, int]) -> None:
        alert, created = self.alerts.record(det)
        if created:
            counters["alerts_new"] += 1
            evidence = self.store.get_events(det.event_ids[-50:]) if det.event_ids else [det.trigger]
            enrichment = self.enricher.enrich(evidence, alert["entities"], alert["score"])
            self.alerts.set_enrichment(alert["id"], enrichment)
            alert["enrichment"] = enrichment
            alert["score"] = enrichment["risk"]["score"]
        else:
            counters["alerts_updated"] += 1
        case_id, case_created = self.cases.attach(alert)
        alert["case_id"] = case_id
        if case_created:
            counters["cases_new"] += 1
        if created:
            runs = self.soar.run_for_alert(alert, det.trigger)
            counters["playbook_runs"] += len(runs)
            self._emit("alert", {
                "id": alert["id"], "rule_id": alert["rule_id"], "rule_title": alert["rule_title"],
                "level": alert["level"], "score": alert["score"], "case_id": case_id,
                "entities": alert["entities"], "techniques": alert["techniques"],
                "first_seen": alert["first_seen"], "playbook_runs": len(runs)})

    # ------------------------------------------------------------ simulation
    def simulate(self, minutes: int = 240, scenarios: Optional[Sequence[str]] = None,
                 seed: Optional[int] = None, noise_level: float = 1.0) -> Dict[str, Any]:
        raw = generate(minutes=minutes, scenarios=scenarios, seed=seed, noise_level=noise_level)
        summary = self.ingest_raw(raw)
        summary["scenarios"] = list(scenarios) if scenarios is not None else "all"
        return summary

    # -------------------------------------------------- detection engineering
    def test_rule(self, rule_yaml: str, limit_events: int = 50000, max_matches: int = 200) -> Dict[str, Any]:
        """Run a draft Sigma rule against stored events without raising alerts.

        Lets an analyst iterate on a detection ("how noisy would this be?")
        before committing it to the rule set.
        """
        import yaml
        try:
            doc = yaml.safe_load(rule_yaml)
            if not isinstance(doc, dict):
                raise SigmaError("rule must be a YAML mapping")
            rule = parse_rule(doc)
        except (yaml.YAMLError, SigmaError) as exc:
            return {"ok": False, "error": str(exc)}
        if not isinstance(rule, SigmaRule):
            return {"ok": False, "error": "only detection rules can be tested here (not correlations)"}
        with self.store.reader() as read:
            rows = read("SELECT * FROM events ORDER BY ts DESC LIMIT ?", (limit_events,))
        matches: List[Event] = []
        total = 0
        for row in rows:
            e = self.store.event_from_row(row)
            if rule.matches(e):
                total += 1
                if len(matches) < max_matches:
                    matches.append(e)
        by_host: Dict[str, int] = {}
        for m in matches:
            h = str(m.get("host.name", "?"))
            by_host[h] = by_host.get(h, 0) + 1
        return {"ok": True, "rule": rule.summary(), "scanned": len(rows), "match_count": total,
                "matches": matches, "by_host": by_host}
