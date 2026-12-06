"""Alert store with aggregation.

Alert fatigue is the number one problem in real SOCs: sqlmap sends hundreds
of requests and a naive SIEM raises hundreds of identical alerts.  Rules can
therefore declare a *throttle window* (``nightwatch: {throttle: 15m}``).
While an alert with the same deduplication key (rule + entities) is still
open and was last seen within the window, new detections are folded into it:
its counter grows, ``last_seen`` moves forward and the evidence list is
extended - the analyst sees one alert "SQL injection from X (x184)".
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any, Dict, List, Optional, Tuple

from .detection.engine import Detection
from .schema import parse_iso, to_iso, utc_now
from .storage import Store

MAX_EVENT_IDS = 1000
ALERT_STATUSES = ("new", "acknowledged", "closed")


class AlertManager:
    def __init__(self, store: Store):
        self.store = store

    def record(self, det: Detection) -> Tuple[Dict[str, Any], bool]:
        """Persist a detection. Returns ``(alert, created)``."""
        key = det.dedup_key()
        rule = det.rule
        if rule.throttle:
            since = to_iso(parse_iso(det.timestamp) - timedelta(seconds=rule.throttle))
            rows = self.store.query(
                "SELECT * FROM alerts WHERE dedup_key=? AND status != 'closed' AND last_seen >= ? "
                "ORDER BY id DESC LIMIT 1", (key, since))
            if rows:
                alert = self.store.row_to_dict(rows[0], "alerts")
                ids = list(dict.fromkeys(alert["event_ids"] + det.event_ids))[-MAX_EVENT_IDS:]
                details = dict(alert["details"])
                details.update(det.details)
                updates = {
                    "count": alert["count"] + 1,
                    "last_seen": max(alert["last_seen"], det.timestamp),
                    "event_ids": ids,
                    "details": details,
                }
                self.store.update("alerts", alert["id"], updates)
                alert.update(updates)
                return alert, False

        values = {
            "rule_id": rule.id,
            "rule_title": rule.title,
            "kind": rule.kind,
            "level": rule.level,
            "score": det.score,
            "status": "new",
            "first_seen": det.timestamp,
            "last_seen": det.timestamp,
            "count": 1,
            "dedup_key": key,
            "entities": det.entities(),
            "techniques": rule.techniques,
            "tactics": rule.tactics,
            "event_ids": det.event_ids[-MAX_EVENT_IDS:],
            "details": det.details,
            "enrichment": {},
            "created_at": to_iso(utc_now()),
        }
        alert_id = self.store.insert("alerts", values)
        values["id"] = alert_id
        values["case_id"] = None
        return values, True

    def set_enrichment(self, alert_id: int, enrichment: Dict[str, Any]) -> None:
        self.store.update("alerts", alert_id, {"enrichment": enrichment,
                                               "score": enrichment.get("risk", {}).get("score", 50)})

    def get(self, alert_id: int) -> Optional[Dict[str, Any]]:
        return self.store.get("alerts", alert_id)

    def list(self, status: Optional[str] = None, level: Optional[str] = None, rule_id: Optional[str] = None,
             case_id: Optional[int] = None, q: Optional[str] = None, limit: int = 100,
             offset: int = 0) -> Tuple[List[Dict[str, Any]], int]:
        where, params = [], []
        if status:
            where.append("status = ?")
            params.append(status)
        if level:
            where.append("level = ?")
            params.append(level)
        if rule_id:
            where.append("rule_id = ?")
            params.append(rule_id)
        if case_id is not None:
            where.append("case_id = ?")
            params.append(case_id)
        if q:
            where.append("(rule_title LIKE ? OR entities LIKE ?)")
            params.extend([f"%{q}%", f"%{q}%"])
        w = (" WHERE " + " AND ".join(where)) if where else ""
        total = int(self.store.scalar(f"SELECT COUNT(*) FROM alerts{w}", params) or 0)
        rows = self.store.rows("alerts", f"SELECT * FROM alerts{w} ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?",
                               params + [limit, offset])
        for r in rows:
            r.pop("enrichment", None)
        return rows, total

    def set_status(self, alert_id: int, status: str) -> None:
        if status not in ALERT_STATUSES:
            raise ValueError(f"invalid alert status '{status}'")
        self.store.update("alerts", alert_id, {"status": status})
