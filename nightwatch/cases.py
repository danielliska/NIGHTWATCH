"""Case (incident) management with automatic alert grouping.

One intrusion produces many alerts - port scan, brute force, suspicious
login, persistence, C2 ... Investigating them one by one wastes time and hides
the story.  The case manager links every new alert to an open case that
shares an *entity* with it:

* **external IP addresses** - strong link, valid for 6 hours
* **hosts** (internal IPs are resolved to host names via the asset
  inventory) and **users** - weaker link, valid for 30 minutes of inactivity

The result is one case per intrusion containing the full kill chain, with a
severity equal to its worst alert and a risk score that grows with the number
of distinct attacker techniques observed.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any, Dict, List, Optional, Set, Tuple

from .netutil import is_internal, is_ip
from .schema import parse_iso, to_iso, utc_now
from .storage import Store

LEVEL_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SLA = {"critical": timedelta(hours=1), "high": timedelta(hours=4), "medium": timedelta(hours=24),
       "low": timedelta(hours=72), "informational": timedelta(days=7)}
STRONG_WINDOW = timedelta(hours=6)
WEAK_WINDOW = timedelta(minutes=30)
CASE_STATUSES = ("new", "in_progress", "on_hold", "resolved", "false_positive")
CLOSED = ("resolved", "false_positive")
GENERIC_USERS = {"root", "system", "nt authority\\system", "localsystem", "local service",
                 "network service", "-", "", "www-data", "nobody"}


class CaseManager:
    def __init__(self, store: Store, enricher=None):
        self.store = store
        self.enricher = enricher

    # -------------------------------------------------------------- linking
    def tokens(self, alert: Dict[str, Any]) -> Dict[str, Set[str]]:
        ents = alert.get("entities") or {}
        ips: Set[str] = set()
        hosts: Set[str] = set()
        users: Set[str] = set()
        for f in ("source.ip", "destination.ip"):
            v = ents.get(f)
            if not v or not is_ip(v):
                continue
            if is_internal(v):
                name = self.enricher.host_for_ip(v) if self.enricher else None
                if name:
                    hosts.add(name.lower())
            else:
                ips.add(str(v))
        if ents.get("host.name"):
            hosts.add(str(ents["host.name"]).lower())
        for f in ("user.name", "user.target.name"):
            v = str(ents.get(f) or "")
            if v.lower() not in GENERIC_USERS:
                users.add(v.lower().split("\\")[-1])
        return {"ips": ips, "hosts": hosts, "users": users}

    def _find_case(self, alert: Dict[str, Any], tok: Dict[str, Set[str]]) -> Optional[Dict[str, Any]]:
        ts = parse_iso(alert["first_seen"])
        since = to_iso(ts - STRONG_WINDOW)
        candidates = self.store.rows(
            "cases", f"SELECT * FROM cases WHERE status NOT IN ({','.join('?' * len(CLOSED))}) "
                     "AND last_seen >= ? ORDER BY last_seen DESC", list(CLOSED) + [since])
        best, best_score = None, 0
        for case in candidates:
            ents = case["entities"]
            score = 10 * len(tok["ips"] & set(ents.get("ips", [])))
            if parse_iso(case["last_seen"]) >= ts - WEAK_WINDOW:
                score += len(tok["hosts"] & set(ents.get("hosts", [])))
                score += len(tok["users"] & set(ents.get("users", [])))
            if score > best_score:
                best, best_score = case, score
        return best

    def attach(self, alert: Dict[str, Any]) -> Tuple[int, bool]:
        """Attach an alert to a matching open case or open a new one."""
        if alert.get("case_id"):
            case = self.store.get("cases", alert["case_id"])
            if case:
                self._absorb(case, alert, self.tokens(alert), new_alert=False)
                return case["id"], False
        tok = self.tokens(alert)
        case = self._find_case(alert, tok)
        if case is None:
            return self._create(alert, tok), True
        self._absorb(case, alert, tok, new_alert=True)
        return case["id"], False

    def _primary_entity(self, alert: Dict[str, Any]) -> str:
        ents = alert.get("entities") or {}
        for f in ("source.ip", "host.name", "user.target.name", "user.name", "destination.ip"):
            if ents.get(f):
                return str(ents[f])
        return "unknown entity"

    def _create(self, alert: Dict[str, Any], tok: Dict[str, Set[str]]) -> int:
        now = utc_now()
        level = alert["level"]
        case_id = self.store.insert("cases", {
            "title": f"{alert['rule_title']} - {self._primary_entity(alert)}",
            "status": "new",
            "level": level,
            "score": alert["score"],
            "first_seen": alert["first_seen"],
            "last_seen": alert["last_seen"],
            "entities": {k: sorted(v) for k, v in tok.items()},
            "techniques": alert.get("techniques", []),
            "tactics": alert.get("tactics", []),
            "sla_due": to_iso(now + SLA.get(level, SLA["medium"])),
            "created_at": to_iso(now),
            "updated_at": to_iso(now),
        })
        self.store.update("alerts", alert["id"], {"case_id": case_id})
        self.add_note(case_id, "nightwatch", f"Case opened by alert #{alert['id']}: {alert['rule_title']}",
                      kind="system")
        return case_id

    def _absorb(self, case: Dict[str, Any], alert: Dict[str, Any], tok: Dict[str, Set[str]],
                new_alert: bool) -> None:
        ents = {k: sorted(set(case["entities"].get(k, [])) | tok[k]) for k in ("ips", "hosts", "users")}
        techniques = sorted(set(case["techniques"]) | set(alert.get("techniques", [])))
        tactics = sorted(set(case["tactics"]) | set(alert.get("tactics", [])))
        rule_count = int(self.store.scalar("SELECT COUNT(DISTINCT rule_id) FROM alerts WHERE case_id=? OR id=?",
                                           (case["id"], alert["id"])) or 1)
        max_score = int(self.store.scalar("SELECT MAX(score) FROM alerts WHERE case_id=? OR id=?",
                                          (case["id"], alert["id"])) or alert["score"])
        score = min(100, max_score + min(15, 3 * (rule_count - 1)))
        updates: Dict[str, Any] = {
            "entities": ents, "techniques": techniques, "tactics": tactics, "score": score,
            "first_seen": min(case["first_seen"], alert["first_seen"]),
            "last_seen": max(case["last_seen"], alert["last_seen"]),
            "updated_at": to_iso(utc_now()),
        }
        if LEVEL_RANK.get(alert["level"], 0) > LEVEL_RANK.get(case["level"], 0):
            updates["level"] = alert["level"]
            updates["title"] = f"{alert['rule_title']} - {self._primary_entity(alert)}"
            updates["sla_due"] = to_iso(min(parse_iso(case["sla_due"]) if case.get("sla_due") else utc_now() + SLA["medium"],
                                            parse_iso(case["created_at"]) + SLA.get(alert["level"], SLA["medium"])))
            if new_alert:
                self.add_note(case["id"], "nightwatch",
                              f"Severity escalated {case['level']} -> {alert['level']} by alert #{alert['id']}: "
                              f"{alert['rule_title']}", kind="system")
        elif new_alert:
            self.add_note(case["id"], "nightwatch", f"Alert #{alert['id']} linked: {alert['rule_title']}",
                          kind="system")
        self.store.update("cases", case["id"], updates)
        if new_alert:
            self.store.update("alerts", alert["id"], {"case_id": case["id"]})

    # ----------------------------------------------------------------- crud
    def add_note(self, case_id: int, author: str, body: str, kind: str = "note") -> int:
        nid = self.store.insert("case_notes", {"case_id": case_id, "author": author, "kind": kind,
                                               "body": body, "created_at": to_iso(utc_now())})
        return nid

    def update(self, case_id: int, author: str = "analyst", status: Optional[str] = None,
               assignee: Optional[str] = None, level: Optional[str] = None,
               resolution: Optional[str] = None) -> Dict[str, Any]:
        case = self.store.get("cases", case_id)
        if case is None:
            raise KeyError(case_id)
        updates: Dict[str, Any] = {}
        changes = []
        if status and status != case["status"]:
            if status not in CASE_STATUSES:
                raise ValueError(f"invalid status '{status}'")
            updates["status"] = status
            changes.append(f"status {case['status']} -> {status}")
            if status in CLOSED:
                self.store.execute("UPDATE alerts SET status='closed' WHERE case_id=?", (case_id,))
            elif status == "in_progress":
                self.store.execute("UPDATE alerts SET status='acknowledged' WHERE case_id=? AND status='new'",
                                   (case_id,))
        if assignee is not None and assignee != case["assignee"]:
            updates["assignee"] = assignee or None
            changes.append(f"assigned to {assignee or 'nobody'}")
        if level and level != case["level"]:
            if level not in LEVEL_RANK:
                raise ValueError(f"invalid level '{level}'")
            updates["level"] = level
            changes.append(f"severity {case['level']} -> {level}")
        if resolution is not None:
            updates["resolution"] = resolution
            if resolution:
                changes.append("resolution recorded")
        if updates:
            updates["updated_at"] = to_iso(utc_now())
            self.store.update("cases", case_id, updates)
            self.add_note(case_id, author, "; ".join(changes), kind="system")
        return self.store.get("cases", case_id)

    def list(self, status: Optional[str] = None, open_only: bool = False, limit: int = 100,
             offset: int = 0) -> Tuple[List[Dict[str, Any]], int]:
        where, params = [], []
        if status:
            where.append("c.status = ?")
            params.append(status)
        if open_only:
            where.append(f"c.status NOT IN ({','.join('?' * len(CLOSED))})")
            params.extend(CLOSED)
        w = (" WHERE " + " AND ".join(where)) if where else ""
        total = int(self.store.scalar(f"SELECT COUNT(*) FROM cases c{w}", params) or 0)
        rows = self.store.rows(
            "cases",
            f"SELECT c.*, (SELECT COUNT(*) FROM alerts a WHERE a.case_id=c.id) AS alert_count "
            f"FROM cases c{w} ORDER BY CASE WHEN c.status IN ('resolved','false_positive') THEN 1 ELSE 0 END, "
            f"c.score DESC, c.last_seen DESC LIMIT ? OFFSET ?", params + [limit, offset])
        return rows, total

    def detail(self, case_id: int, max_events: int = 400) -> Optional[Dict[str, Any]]:
        case = self.store.get("cases", case_id)
        if case is None:
            return None
        alerts = self.store.rows("alerts", "SELECT * FROM alerts WHERE case_id=? ORDER BY first_seen, id", (case_id,))
        notes = self.store.rows("case_notes", "SELECT * FROM case_notes WHERE case_id=? ORDER BY id", (case_id,))
        runs = self.store.rows("playbook_runs", "SELECT * FROM playbook_runs WHERE case_id=? ORDER BY id", (case_id,))
        containment = self.store.rows("containment", "SELECT * FROM containment WHERE case_id=? ORDER BY id", (case_id,))

        event_ids: List[int] = []
        for a in alerts:
            event_ids.extend(a["event_ids"])
        event_ids = list(dict.fromkeys(event_ids))
        events = self.store.get_events(event_ids[-max_events:])

        iocs: Dict[str, Any] = {}
        assets: Dict[str, Any] = {}
        for a in alerts:
            enr = a.get("enrichment") or {}
            for value, info in (enr.get("iocs") or {}).items():
                if value not in iocs or info.get("score", 0) > iocs[value].get("score", 0):
                    iocs[value] = info
            for asset in enr.get("assets") or []:
                assets[asset["name"]] = asset

        case["alerts"] = alerts
        case["notes"] = notes
        case["playbook_runs"] = runs
        case["containment"] = containment
        case["events"] = events
        case["event_total"] = len(event_ids)
        case["iocs"] = sorted(iocs.values(), key=lambda i: -int(i.get("score", 0)))
        case["assets"] = list(assets.values())
        return case
