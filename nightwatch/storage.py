"""SQLite storage layer.

SQLite keeps the project dependency-free and trivially portable (the whole
SIEM state is one file), while still giving us indexes, transactions and the
JSON1 functions used by the hunting query language.

Hot fields (timestamp, source, action, host, user, source IP) are stored in
real indexed columns; the full normalized event is kept as JSON so any field
can still be queried with ``json_extract``.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .netutil import in_cidr
from .schema import Event, to_iso, utc_now

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY,
    ts        TEXT NOT NULL,
    source    TEXT,
    category  TEXT,
    action    TEXT,
    outcome   TEXT,
    host      TEXT,
    user      TEXT,
    src_ip    TEXT,
    data      TEXT NOT NULL,
    message   TEXT
);
CREATE INDEX IF NOT EXISTS ix_events_ts     ON events(ts);
CREATE INDEX IF NOT EXISTS ix_events_src_ip ON events(src_ip, ts);
CREATE INDEX IF NOT EXISTS ix_events_host   ON events(host, ts);
CREATE INDEX IF NOT EXISTS ix_events_user   ON events(user, ts);
CREATE INDEX IF NOT EXISTS ix_events_action ON events(action, ts);

CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY,
    rule_id     TEXT NOT NULL,
    rule_title  TEXT NOT NULL,
    kind        TEXT NOT NULL,
    level       TEXT NOT NULL,
    score       INTEGER NOT NULL,
    status      TEXT NOT NULL DEFAULT 'new',
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    count       INTEGER NOT NULL DEFAULT 1,
    dedup_key   TEXT NOT NULL,
    entities    TEXT NOT NULL DEFAULT '{}',
    techniques  TEXT NOT NULL DEFAULT '[]',
    tactics     TEXT NOT NULL DEFAULT '[]',
    event_ids   TEXT NOT NULL DEFAULT '[]',
    details     TEXT NOT NULL DEFAULT '{}',
    enrichment  TEXT NOT NULL DEFAULT '{}',
    case_id     INTEGER,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_alerts_dedup ON alerts(dedup_key, last_seen);
CREATE INDEX IF NOT EXISTS ix_alerts_case  ON alerts(case_id);
CREATE INDEX IF NOT EXISTS ix_alerts_seen  ON alerts(last_seen);

CREATE TABLE IF NOT EXISTS cases (
    id          INTEGER PRIMARY KEY,
    title       TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'new',
    level       TEXT NOT NULL,
    score       INTEGER NOT NULL,
    assignee    TEXT,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    entities    TEXT NOT NULL DEFAULT '{}',
    techniques  TEXT NOT NULL DEFAULT '[]',
    tactics     TEXT NOT NULL DEFAULT '[]',
    sla_due     TEXT,
    resolution  TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_cases_status ON cases(status, last_seen);

CREATE TABLE IF NOT EXISTS case_notes (
    id         INTEGER PRIMARY KEY,
    case_id    INTEGER NOT NULL,
    author     TEXT NOT NULL,
    kind       TEXT NOT NULL DEFAULT 'note',
    body       TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_notes_case ON case_notes(case_id);

CREATE TABLE IF NOT EXISTS iocs (
    value      TEXT PRIMARY KEY,
    type       TEXT NOT NULL,
    verdict    TEXT NOT NULL,
    score      INTEGER NOT NULL,
    details    TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS containment (
    id          INTEGER PRIMARY KEY,
    action      TEXT NOT NULL,
    target      TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'active',
    reason      TEXT,
    case_id     INTEGER,
    run_id      INTEGER,
    created_at  TEXT NOT NULL,
    expires_at  TEXT,
    reverted_at TEXT,
    enforcement TEXT,
    enforcement_detail TEXT,
    enforced_at TEXT
);
CREATE INDEX IF NOT EXISTS ix_containment_target ON containment(action, target, status);

CREATE TABLE IF NOT EXISTS playbook_runs (
    id          INTEGER PRIMARY KEY,
    playbook_id TEXT NOT NULL,
    playbook    TEXT NOT NULL,
    alert_id    INTEGER,
    case_id     INTEGER,
    status      TEXT NOT NULL,
    steps       TEXT NOT NULL DEFAULT '[]',
    started_at  TEXT NOT NULL,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS ix_runs_case ON playbook_runs(case_id);

CREATE TABLE IF NOT EXISTS notifications (
    id         INTEGER PRIMARY KEY,
    channel    TEXT NOT NULL,
    level      TEXT NOT NULL,
    message    TEXT NOT NULL,
    case_id    INTEGER,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rule_state (
    rule_id TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL
);
"""

JSON_COLUMNS = {
    "alerts": ("entities", "techniques", "tactics", "event_ids", "details", "enrichment"),
    "cases": ("entities", "techniques", "tactics"),
    "iocs": ("details",),
    "playbook_runs": ("steps",),
}


def _dumps(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), default=str)


class Store:
    """Thread-safe wrapper around a single SQLite connection."""

    def __init__(self, path: str = "data/nightwatch.db"):
        self.path = path
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        # Used by the hunting language: ``source.ip:10.0.0.0/8``
        self._conn.create_function("cidr_match", 2, lambda ip, cidr: int(in_cidr(ip, cidr)), deterministic=True)
        self._lock = threading.RLock()
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._migrate()

    def _migrate(self) -> None:
        """Add columns introduced after the first release to existing databases."""
        have = {r[1] for r in self._conn.execute("PRAGMA table_info(containment)")}
        for col in ("enforcement", "enforcement_detail", "enforced_at"):
            if col not in have:
                self._conn.execute(f"ALTER TABLE containment ADD COLUMN {col} TEXT")
        self._conn.commit()

    # ------------------------------------------------------------ primitives
    def execute(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur

    def query(self, sql: str, params: Sequence[Any] = ()) -> List[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def scalar(self, sql: str, params: Sequence[Any] = ()) -> Any:
        rows = self.query(sql, params)
        return rows[0][0] if rows else None

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def row_to_dict(row: Optional[sqlite3.Row], table: str) -> Optional[Dict[str, Any]]:
        if row is None:
            return None
        d = dict(row)
        for col in JSON_COLUMNS.get(table, ()):
            if col in d and isinstance(d[col], str):
                d[col] = json.loads(d[col])
        return d

    def rows(self, table: str, sql: str, params: Sequence[Any] = ()) -> List[Dict[str, Any]]:
        return [self.row_to_dict(r, table) for r in self.query(sql, params)]

    def insert(self, table: str, values: Dict[str, Any]) -> int:
        cols = list(values)
        data = [(_dumps(v) if col in JSON_COLUMNS.get(table, ()) else v) for col, v in values.items()]
        sql = f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})"
        return int(self.execute(sql, data).lastrowid)

    def update(self, table: str, row_id: int, values: Dict[str, Any]) -> None:
        if not values:
            return
        cols = list(values)
        data = [(_dumps(v) if col in JSON_COLUMNS.get(table, ()) else v) for col, v in values.items()]
        sql = f"UPDATE {table} SET {', '.join(c + '=?' for c in cols)} WHERE id=?"
        self.execute(sql, data + [row_id])

    def get(self, table: str, row_id: int) -> Optional[Dict[str, Any]]:
        rows = self.query(f"SELECT * FROM {table} WHERE id=?", (row_id,))
        return self.row_to_dict(rows[0] if rows else None, table)

    # ----------------------------------------------------------------- events
    def insert_events(self, events: Iterable[Event]) -> List[int]:
        """Bulk insert; assigns ``_id`` to each event and returns the ids."""
        ids: List[int] = []
        with self._lock:
            cur = self._conn.cursor()
            for e in events:
                body = {k: v for k, v in e.items() if not k.startswith("_") and k != "message"}
                cur.execute(
                    "INSERT INTO events (ts, source, category, action, outcome, host, user, src_ip, data, message) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (e["@timestamp"], e.get("log.source"), e.get("event.category"), e.get("event.action"),
                     e.get("event.outcome"), e.get("host.name"), e.get("user.name"), e.get("source.ip"),
                     _dumps(body), e.get("message")),
                )
                e["_id"] = cur.lastrowid
                ids.append(int(cur.lastrowid))
            self._conn.commit()
        return ids

    @staticmethod
    def event_from_row(row: sqlite3.Row) -> Event:
        e = json.loads(row["data"])
        e["_id"] = row["id"]
        if row["message"] is not None:
            e["message"] = row["message"]
        return e

    def get_events(self, ids: Sequence[int]) -> List[Event]:
        if not ids:
            return []
        out: List[Event] = []
        for i in range(0, len(ids), 500):
            chunk = list(ids[i:i + 500])
            rows = self.query(f"SELECT * FROM events WHERE id IN ({','.join('?' * len(chunk))}) ORDER BY ts, id", chunk)
            out.extend(self.event_from_row(r) for r in rows)
        return out

    def search_events(self, where: str, params: Sequence[Any], limit: int = 200, offset: int = 0,
                      start: Optional[str] = None, end: Optional[str] = None,
                      order: str = "DESC") -> Tuple[List[Event], int]:
        clauses = [f"({where})"] if where else []
        p: List[Any] = list(params)
        if start:
            clauses.append("ts >= ?")
            p.append(start)
        if end:
            clauses.append("ts <= ?")
            p.append(end)
        w = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        total = int(self.scalar(f"SELECT COUNT(*) FROM events{w}", p) or 0)
        order = "ASC" if order.upper() == "ASC" else "DESC"
        rows = self.query(f"SELECT * FROM events{w} ORDER BY ts {order}, id {order} LIMIT ? OFFSET ?",
                          p + [limit, offset])
        return [self.event_from_row(r) for r in rows], total

    # ------------------------------------------------------------- utilities
    def now(self) -> str:
        return to_iso(utc_now())

    def reset(self) -> None:
        """Delete all data (keeps rule enable/disable state)."""
        with self._lock:
            for table in ("events", "alerts", "cases", "case_notes", "iocs", "containment",
                          "playbook_runs", "notifications"):
                self._conn.execute(f"DELETE FROM {table}")
            self._conn.commit()

    def rule_states(self) -> Dict[str, bool]:
        return {r["rule_id"]: bool(r["enabled"]) for r in self.query("SELECT * FROM rule_state")}

    def set_rule_state(self, rule_id: str, enabled: bool) -> None:
        self.execute("INSERT INTO rule_state(rule_id, enabled) VALUES (?, ?) "
                     "ON CONFLICT(rule_id) DO UPDATE SET enabled=excluded.enabled", (rule_id, int(enabled)))
