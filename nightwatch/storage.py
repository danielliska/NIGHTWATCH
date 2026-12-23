"""SQLite storage layer.

SQLite keeps the project dependency-free and trivially portable (the whole
SIEM state is one file), while still giving us indexes, transactions and the
JSON1 functions used by the hunting query language.

Hot fields (timestamp, source, action, host, user, source IP) are stored in
real indexed columns; the full normalized event is kept as JSON so any field
can still be queried with ``json_extract``.

Built to keep up with a live server (millions of events a day):

* writes and pipeline lookups share one locked connection; analyst queries
  (hunting, statistics) run on a small pool of **read-only connections**.  WAL
  mode lets them work while new events are being written, so a slow search
  never stalls ingestion.
* ``event_counts`` is a rollup (events per 10 minutes and source) maintained in
  the same transaction as the insert.  Dashboards read a few thousand rollup
  rows instead of scanning every event, and the totals survive retention.
* retention deletes in small batches and never touches events that are
  evidence of an alert.
"""

from __future__ import annotations

import json
import queue
import sqlite3
import threading
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple
from urllib.parse import quote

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

CREATE TABLE IF NOT EXISTS event_counts (
    bucket TEXT NOT NULL,
    source TEXT NOT NULL,
    n      INTEGER NOT NULL,
    PRIMARY KEY (bucket, source)
) WITHOUT ROWID;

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


READERS = 4              # concurrent analyst queries
COUNT_CAP = 100_000      # "100 000+ hits" is precise enough and keeps broad searches cheap


class QueryTimeout(RuntimeError):
    """A read query ran longer than its time budget."""


def count_bucket(ts: str) -> str:
    """10-minute rollup slot of an ISO timestamp: ``...T10:17:03.123Z`` -> ``...T10:10:00.000Z``."""
    return ts[:15] + "0:00.000Z"


def _dumps(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), default=str)


class Store:
    """Thread-safe SQLite access: one locked writer, a pool of read-only readers."""

    def __init__(self, path: str = "data/nightwatch.db"):
        self.path = path
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = self._setup(sqlite3.connect(path, check_same_thread=False))
        self._lock = threading.RLock()
        self._readers: "queue.LifoQueue[Optional[sqlite3.Connection]]" = queue.LifoQueue()
        for _ in range(READERS):
            self._readers.put(None)  # opened on first use
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._migrate()

    @staticmethod
    def _setup(conn: sqlite3.Connection) -> sqlite3.Connection:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA cache_size=-32000")  # 32 MB
        conn.execute("PRAGMA temp_store=MEMORY")
        # Used by the hunting language: ``source.ip:10.0.0.0/8``
        conn.create_function("cidr_match", 2, lambda ip, cidr: int(in_cidr(ip, cidr)), deterministic=True)
        return conn

    def _migrate(self) -> None:
        """Add columns introduced after the first release to existing databases."""
        have = {r[1] for r in self._conn.execute("PRAGMA table_info(containment)")}
        for col in ("enforcement", "enforcement_detail", "enforced_at"):
            if col not in have:
                self._conn.execute(f"ALTER TABLE containment ADD COLUMN {col} TEXT")
        if not self._conn.execute("SELECT 1 FROM event_counts LIMIT 1").fetchone():
            self._conn.execute(
                "INSERT INTO event_counts(bucket, source, n) SELECT substr(ts,1,15)||'0:00.000Z' AS b, "
                "COALESCE(source,'unknown') AS s, COUNT(*) FROM events GROUP BY b, s")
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

    @contextmanager
    def reader(self, timeout: Optional[float] = None) -> Iterator[Callable[..., List[sqlite3.Row]]]:
        """Yield a ``read(sql, params)`` function that does not block ingestion.

        All statements inside the ``with`` block share the ``timeout`` budget
        (seconds); when it runs out SQLite aborts and :class:`QueryTimeout` is raised.
        """
        if self.path == ":memory:":  # private to its connection - there is nothing to pool
            with self._lock:
                yield self._reading(self._conn, timeout)
            return
        conn = self._readers.get()
        try:
            if conn is None:
                conn = self._setup(sqlite3.connect(f"file:{quote(str(Path(self.path).resolve()))}?mode=ro",
                                                   uri=True, check_same_thread=False))
            yield self._reading(conn, timeout)
        finally:
            self._readers.put(conn)

    @staticmethod
    def _reading(conn: sqlite3.Connection, timeout: Optional[float]) -> Callable[..., List[sqlite3.Row]]:
        deadline = time.monotonic() + timeout if timeout else None

        def read(sql: str, params: Sequence[Any] = ()) -> List[sqlite3.Row]:
            if deadline is not None:
                conn.set_progress_handler(lambda: int(time.monotonic() > deadline), 50_000)
            try:
                return conn.execute(sql, params).fetchall()
            except sqlite3.OperationalError as exc:
                if "interrupted" in str(exc):
                    raise QueryTimeout(f"query exceeded {timeout:g} s") from exc
                raise
            finally:
                conn.set_progress_handler(None, 0)
        return read

    def close(self) -> None:
        with self._lock:
            self._conn.close()
        while True:
            try:
                conn = self._readers.get_nowait()
            except queue.Empty:
                return
            if conn is not None:
                conn.close()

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
        counts: Counter = Counter()
        with self._lock:
            cur = self._conn.cursor()
            for e in events:
                counts[count_bucket(e["@timestamp"]), e.get("log.source") or "unknown"] += 1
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
            cur.executemany("INSERT INTO event_counts(bucket, source, n) VALUES (?,?,?) "
                            "ON CONFLICT(bucket, source) DO UPDATE SET n = n + excluded.n",
                            [(bucket, source, n) for (bucket, source), n in counts.items()])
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
                      order: str = "DESC", timeout: Optional[float] = None) -> Tuple[List[Event], int]:
        """Return ``(events, total)``; counting stops at :data:`COUNT_CAP` hits."""
        clauses = [f"({where})"] if where else []
        p: List[Any] = list(params)
        if start:
            clauses.append("ts >= ?")
            p.append(start)
        if end:
            clauses.append("ts <= ?")
            p.append(end)
        w = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        order = "ASC" if order.upper() == "ASC" else "DESC"
        with self.reader(timeout) as read:
            total = int(read(f"SELECT COUNT(*) FROM (SELECT 1 FROM events{w} LIMIT ?)", p + [COUNT_CAP])[0][0])
            rows = read(f"SELECT * FROM events{w} ORDER BY ts {order}, id {order} LIMIT ? OFFSET ?",
                        p + [limit, offset])
        return [self.event_from_row(r) for r in rows], total

    # -------------------------------------------------------------- retention
    def event_actions(self) -> List[str]:
        """Distinct ``event.action`` values, found by hopping through the index instead of scanning it."""
        with self.reader() as read:
            return [r[0] for r in read(
                "WITH RECURSIVE a(x) AS (SELECT MIN(action) FROM events UNION ALL "
                "SELECT (SELECT MIN(action) FROM events WHERE action > a.x) FROM a WHERE a.x IS NOT NULL) "
                "SELECT x FROM a WHERE x IS NOT NULL")]

    def refresh_evidence(self) -> int:
        """Remember which events back an alert; :meth:`purge_events` never deletes those."""
        with self._lock:
            self._conn.execute("CREATE TEMP TABLE IF NOT EXISTS evidence (id INTEGER PRIMARY KEY)")
            self._conn.execute("DELETE FROM temp.evidence")
            n = self._conn.execute("INSERT OR IGNORE INTO temp.evidence "
                                   "SELECT j.value FROM alerts, json_each(alerts.event_ids) AS j").rowcount
            self._conn.commit()
        return n

    def oldest_event(self, action: Optional[str] = None) -> Optional[str]:
        """Timestamp of the oldest event that retention may delete."""
        where, params = ("action = ? AND ", [action]) if action else ("", [])
        rows = self.query(f"SELECT ts FROM events WHERE {where}id NOT IN (SELECT id FROM temp.evidence) "
                          "ORDER BY ts LIMIT 1", params)
        return rows[0][0] if rows else None

    def purge_events(self, before: str, action: Optional[str] = None, batch: int = 2000,
                     pause: float = 0.02) -> int:
        """Delete events older than ``before``; the lock is released between batches."""
        where, params = ("action = ? AND ", [action]) if action else ("", [])
        deleted = 0
        while True:
            with self._lock:
                n = self._conn.execute(
                    f"DELETE FROM events WHERE id IN (SELECT id FROM events WHERE {where}ts < ? "
                    "AND id NOT IN (SELECT id FROM temp.evidence) ORDER BY ts LIMIT ?)",
                    [*params, before, batch]).rowcount
                self._conn.commit()
            deleted += n
            if n < batch:
                return deleted
            time.sleep(pause)

    def used_bytes(self) -> int:
        """Bytes holding data (pages freed by retention are reused, so they do not count)."""
        with self._lock:
            pages, free, size = (self._conn.execute(f"PRAGMA {p}").fetchone()[0]
                                 for p in ("page_count", "freelist_count", "page_size"))
        return (pages - free) * size

    def expire_containment(self) -> int:
        """Close containment actions whose time is up (the block itself expires on the host)."""
        return self.execute("UPDATE containment SET status='expired' WHERE status IN ('active','pending_approval') "
                            "AND expires_at IS NOT NULL AND expires_at <= ?", (self.now(),)).rowcount

    # ------------------------------------------------------------- utilities
    def now(self) -> str:
        return to_iso(utc_now())

    def reset(self) -> None:
        """Delete all data (keeps rule enable/disable state)."""
        with self._lock:
            for table in ("events", "event_counts", "alerts", "cases", "case_notes", "iocs", "containment",
                          "playbook_runs", "notifications"):
                self._conn.execute(f"DELETE FROM {table}")
            self._conn.commit()

    def rule_states(self) -> Dict[str, bool]:
        return {r["rule_id"]: bool(r["enabled"]) for r in self.query("SELECT * FROM rule_state")}

    def set_rule_state(self, rule_id: str, enabled: bool) -> None:
        self.execute("INSERT INTO rule_state(rule_id, enabled) VALUES (?, ?) "
                     "ON CONFLICT(rule_id) DO UPDATE SET enabled=excluded.enabled", (rule_id, int(enabled)))
