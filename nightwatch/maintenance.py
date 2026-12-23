"""Housekeeping for a SIEM that runs for months: retention, size cap, expiry.

Not every event is worth the same disk space.  On a live server almost all
volume is network telemetry (Suricata flow / dns / tls records), which is
useful for a day or two of context, while authentication, process, firewall
and IDS events are what an investigation needs weeks later.  So retention has
two tiers plus a hard size limit as a safety net:

``NIGHTWATCH_RETENTION_NETWORK_HOURS``
    keep network telemetry this long
``NIGHTWATCH_RETENTION_DAYS``
    keep everything else this long
``NIGHTWATCH_MAX_DB_GB``
    if the database still grows past this, delete the oldest events first
    (network telemetry before anything else, never the last hour)

0 or unset disables a limit.  Events that are evidence of an alert are always
kept, and detection is not affected: rules see every event at ingest time.
"""

from __future__ import annotations

import logging
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

from .schema import parse_iso, to_iso, utc_now
from .storage import Store

log = logging.getLogger(__name__)

GB = 1024 ** 3


def is_network_telemetry(action: str) -> bool:
    return action in ("network_flow", "dns_query") or action.startswith("suricata_")


@dataclass(frozen=True)
class RetentionPolicy:
    days: float = 0
    network_hours: float = 0
    max_gb: float = 0

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "RetentionPolicy":
        env = os.environ if env is None else env

        def number(name: str) -> float:
            value = float(env.get(name) or 0)
            if value < 0:
                raise ValueError(f"{name} must not be negative")
            return value
        return cls(days=number("NIGHTWATCH_RETENTION_DAYS"),
                   network_hours=number("NIGHTWATCH_RETENTION_NETWORK_HOURS"),
                   max_gb=number("NIGHTWATCH_MAX_DB_GB"))

    def cutoffs(self, now: datetime) -> Dict[str, Optional[str]]:
        """Oldest timestamp to keep, for network telemetry and for everything else."""
        general = now - timedelta(days=self.days) if self.days else None
        network = now - timedelta(hours=self.network_hours) if self.network_hours else general
        if general and network:
            network = max(general, network)
        return {"general": to_iso(general) if general else None,
                "network": to_iso(network) if network else None}


class Maintenance:
    def __init__(self, store: Store, policy: Optional[RetentionPolicy] = None, interval: float = 300):
        self.store = store
        self.policy = policy or RetentionPolicy.from_env()
        self.interval = interval
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    # ------------------------------------------------------------- lifecycle
    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="maintenance", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=10)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                result = self.run_once()
                if any(result.values()):
                    log.info("maintenance: %s", result)
            except Exception:  # keep trying - a full disk is worse than a noisy log
                log.exception("maintenance failed")
            self._stop.wait(self.interval)

    # ------------------------------------------------------------------ work
    def run_once(self, now: Optional[datetime] = None) -> Dict[str, int]:
        now = now or utc_now()
        result = {"expired": self.store.expire_containment(), "purged": 0, "purged_for_size": 0}
        self.store.refresh_evidence()
        network = [a for a in self.store.event_actions() if is_network_telemetry(a)]
        cutoff = self.policy.cutoffs(now)
        if cutoff["network"]:
            for action in network:
                result["purged"] += self.store.purge_events(cutoff["network"], action)
        if cutoff["general"]:
            result["purged"] += self.store.purge_events(cutoff["general"])
        if self.policy.max_gb:
            result["purged_for_size"] = self._enforce_size(network, now)
        return result

    def _enforce_size(self, network: List[str], now: datetime) -> int:
        limit = self.policy.max_gb * GB
        newest = now - timedelta(hours=1)
        deleted = 0
        for actions in (network, [None]):  # telemetry first, the rest only if that was not enough
            while self.store.used_bytes() > limit and not self._stop.is_set():
                oldest = min(filter(None, (self.store.oldest_event(a) for a in actions)), default=None)
                if oldest is None or parse_iso(oldest) >= newest:
                    break
                before = to_iso(min(newest, parse_iso(oldest) + timedelta(hours=1)))
                deleted += sum(self.store.purge_events(before, a) for a in actions)
        if deleted:
            log.warning("database above %.1f GB - deleted %d of the oldest events", self.policy.max_gb, deleted)
        return deleted


def compact(path: str, policy: Optional[RetentionPolicy] = None, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Rewrite the database with only the events the policy keeps.

    Deleting most of a large SQLite file in place is slow and does not shrink
    it, so the rows to keep are copied to a new file.  Ids stay the same (alerts
    refer to them) and the rollup is built from *all* old events, so totals do
    not change.  The original is kept as ``<path>.old``.  Nightwatch must not be
    running.
    """
    policy = policy or RetentionPolicy.from_env()
    cutoff = policy.cutoffs(now or utc_now())
    new_path, old_path = path + ".new", path + ".old"
    if not Path(path).is_file():
        raise FileNotFoundError(path)
    if Path(old_path).exists():
        raise FileExistsError(f"{old_path} already exists - move it away first")
    for suffix in ("", "-wal", "-shm", "-journal"):
        Path(new_path + suffix).unlink(missing_ok=True)

    store = Store(new_path)
    conn = store._conn
    conn.execute("PRAGMA temp_store=FILE")  # index sorts can be larger than memory
    conn.execute("ATTACH DATABASE ? AS old", (path,))
    tables = [r[0] for r in conn.execute("SELECT name FROM main.sqlite_master WHERE type='table'")]
    present = {r[0] for r in conn.execute("SELECT name FROM old.sqlite_master WHERE type='table'")}

    def columns(schema: str, table: str) -> List[str]:
        return [r[1] for r in conn.execute(f"PRAGMA {schema}.table_info({table})")]

    for table in tables:
        if table in ("events", "event_counts") or table not in present:
            continue
        have = set(columns("old", table))
        cols = ", ".join(c for c in columns("main", table) if c in have)
        conn.execute(f"INSERT INTO main.{table} ({cols}) SELECT {cols} FROM old.{table}")

    if "event_counts" in present:
        conn.execute("INSERT INTO main.event_counts SELECT * FROM old.event_counts")
    else:
        conn.execute("INSERT INTO main.event_counts(bucket, source, n) SELECT substr(ts,1,15)||'0:00.000Z' AS b, "
                     "COALESCE(source,'unknown') AS s, COUNT(*) FROM old.events GROUP BY b, s")

    indexes = [(r[0], r[1]) for r in conn.execute(
        "SELECT name, sql FROM main.sqlite_master WHERE type='index' AND tbl_name='events' AND sql IS NOT NULL")]
    for name, _ in indexes:
        conn.execute(f"DROP INDEX main.{name}")
    cols = ", ".join(columns("main", "events"))
    general, network = cutoff["general"] or "", cutoff["network"] or ""
    conn.execute(
        f"INSERT INTO main.events ({cols}) SELECT {cols} FROM old.events WHERE ts >= CASE WHEN "
        "action IN ('network_flow','dns_query') OR substr(action,1,9) = 'suricata_' THEN ? ELSE ? END "
        "OR id IN (SELECT j.value FROM main.alerts, json_each(main.alerts.event_ids) AS j) ORDER BY id",
        (network, general))
    for _, sql in indexes:
        conn.execute(sql)
    conn.commit()

    result = {"events_before": conn.execute("SELECT SUM(n) FROM main.event_counts").fetchone()[0] or 0,
              "events_kept": conn.execute("SELECT COUNT(*) FROM main.events").fetchone()[0],
              "alerts": conn.execute("SELECT COUNT(*) FROM main.alerts").fetchone()[0],
              "check": conn.execute("PRAGMA main.quick_check").fetchone()[0]}
    lost = [t for t in tables if t in present and t not in ("events", "event_counts") and
            conn.execute(f"SELECT (SELECT COUNT(*) FROM main.{t}) <> (SELECT COUNT(*) FROM old.{t})").fetchone()[0]]
    if result["check"] != "ok" or lost:
        raise RuntimeError(f"copy is not complete, original left in place: {result}, tables {lost}")
    conn.execute("PRAGMA old.wal_checkpoint(TRUNCATE)")
    conn.execute("DETACH DATABASE old")
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    store.close()

    for p in (path, new_path):
        for suffix in ("-wal", "-shm"):
            Path(p + suffix).unlink(missing_ok=True)
    os.replace(path, old_path)
    os.replace(new_path, path)
    result["size_before"], result["size_after"] = os.path.getsize(old_path), os.path.getsize(path)
    return result
