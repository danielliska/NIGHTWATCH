"""Normalized event schema.

Every log line, whatever its source, is converted into a flat dictionary whose
keys follow a simplified Elastic Common Schema (ECS) naming convention, e.g.
``source.ip``, ``user.name`` or ``process.command_line``.  Normalization is what
makes it possible to write one detection rule and run it across many sources,
and to correlate events from different systems (an SSH log and a firewall log
both put the attacker address into ``source.ip``).

Timestamps are always stored as ISO-8601 UTC strings with millisecond precision
(``2026-12-06T10:15:01.000Z``).  That format sorts lexicographically, which keeps
SQLite range queries cheap.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Optional

Event = Dict[str, Any]

# Fields that are promoted to dedicated, indexed columns in storage.
INDEXED_FIELDS = (
    "@timestamp",
    "log.source",
    "event.category",
    "event.action",
    "event.outcome",
    "host.name",
    "user.name",
    "source.ip",
)

# Human readable description of the schema; also served by the API so the
# frontend can offer field autocompletion in the hunting view.
FIELD_DOCS: Dict[str, str] = {
    "@timestamp": "Time the event happened (UTC, ISO-8601)",
    "log.source": "Parser that produced the event (syslog, web, windows, suricata, auditd)",
    "event.category": "High level category: authentication, process, network, web, iam, intrusion_detection, host, file",
    "event.type": "Sub-type: start, end, creation, change, deletion, denied, allowed, info",
    "event.action": "Specific action, e.g. ssh_login, user_created, http_request",
    "event.outcome": "success / failure / unknown",
    "event.code": "Native event identifier (e.g. Windows EventID)",
    "event.severity": "Native severity reported by the source (IDS alerts)",
    "host.name": "Host that produced the log",
    "user.name": "User performing the action",
    "user.target.name": "User the action was performed on",
    "group.name": "Group involved in the action",
    "source.ip": "Remote / originating IP address",
    "source.port": "Originating port",
    "destination.ip": "Destination IP address",
    "destination.port": "Destination port",
    "network.transport": "tcp / udp / icmp",
    "network.bytes": "Total bytes transferred (both directions)",
    "source.bytes": "Bytes sent by the source (upload)",
    "destination.bytes": "Bytes sent back by the destination (download)",
    "network.direction": "inbound / outbound / internal",
    "process.name": "Process image name",
    "process.executable": "Full path of the process image",
    "process.command_line": "Full command line",
    "process.parent.name": "Parent process image name",
    "process.parent.executable": "Parent process full path",
    "http.request.method": "HTTP method",
    "http.response.status_code": "HTTP status code",
    "http.response.bytes": "Response size",
    "url.original": "Requested URL exactly as logged",
    "url.path": "URL path",
    "url.query": "URL-decoded query string",
    "user_agent.original": "HTTP User-Agent",
    "dns.question.name": "Queried domain name",
    "rule.name": "Signature name reported by the source (IDS)",
    "rule.id": "Signature id reported by the source",
    "service.name": "Service name (Windows services, daemons)",
    "file.path": "File path",
    "message": "Original log line",
}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def to_iso(dt: datetime) -> str:
    """Serialize a datetime as sortable ISO-8601 UTC with milliseconds."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def parse_iso(value: str) -> datetime:
    """Parse the ISO strings produced by :func:`to_iso` (and most other ISO variants)."""
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    # Python 3.9 fromisoformat does not accept "+0000" offsets (Suricata style).
    if len(v) > 5 and (v[-5] in "+-") and v[-4:].isdigit() and v[-3] != ":":
        v = v[:-2] + ":" + v[-2:]
    # fromisoformat on 3.9 only accepts 3 or 6 fractional digits.
    if "." in v:
        head, _, rest = v.partition(".")
        frac = ""
        i = 0
        while i < len(rest) and rest[i].isdigit():
            frac += rest[i]
            i += 1
        tz = rest[i:]
        frac = (frac + "000000")[:6]
        v = f"{head}.{frac}{tz}"
    dt = datetime.fromisoformat(v)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def make_event(
    timestamp: datetime,
    source: str,
    category: str,
    action: str,
    outcome: str = "unknown",
    message: Optional[str] = None,
    **fields: Any,
) -> Event:
    """Create a normalized event.

    Keyword arguments use double underscores instead of dots so they can be
    passed as Python identifiers: ``source__ip="1.2.3.4"`` -> ``source.ip``.
    ``None`` values are dropped to keep events compact.
    """
    event: Event = {
        "@timestamp": to_iso(timestamp),
        "log.source": source,
        "event.category": category,
        "event.action": action,
        "event.outcome": outcome,
    }
    for key, value in fields.items():
        if value is None or value == "":
            continue
        event[key.replace("__", ".")] = value
    if message is not None:
        event["message"] = message
    return event
