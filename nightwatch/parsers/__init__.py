"""Log parsers and format auto-detection.

``parse_line`` looks at a raw line and routes it to the right parser:

* JSON objects -> Suricata EVE (``event_type``) or Windows (``EventID``)
* ``type=... msg=audit(...)`` -> auditd
* Apache/Nginx combined format -> web
* syslog header -> syslog (auth.log, UFW, cron, sudo ...)

A ``hint`` can force a specific parser when the format is known up front,
which is both faster and avoids ambiguous matches.
"""

from __future__ import annotations

import json
from typing import Dict, Iterable, Iterator, Optional

from ..schema import Event
from . import auditd, suricata, syslog, web, windows

PARSERS = ("syslog", "web", "windows", "suricata", "auditd")


def detect(line: str) -> Optional[str]:
    s = line.lstrip()
    if not s:
        return None
    if s.startswith("{"):
        try:
            obj = json.loads(s)
        except ValueError:
            return None
        if isinstance(obj, dict):
            if suricata.matches_obj(obj):
                return "suricata"
            if windows.matches_obj(obj):
                return "windows"
        return None
    if auditd.matches(s):
        return "auditd"
    if web.matches(s):
        return "web"
    if syslog.matches(s):
        return "syslog"
    return None


def parse_line(line: str, hint: Optional[str] = None, **opts) -> Optional[Event]:
    kind = hint or detect(line)
    if kind == "syslog":
        return syslog.parse_line(line, year=opts.get("year"))
    if kind == "web":
        return web.parse_line(line, host=opts.get("host") or "web01")
    if kind == "windows":
        return windows.parse_line(line)
    if kind == "suricata":
        return suricata.parse_line(line, host=opts.get("host"))
    if kind == "auditd":
        return auditd.parse_line(line, host=opts.get("host") or "linux01")
    return None


class ParseStats:
    def __init__(self) -> None:
        self.total = 0
        self.parsed = 0
        self.by_source: Dict[str, int] = {}

    @property
    def failed(self) -> int:
        return self.total - self.parsed

    def as_dict(self) -> dict:
        return {"total": self.total, "parsed": self.parsed, "failed": self.failed,
                "by_source": dict(self.by_source)}


def parse_lines(lines: Iterable[str], hint: Optional[str] = None,
                stats: Optional[ParseStats] = None, **opts) -> Iterator[Event]:
    for line in lines:
        if not line.strip():
            continue
        if stats is not None:
            stats.total += 1
        event = parse_line(line, hint=hint, **opts)
        if event is None:
            continue
        if stats is not None:
            stats.parsed += 1
            src = event["log.source"]
            stats.by_source[src] = stats.by_source.get(src, 0) + 1
        yield event
