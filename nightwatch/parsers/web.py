"""Parser for Apache / Nginx access logs in the "combined" format.

    203.0.113.7 - - [06/Dec/2026:10:15:01 +0000] "GET /index.php?id=1 HTTP/1.1" 200 512 "-" "Mozilla/5.0"

Besides splitting the line, the parser URL-decodes path and query string (twice,
to defeat simple double-encoding evasion) because detection rules look for
attack patterns such as ``UNION SELECT`` or ``../`` in their decoded form.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Optional
from urllib.parse import unquote_plus

from ..schema import Event, make_event

COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<url>\S+)(?: (?P<proto>HTTP/[\d.]+))?" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: "(?P<referrer>[^"]*)" "(?P<agent>[^"]*)")?'
)


def _decode(value: str) -> str:
    return unquote_plus(unquote_plus(value))


def matches(line: str) -> bool:
    return bool(COMBINED.match(line))


def parse_line(line: str, host: str = "web01") -> Optional[Event]:
    line = line.rstrip("\n")
    m = COMBINED.match(line)
    if not m:
        return None
    ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
    url = m["url"]
    path, _, query = url.partition("?")
    status = int(m["status"])
    return make_event(
        ts, "web", "web", "http_request",
        "failure" if status >= 400 else "success",
        message=line,
        host__name=host,
        source__ip=m["ip"],
        user__name=None if m["user"] == "-" else m["user"],
        http__request__method=m["method"],
        http__version=(m["proto"] or "").replace("HTTP/", "") or None,
        http__response__status_code=status,
        http__response__bytes=0 if m["bytes"] == "-" else int(m["bytes"]),
        http__request__referrer=None if m["referrer"] in (None, "-") else m["referrer"],
        user_agent__original=None if m["agent"] in (None, "-") else m["agent"],
        url__original=url,
        url__path=_decode(path),
        url__query=_decode(query) if query else None,
    )
