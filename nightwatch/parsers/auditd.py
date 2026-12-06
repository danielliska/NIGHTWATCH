"""Parser for Linux auditd EXECVE records (process execution telemetry).

    node=web01 type=EXECVE msg=audit(1765016101.123:4711): argc=3 a0="bash" a1="-c" a2="id"

auditd hex-encodes arguments that contain spaces or quotes
(``a1=2D63`` instead of ``a1="-c"``); those are decoded here.  Only EXECVE
records are turned into process events - they carry the full command line,
which is what most Linux attack detections need.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import List, Optional

from ..schema import Event, make_event

HEADER = re.compile(
    r"^(?:node=(?P<node>\S+) )?type=(?P<type>\w+) msg=audit\((?P<epoch>\d+(?:\.\d+)?):(?P<serial>\d+)\):\s*(?P<body>.*)$"
)
ARG = re.compile(r'\ba(?P<idx>\d+)=(?:"(?P<quoted>[^"]*)"|(?P<hex>[0-9A-Fa-f]+))')
FIELD = re.compile(r'\b(?P<key>uid|auid|exe|comm|ppid|pid|cwd)=(?:"(?P<q>[^"]*)"|(?P<v>\S+))')


def _decode_hex(value: str) -> str:
    try:
        return bytes.fromhex(value).decode("utf-8", errors="replace")
    except ValueError:
        return value


def matches(line: str) -> bool:
    return bool(HEADER.match(line))


def parse_line(line: str, host: str = "linux01") -> Optional[Event]:
    line = line.rstrip("\n")
    m = HEADER.match(line)
    if not m or m["type"] != "EXECVE":
        return None
    ts = datetime.fromtimestamp(float(m["epoch"]), tz=timezone.utc)
    args: List[tuple] = []
    for a in ARG.finditer(m["body"]):
        value = a["quoted"] if a["quoted"] is not None else _decode_hex(a["hex"])
        args.append((int(a["idx"]), value))
    args.sort()
    argv = [v for _, v in args]
    if not argv:
        return None
    extra = {f["key"]: (f["q"] if f["q"] is not None else f["v"]) for f in FIELD.finditer(m["body"])}
    exe = extra.get("exe") or argv[0]
    return make_event(
        ts, "auditd", "process", "process_started", "success",
        message=line,
        host__name=m["node"] or host,
        process__name=exe.rsplit("/", 1)[-1],
        process__executable=exe if exe.startswith("/") else None,
        process__args=argv,
        process__command_line=" ".join(argv),
        process__working_directory=extra.get("cwd"),
        user__id=extra.get("uid"),
        auditd__serial=int(m["serial"]),
        event__type="start",
    )
