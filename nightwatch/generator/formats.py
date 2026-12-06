"""Writers for the native log formats the parsers understand.

The generator deliberately produces *raw text* (syslog lines, Apache access
log lines, Windows/Suricata JSON, auditd records) instead of ready-made
normalized events.  Simulated data therefore travels through exactly the same
parsing pipeline as real logs, which doubles as an end-to-end test.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass(order=True)
class RawLine:
    ts: datetime
    hint: str
    line: str
    scenario: Optional[str] = None


def _iso_syslog(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "+00:00"


def syslog(ts: datetime, host: str, prog: str, msg: str, pid: Optional[int] = None,
           scenario: Optional[str] = None) -> RawLine:
    tag = f"{prog}[{pid}]" if pid else prog
    return RawLine(ts, "syslog", f"{_iso_syslog(ts)} {host} {tag}: {msg}", scenario)


def web_access(ts: datetime, ip: str, method: str, url: str, status: int, size: int,
               agent: str, referrer: str = "-", user: str = "-", host: str = "web01",
               scenario: Optional[str] = None) -> RawLine:
    stamp = ts.astimezone(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    line = f'{ip} - {user} [{stamp}] "{method} {url} HTTP/1.1" {status} {size} "{referrer}" "{agent}"'
    return RawLine(ts, "web", line, scenario)


def windows(ts: datetime, computer: str, event_id: int, data: Dict[str, Any],
            channel: str = "Security", scenario: Optional[str] = None) -> RawLine:
    provider = {
        "Security": "Microsoft-Windows-Security-Auditing",
        "System": "Service Control Manager",
        "Microsoft-Windows-Sysmon/Operational": "Microsoft-Windows-Sysmon",
        "Microsoft-Windows-PowerShell/Operational": "Microsoft-Windows-PowerShell",
    }.get(channel, channel)
    obj = {
        "EventID": event_id,
        "TimeCreated": ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "Computer": computer,
        "Channel": channel,
        "Provider": provider,
        "EventData": data,
    }
    return RawLine(ts, "windows", json.dumps(obj, separators=(",", ":")), scenario)


SYSMON = "Microsoft-Windows-Sysmon/Operational"


def suricata(ts: datetime, event_type: str, src_ip: str, src_port: int, dest_ip: str,
             dest_port: int, proto: str = "TCP", scenario: Optional[str] = None,
             **extra: Any) -> RawLine:
    obj: Dict[str, Any] = {
        "timestamp": ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000"),
        "event_type": event_type,
        "src_ip": src_ip, "src_port": src_port,
        "dest_ip": dest_ip, "dest_port": dest_port,
        "proto": proto,
        "host": "sensor01",
    }
    obj.update(extra)
    return RawLine(ts, "suricata", json.dumps(obj, separators=(",", ":")), scenario)


def _audit_arg(i: int, value: str) -> str:
    # auditd hex-encodes arguments containing spaces, quotes or non-printables
    if any(c in value for c in ' "\'\t\n') or not value.isprintable():
        return f"a{i}={value.encode().hex().upper()}"
    return f'a{i}="{value}"'


_serial = [1000]


def execve(ts: datetime, host: str, argv: List[str], uid: int = 0,
           scenario: Optional[str] = None) -> RawLine:
    _serial[0] += 1
    epoch = f"{ts.timestamp():.3f}"
    args = " ".join(_audit_arg(i, a) for i, a in enumerate(argv))
    line = f"node={host} type=EXECVE msg=audit({epoch}:{_serial[0]}): argc={len(argv)} {args}"
    return RawLine(ts, "auditd", line, scenario)
