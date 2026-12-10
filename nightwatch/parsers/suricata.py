"""Parser for Suricata EVE JSON (alert, flow, dns and http records).

    {"timestamp": "2026-12-06T10:15:01.123456+0000", "event_type": "alert",
     "src_ip": "203.0.113.7", "src_port": 51234, "dest_ip": "10.0.0.5", "dest_port": 80,
     "proto": "TCP", "alert": {"signature": "ET SCAN Nmap", "signature_id": 2009582,
     "severity": 2, "category": "Attempted Information Leak"}}
"""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

from ..netutil import direction as _direction
from ..schema import Event, make_event, parse_iso


def matches_obj(obj: Dict[str, Any]) -> bool:
    return "event_type" in obj and "timestamp" in obj


def parse_obj(obj: Dict[str, Any], raw: Optional[str] = None, host: Optional[str] = None) -> Optional[Event]:
    if not matches_obj(obj):
        return None
    ts = parse_iso(obj["timestamp"])
    etype = obj["event_type"]
    common: Dict[str, Any] = dict(
        host__name=obj.get("host") or host or "sensor01",
        source__ip=obj.get("src_ip"),
        source__port=obj.get("src_port"),
        destination__ip=obj.get("dest_ip"),
        destination__port=obj.get("dest_port"),
        network__transport=(obj.get("proto") or "").lower() or None,
        network__direction=_direction(obj.get("src_ip"), obj.get("dest_ip")),
        network__community_id=obj.get("community_id"),
    )
    message = raw or json.dumps(obj)

    if etype == "alert":
        alert = obj.get("alert", {})
        return make_event(
            ts, "suricata", "intrusion_detection", "ids_alert",
            "failure" if alert.get("action") == "blocked" else "unknown",
            message=message,
            rule__name=alert.get("signature"),
            rule__id=alert.get("signature_id"),
            rule__category=alert.get("category"),
            event__severity=alert.get("severity"),
            **common,
        )
    if etype == "flow":
        flow = obj.get("flow", {})
        to_server = int(flow.get("bytes_toserver", 0))
        to_client = int(flow.get("bytes_toclient", 0))
        return make_event(
            ts, "suricata", "network", "network_flow", "success", message=message,
            network__bytes=to_server + to_client,
            source__bytes=to_server,
            destination__bytes=to_client,
            network__protocol=obj.get("app_proto"),
            event__duration=flow.get("age"),
            **common,
        )
    if etype == "dns":
        dns = obj.get("dns", {})
        return make_event(
            ts, "suricata", "network", "dns_query", "success", message=message,
            dns__question__name=dns.get("rrname"),
            dns__question__type=dns.get("rrtype"),
            **common,
        )
    if etype == "http":
        http = obj.get("http", {})
        status = http.get("status")
        return make_event(
            ts, "suricata", "web", "http_request",
            "failure" if status and int(status) >= 400 else "success", message=message,
            url__original=http.get("url"),
            url__domain=http.get("hostname"),
            http__request__method=http.get("http_method"),
            http__response__status_code=status,
            user_agent__original=http.get("http_user_agent"),
            **common,
        )
    return make_event(ts, "suricata", "network", "suricata_" + etype, "unknown",
                      message=message, **common)


def parse_line(line: str, host: Optional[str] = None) -> Optional[Event]:
    try:
        obj = json.loads(line)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    return parse_obj(obj, line.rstrip("\n"), host=host)
