"""Parser for Windows event logs exported as JSON lines.

Accepts the shape produced by ``Get-WinEvent | ConvertTo-Json`` style exports
and by most log shippers::

    {"EventID": 4625, "TimeCreated": "2026-12-06T10:15:01Z", "Computer": "WS01",
     "Channel": "Security", "EventData": {"TargetUserName": "admin", "IpAddress": "203.0.113.7"}}

Every ``EventData`` field is kept verbatim under ``winlog.event_data.<Name>`` so
that Sigma rules written against the original Windows field names keep working,
and the most important ones are additionally mapped to normalized ECS fields.
Security (4624/4625/4688/4720/4732/1102...), System (7045), Sysmon (1/3/10/11/22)
and PowerShell (4104) events are understood.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Optional, Tuple

from ..schema import Event, make_event, parse_iso

LOGON_TYPES = {
    "2": "interactive", "3": "network", "4": "batch", "5": "service",
    "7": "unlock", "8": "network_cleartext", "9": "new_credentials",
    "10": "remote_interactive", "11": "cached_interactive",
}

# EventID -> (category, action, outcome, event.type)
EVENT_MAP: Dict[Tuple[str, int], Tuple[str, str, str, str]] = {
    ("security", 4624): ("authentication", "logon", "success", "start"),
    ("security", 4625): ("authentication", "logon", "failure", "start"),
    ("security", 4634): ("authentication", "logoff", "success", "end"),
    ("security", 4648): ("authentication", "explicit_credential_logon", "success", "start"),
    ("security", 4672): ("iam", "special_privileges_assigned", "success", "admin"),
    ("security", 4688): ("process", "process_created", "success", "start"),
    ("security", 4697): ("configuration", "service_installed", "success", "creation"),
    ("security", 4698): ("configuration", "scheduled_task_created", "success", "creation"),
    ("security", 4720): ("iam", "user_created", "success", "creation"),
    ("security", 4722): ("iam", "user_enabled", "success", "change"),
    ("security", 4724): ("iam", "password_reset", "success", "change"),
    ("security", 4726): ("iam", "user_deleted", "success", "deletion"),
    ("security", 4728): ("iam", "group_member_added", "success", "change"),
    ("security", 4732): ("iam", "group_member_added", "success", "change"),
    ("security", 4756): ("iam", "group_member_added", "success", "change"),
    ("security", 4740): ("iam", "user_locked_out", "success", "change"),
    ("security", 4768): ("authentication", "kerberos_tgt_request", "success", "start"),
    ("security", 4769): ("authentication", "kerberos_service_ticket", "success", "start"),
    ("security", 4776): ("authentication", "ntlm_validation", "success", "start"),
    ("security", 1102): ("configuration", "audit_log_cleared", "success", "deletion"),
    ("system", 104): ("configuration", "event_log_cleared", "success", "deletion"),
    ("system", 7045): ("configuration", "service_installed", "success", "creation"),
    ("sysmon", 1): ("process", "process_created", "success", "start"),
    ("sysmon", 3): ("network", "network_connection", "success", "connection"),
    ("sysmon", 10): ("process", "process_access", "success", "access"),
    ("sysmon", 11): ("file", "file_created", "success", "creation"),
    ("sysmon", 13): ("configuration", "registry_value_set", "success", "change"),
    ("sysmon", 22): ("network", "dns_query", "success", "protocol"),
    ("powershell", 4104): ("process", "powershell_script_block", "success", "info"),
}


def _channel_key(channel: str) -> str:
    c = channel.lower()
    if "sysmon" in c:
        return "sysmon"
    if "powershell" in c:
        return "powershell"
    if c == "system":
        return "system"
    return "security"


def _basename(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    return path.replace("/", "\\").rsplit("\\", 1)[-1]


def matches_obj(obj: Dict[str, Any]) -> bool:
    return "EventID" in obj and ("EventData" in obj or "Channel" in obj)


def parse_obj(obj: Dict[str, Any], raw: Optional[str] = None) -> Optional[Event]:
    if not matches_obj(obj):
        return None
    event_id = int(obj["EventID"])
    channel = str(obj.get("Channel", "Security"))
    data: Dict[str, Any] = {k: v for k, v in (obj.get("EventData") or {}).items() if v not in (None, "-")}
    ts = parse_iso(str(obj.get("TimeCreated") or obj.get("@timestamp")))
    key = (_channel_key(channel), event_id)
    category, action, outcome, etype = EVENT_MAP.get(key, ("host", "windows_event", "unknown", "info"))

    fields: Dict[str, Any] = {
        "event__code": event_id,
        "event__type": etype,
        "host__name": obj.get("Computer"),
        "winlog__channel": channel,
        "winlog__provider_name": obj.get("Provider"),
    }

    # Users: Windows distinguishes the subject (who did it) from the target.
    subject = data.get("SubjectUserName")
    target = data.get("TargetUserName")
    if category == "authentication":
        fields["user__name"] = target or subject
        fields["user__domain"] = data.get("TargetDomainName")
        logon_type = str(data.get("LogonType", ""))
        fields["winlog__logon__type"] = LOGON_TYPES.get(logon_type, logon_type or None)
    elif category == "iam":
        fields["user__name"] = subject
        if event_id in (4728, 4732, 4756):
            fields["group__name"] = target
            member = data.get("MemberName") or data.get("MemberSid")
            if member:
                fields["user__target__name"] = member.split(",")[0].replace("CN=", "")
        else:
            fields["user__target__name"] = target
    else:
        fields["user__name"] = data.get("User") or subject or target

    fields["source__ip"] = data.get("IpAddress") or data.get("SourceIp")
    if fields["source__ip"] in ("::1", "127.0.0.1", "-"):
        fields["source__ip"] = data.get("SourceIp") if data.get("SourceIp") not in ("::1", "127.0.0.1") else None
    fields["source__port"] = _int(data.get("IpPort") or data.get("SourcePort"))
    fields["destination__ip"] = data.get("DestinationIp")
    fields["destination__port"] = _int(data.get("DestinationPort"))

    image = data.get("Image") or data.get("NewProcessName") or data.get("SourceImage")
    parent = data.get("ParentImage") or data.get("ParentProcessName")
    fields["process__executable"] = image
    fields["process__name"] = _basename(image)
    fields["process__command_line"] = data.get("CommandLine")
    fields["process__parent__executable"] = parent
    fields["process__parent__name"] = _basename(parent)
    fields["file__path"] = data.get("TargetFilename")
    fields["dns__question__name"] = data.get("QueryName")
    fields["service__name"] = data.get("ServiceName")
    if event_id == 10:
        fields["process__target__executable"] = data.get("TargetImage")
        fields["process__target__name"] = _basename(data.get("TargetImage"))

    for name, value in data.items():
        fields["winlog__event_data__" + name] = value

    return make_event(ts, "windows", category, action, outcome, message=raw or json.dumps(obj), **fields)


def _int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_line(line: str) -> Optional[Event]:
    try:
        obj = json.loads(line)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    return parse_obj(obj, line.rstrip("\n"))
