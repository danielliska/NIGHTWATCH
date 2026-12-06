"""Parser for Linux syslog / auth.log lines.

Handles both the classic BSD syslog header (``Dec  6 10:15:01 host prog[pid]: msg``)
and the RFC 3339 header written by modern rsyslog / journald
(``2026-12-06T10:15:01.123456+00:00 host prog[pid]: msg``).

The message body is then dispatched on the program name (sshd, sudo, useradd,
kernel/UFW, CRON ...) to a small regex table that extracts security relevant
fields.  Unknown programs still produce a generic ``syslog`` event so nothing
is silently dropped.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Callable, List, Optional, Tuple

from ..schema import Event, make_event, parse_iso

BSD_HEADER = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<prog>[^\[:\s]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)
ISO_HEADER = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<prog>[^\[:\s]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)
MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

IP = r"(?P<ip>[0-9a-fA-F:.]+)"

# (regex, builder) pairs; builder receives the match and returns event kwargs.
Rule = Tuple["re.Pattern[str]", Callable[["re.Match[str]"], dict]]

SSHD_RULES: List[Rule] = [
    (re.compile(r"^Failed (?P<method>password|publickey|keyboard-interactive/pam) for (?P<invalid>invalid user )?(?P<user>\S*) from " + IP + r" port (?P<port>\d+)"),
     lambda m: dict(category="authentication", action="ssh_login", outcome="failure",
                    user__name=m["user"], source__ip=m["ip"], source__port=int(m["port"]),
                    event__type="start", auth__method=m["method"],
                    user__invalid=bool(m["invalid"]))),
    (re.compile(r"^Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from " + IP + r" port (?P<port>\d+)"),
     lambda m: dict(category="authentication", action="ssh_login", outcome="success",
                    user__name=m["user"], source__ip=m["ip"], source__port=int(m["port"]),
                    event__type="start", auth__method=m["method"])),
    (re.compile(r"^Invalid user (?P<user>\S*) from " + IP + r"(?: port (?P<port>\d+))?"),
     lambda m: dict(category="authentication", action="ssh_invalid_user", outcome="failure",
                    user__name=m["user"], source__ip=m["ip"],
                    source__port=int(m["port"]) if m["port"] else None, user__invalid=True)),
    (re.compile(r"^Disconnected from (?:authenticating |invalid )?(?:user (?P<user>\S+) )?" + IP + r" port (?P<port>\d+)"),
     lambda m: dict(category="authentication", action="ssh_disconnect", outcome="unknown",
                    user__name=m["user"], source__ip=m["ip"], source__port=int(m["port"]),
                    event__type="end")),
    (re.compile(r"^pam_unix\(sshd:session\): session opened for user (?P<user>\S+?)(?:\(uid=\d+\))?(?: by .*)?$"),
     lambda m: dict(category="authentication", action="ssh_session_opened", outcome="success",
                    user__name=m["user"], event__type="start")),
]

SUDO_RULES: List[Rule] = [
    (re.compile(r"^\s*(?P<user>\S+) : (?:(?P<fail>\d+ incorrect password attempts?|user NOT in sudoers) ; )?TTY=(?P<tty>\S+) ; PWD=(?P<pwd>\S+) ; USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.*)$"),
     lambda m: dict(category="process", action="sudo_command",
                    outcome="failure" if m["fail"] else "success",
                    user__name=m["user"], user__target__name=m["target"],
                    process__command_line=m["cmd"], process__working_directory=m["pwd"],
                    process__name=_basename(m["cmd"].split(" ")[0]),
                    error__message=m["fail"])),
    (re.compile(r"^pam_unix\(sudo:auth\): authentication failure;.*?ruser=(?P<user>\S*)"),
     lambda m: dict(category="authentication", action="sudo_auth", outcome="failure",
                    user__name=m["user"] or None)),
]

USERADD_RULES: List[Rule] = [
    (re.compile(r"^new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+), GID=(?P<gid>\d+), home=(?P<home>[^,]+), shell=(?P<shell>[^,\s]+)"),
     lambda m: dict(category="iam", action="user_created", outcome="success",
                    user__target__name=m["user"], user__target__id=int(m["uid"]),
                    event__type="creation", user__target__shell=m["shell"])),
]

USERMOD_RULES: List[Rule] = [
    (re.compile(r"^add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'"),
     lambda m: dict(category="iam", action="group_member_added", outcome="success",
                    user__target__name=m["user"], group__name=m["group"], event__type="change")),
]

GROUPADD_RULES: List[Rule] = [
    (re.compile(r"^group added to /etc/group: name=(?P<group>[^,]+)"),
     lambda m: dict(category="iam", action="group_created", outcome="success",
                    group__name=m["group"], event__type="creation")),
]

PASSWD_RULES: List[Rule] = [
    (re.compile(r"^pam_unix\(passwd:chauthtok\): password changed for (?P<user>\S+)"),
     lambda m: dict(category="iam", action="password_changed", outcome="success",
                    user__target__name=m["user"], event__type="change")),
]

SU_RULES: List[Rule] = [
    (re.compile(r"^pam_unix\(su(?:-l)?:session\): session opened for user (?P<target>\S+?)(?:\(uid=\d+\))? by (?P<user>[^(\s]*)"),
     lambda m: dict(category="authentication", action="su_session", outcome="success",
                    user__name=m["user"] or None, user__target__name=m["target"])),
    (re.compile(r"^pam_unix\(su(?:-l)?:auth\): authentication failure;.*?ruser=(?P<user>\S*).*?user=(?P<target>\S+)"),
     lambda m: dict(category="authentication", action="su_session", outcome="failure",
                    user__name=m["user"] or None, user__target__name=m["target"])),
]

CRON_RULES: List[Rule] = [
    (re.compile(r"^\((?P<user>[^)]+)\) CMD \((?P<cmd>.*)\)$"),
     lambda m: dict(category="process", action="cron_exec", outcome="success",
                    user__name=m["user"], process__command_line=m["cmd"],
                    process__parent__name="cron")),
]

CRONTAB_RULES: List[Rule] = [
    (re.compile(r"^\((?P<user>[^)]+)\) (?P<op>REPLACE|BEGIN EDIT|END EDIT|DELETE|LIST) \((?P<target>[^)]+)\)"),
     lambda m: dict(category="configuration", action="crontab_" + m["op"].split(" ")[0].lower(),
                    outcome="success", user__name=m["user"], user__target__name=m["target"],
                    event__type="change")),
]

UFW = re.compile(r"\[UFW (?P<verdict>BLOCK|ALLOW|AUDIT)\]")
KV = re.compile(r"(\w+)=(\S*)")


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def _parse_kernel(msg: str) -> Optional[dict]:
    m = UFW.search(msg)
    if not m:
        return None
    kv = dict(KV.findall(msg))
    verdict = m["verdict"]
    return dict(
        category="network",
        action="firewall_" + verdict.lower(),
        outcome="failure" if verdict == "BLOCK" else "success",
        event__type="denied" if verdict == "BLOCK" else "allowed",
        source__ip=kv.get("SRC"),
        destination__ip=kv.get("DST"),
        source__port=int(kv["SPT"]) if kv.get("SPT", "").isdigit() else None,
        destination__port=int(kv["DPT"]) if kv.get("DPT", "").isdigit() else None,
        network__transport=(kv.get("PROTO") or "").lower() or None,
        observer__ingress__interface=kv.get("IN") or None,
    )


PROGRAM_RULES = {
    "sshd": SSHD_RULES,
    "sudo": SUDO_RULES,
    "useradd": USERADD_RULES,
    "usermod": USERMOD_RULES,
    "groupadd": GROUPADD_RULES,
    "passwd": PASSWD_RULES,
    "su": SU_RULES,
    "CRON": CRON_RULES,
    "cron": CRON_RULES,
    "crontab": CRONTAB_RULES,
}


def _header(line: str, year: Optional[int]) -> Optional[Tuple[datetime, "re.Match[str]"]]:
    m = BSD_HEADER.match(line)
    if m:
        y = year or datetime.now(timezone.utc).year
        hh, mm, ss = (int(x) for x in m["time"].split(":"))
        ts = datetime(y, MONTHS.get(m["month"], 1), int(m["day"]), hh, mm, ss, tzinfo=timezone.utc)
        return ts, m
    m = ISO_HEADER.match(line)
    if m:
        return parse_iso(m["ts"]), m
    return None


def matches(line: str) -> bool:
    return bool(BSD_HEADER.match(line) or ISO_HEADER.match(line))


def parse_line(line: str, year: Optional[int] = None) -> Optional[Event]:
    line = line.rstrip("\n")
    head = _header(line, year)
    if head is None:
        return None
    ts, m = head
    prog, msg, host = m["prog"], m["msg"], m["host"]
    common = dict(host__name=host, process__pid=int(m["pid"]) if m["pid"] else None)

    if prog == "kernel":
        fields = _parse_kernel(msg)
        if fields:
            return make_event(ts, "syslog", fields.pop("category"), fields.pop("action"),
                              fields.pop("outcome"), message=line, **common, **fields)

    for regex, build in PROGRAM_RULES.get(prog, []):
        hit = regex.search(msg)
        if hit:
            fields = build(hit)
            return make_event(ts, "syslog", fields.pop("category"), fields.pop("action"),
                              fields.pop("outcome"), message=line,
                              **{"service__name": prog}, **common, **fields)

    return make_event(ts, "syslog", "host", "syslog", "unknown", message=line,
                      service__name=prog, **common)
