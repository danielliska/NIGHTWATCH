"""A Sigma rule compiler.

`Sigma <https://sigmahq.io>`_ is the vendor-neutral standard for writing
detection rules.  Commercial SIEMs translate Sigma into their own query
language; Nightwatch instead compiles each rule into a tree of Python closures
that is evaluated directly against normalized events.

Supported:

* named searches: field maps (AND), lists of maps (OR), keyword lists
* value semantics: case-insensitive equality, ``*``/``?`` wildcards, lists = OR,
  ``null`` = field absent
* modifiers: ``contains``, ``startswith``, ``endswith``, ``all``, ``re``
  (+ ``i``/``m``/``s`` flags), ``cidr``, ``gt``/``gte``/``lt``/``lte``,
  ``exists``, ``cased``, ``base64``, ``base64offset``, ``windash``
* conditions: ``and``, ``or``, ``not``, parentheses, ``1 of x*``,
  ``all of x*``, ``1 of them``, ``all of them``
* logsource matching through a configurable mapping table
* field name mapping, so community rules using Windows / webserver field names
  (``CommandLine``, ``TargetUserName``, ``cs-uri-query`` ...) work against the
  normalized schema

Correlation rules (``correlation:`` section) are parsed here too and evaluated
by :mod:`nightwatch.detection.correlation`.
"""

from __future__ import annotations

import base64
import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Union

import yaml

from ..netutil import in_cidr
from ..schema import Event

Predicate = Callable[[Event], bool]


class SigmaError(ValueError):
    """Raised for rules that cannot be compiled."""


# --------------------------------------------------------------------------
# Field mapping
# --------------------------------------------------------------------------

# Sigma field name -> candidate normalized fields (first present one wins).
FIELD_MAP: Dict[str, Sequence[str]] = {
    # generic / process creation
    "EventID": ("event.code",),
    "Image": ("process.executable", "process.name"),
    "OriginalFileName": ("process.name",),
    "CommandLine": ("process.command_line",),
    "ParentImage": ("process.parent.executable", "process.parent.name"),
    "ParentCommandLine": ("process.parent.command_line",),
    "CurrentDirectory": ("process.working_directory",),
    "User": ("user.name",),
    "TargetImage": ("process.target.executable",),
    "TargetFilename": ("file.path",),
    "QueryName": ("dns.question.name",),
    "DestinationIp": ("destination.ip",),
    "DestinationPort": ("destination.port",),
    "SourceIp": ("source.ip",),
    "SourcePort": ("source.port",),
    "IpAddress": ("source.ip",),
    "ServiceName": ("service.name",),
    "TargetUserName": ("user.name", "user.target.name"),
    "SubjectUserName": ("user.name",),
    "LogonType": ("winlog.event_data.LogonType",),
    "Computer": ("host.name",),
    "ScriptBlockText": ("winlog.event_data.ScriptBlockText",),
    # webserver (W3C names used by SigmaHQ web rules)
    "c-ip": ("source.ip",),
    "cs-method": ("http.request.method",),
    "cs-uri-stem": ("url.path",),
    "cs-uri-query": ("url.query",),
    "c-uri": ("url.original",),
    "cs-uri": ("url.original",),
    "sc-status": ("http.response.status_code",),
    "cs-user-agent": ("user_agent.original",),
    "cs-referer": ("http.request.referrer",),
    # network / ids
    "src_ip": ("source.ip",),
    "dst_ip": ("destination.ip",),
    "dst_port": ("destination.port",),
    "signature": ("rule.name",),
    "severity": ("event.severity",),
    # linux
    "pam_user": ("user.name",),
}


def resolve_field(event: Event, name: str) -> Any:
    """Look up a (possibly Sigma-named) field in a normalized event."""
    if name in event:
        return event[name]
    wl = event.get("winlog.event_data." + name)
    if wl is not None:
        return wl
    for candidate in FIELD_MAP.get(name, ()):
        if candidate in event:
            return event[candidate]
    return None


# --------------------------------------------------------------------------
# Logsource mapping
# --------------------------------------------------------------------------

def _eq(field_name: str, *values: str) -> Predicate:
    allowed = {v.lower() for v in values}
    return lambda e: str(e.get(field_name, "")).lower() in allowed


def _all(*preds: Predicate) -> Predicate:
    return lambda e: all(p(e) for p in preds)


def _any(*preds: Predicate) -> Predicate:
    return lambda e: any(p(e) for p in preds)


LINUX = _eq("log.source", "syslog", "auditd")
WINDOWS = _eq("log.source", "windows")

LOGSOURCES: Dict[str, Predicate] = {
    # product
    "product:linux": LINUX,
    "product:windows": WINDOWS,
    "product:suricata": _eq("log.source", "suricata"),
    "product:nightwatch": lambda e: True,
    # linux services
    "service:auth": _eq("log.source", "syslog"),
    "service:sshd": _eq("service.name", "sshd"),
    "service:sudo": _eq("service.name", "sudo"),
    "service:cron": _any(_eq("service.name", "cron", "crontab"), _eq("event.action", "cron_exec")),
    "service:syslog": _eq("log.source", "syslog"),
    "service:auditd": _eq("log.source", "auditd"),
    # windows services
    "service:security": _all(WINDOWS, _eq("winlog.channel", "Security")),
    "service:system": _all(WINDOWS, _eq("winlog.channel", "System")),
    "service:sysmon": _all(WINDOWS, lambda e: "sysmon" in str(e.get("winlog.channel", "")).lower()),
    "service:powershell": _all(WINDOWS, lambda e: "powershell" in str(e.get("winlog.channel", "")).lower()),
    # categories
    "category:process_creation": _all(
        _eq("event.category", "process"),
        _eq("event.action", "process_created", "process_started", "sudo_command", "cron_exec"),
    ),
    "category:process_access": _eq("event.action", "process_access"),
    "category:network_connection": _eq("event.action", "network_connection", "network_flow"),
    "category:dns_query": _eq("event.action", "dns_query"),
    "category:dns": _eq("event.action", "dns_query"),
    "category:file_event": _eq("event.action", "file_created"),
    "category:ps_script": _eq("event.action", "powershell_script_block"),
    "category:webserver": _all(_eq("event.category", "web"), _eq("log.source", "web")),
    "category:proxy": _eq("event.category", "web"),
    "category:firewall": lambda e: str(e.get("event.action", "")).startswith("firewall_"),
    "category:ids": _eq("event.category", "intrusion_detection"),
    "category:authentication": _eq("event.category", "authentication"),
    "category:iam": _eq("event.category", "iam"),
}


def compile_logsource(logsource: Optional[Dict[str, Any]]) -> Predicate:
    if not logsource:
        return lambda e: True
    preds: List[Predicate] = []
    for key in ("product", "service", "category"):
        value = logsource.get(key)
        if value is None:
            continue
        pred = LOGSOURCES.get(f"{key}:{str(value).lower()}")
        if pred is None:
            # Unknown logsource: the rule can never match. Better to be explicit
            # than to silently match everything.
            return lambda e: False
        preds.append(pred)
    return _all(*preds) if preds else (lambda e: True)


# --------------------------------------------------------------------------
# Value matching
# --------------------------------------------------------------------------

def _wildcard_regex(pattern: str, cased: bool) -> "re.Pattern[str]":
    """Translate a Sigma wildcard string into a compiled regex.

    ``*`` and ``?`` are wildcards; ``\\*``, ``\\?`` and ``\\\\`` are escapes.
    """
    out = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        if c == "*":
            out.append(".*")
        elif c == "?":
            out.append(".")
        else:
            out.append(re.escape(c))
        i += 1
    flags = re.DOTALL | (0 if cased else re.IGNORECASE)
    return re.compile("^" + "".join(out) + "$", flags)


def _escape_wildcards(value: str) -> str:
    return value.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


def _base64offset(value: str) -> List[str]:
    """The three base64 encodings a substring can have depending on its offset."""
    # Same algorithm as the pySigma reference implementation.
    start_offsets = (0, 2, 3)
    end_offsets = (None, -3, -2)
    data = value.encode()
    return [
        base64.b64encode(b" " * i + data)[start_offsets[i]:end_offsets[(len(data) + i) % 3]].decode()
        for i in range(3)
    ]


def _as_strings(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        out: List[str] = []
        for v in value:
            out.extend(_as_strings(v))
        return out
    if isinstance(value, bool):
        return ["true" if value else "false"]
    return [str(value)]


def _to_number(value: Any) -> Optional[float]:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


VALID_MODIFIERS = {
    "contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr",
    "gt", "gte", "lt", "lte", "exists", "cased", "base64", "base64offset", "windash",
}


def compile_value_matcher(value: Any, modifiers: Sequence[str]) -> Callable[[Any], bool]:
    """Return a function that tests one *field value* against one rule value."""
    mods = set(modifiers)

    if "exists" in mods:
        want = bool(value)
        return lambda fv: (fv is not None and fv != "") == want

    if value is None:
        return lambda fv: fv is None or fv == ""

    for cmp_name, op in (("gt", float.__gt__), ("gte", float.__ge__),
                         ("lt", float.__lt__), ("lte", float.__le__)):
        if cmp_name in mods:
            target = _to_number(value)
            if target is None:
                raise SigmaError(f"modifier {cmp_name} needs a number, got {value!r}")

            def num(fv: Any, op=op, target=target) -> bool:
                n = _to_number(fv)
                return n is not None and op(n, target)
            return num

    if "cidr" in mods:
        cidr = str(value)
        return lambda fv: any(in_cidr(s, cidr) for s in _as_strings(fv))

    if "re" in mods:
        flags = (re.IGNORECASE if "i" in mods else 0) | (re.MULTILINE if "m" in mods else 0) \
            | (re.DOTALL if "s" in mods else 0)
        try:
            rx = re.compile(str(value), flags)
        except re.error as exc:
            raise SigmaError(f"invalid regex {value!r}: {exc}") from exc
        return lambda fv: any(rx.search(s) for s in _as_strings(fv))

    # String-ish matching: apply transformations, then wildcard semantics.
    raw = str(value) if not isinstance(value, bool) else ("true" if value else "false")
    variants = [raw]
    if "windash" in mods:
        expanded = []
        for v in variants:
            expanded.append(v)
            for dash in ("/", "–", "—", "―"):
                expanded.append(re.sub(r"(^|\s)-", lambda m: m.group(1) + dash, v))
        variants = expanded
    if "base64offset" in mods:
        variants = [chunk for v in variants for chunk in _base64offset(v)]
        variants = [_escape_wildcards(v) for v in variants]
    elif "base64" in mods:
        variants = [_escape_wildcards(base64.b64encode(v.encode()).decode()) for v in variants]

    patterns = []
    for v in variants:
        if "contains" in mods:
            v = "*" + v + "*"
        elif "startswith" in mods:
            v = v + "*"
        elif "endswith" in mods:
            v = "*" + v
        patterns.append(_wildcard_regex(v, "cased" in mods))

    def match(fv: Any) -> bool:
        for s in _as_strings(fv):
            for rx in patterns:
                if rx.match(s):
                    return True
        return False
    return match


def compile_field(field_spec: str, value: Any) -> Predicate:
    name, *mods = field_spec.split("|")
    for m in mods:
        if m not in VALID_MODIFIERS:
            raise SigmaError(f"unsupported modifier '{m}' on field '{name}'")
    values = value if isinstance(value, list) else [value]
    if not values:
        raise SigmaError(f"empty value list for field '{name}'")
    matchers = [compile_value_matcher(v, mods) for v in values]
    require_all = "all" in mods

    if not name:  # "|contains: foo" style keyword search on the whole message
        name = "message"

    if require_all:
        return lambda e: all(m(resolve_field(e, name)) for m in matchers)
    return lambda e: any(m(resolve_field(e, name)) for m in matchers)


def compile_search(search: Any) -> Predicate:
    """Compile one named search block (map, list of maps or keyword list)."""
    if isinstance(search, dict):
        if not search:
            raise SigmaError("empty search")
        preds = [compile_field(k, v) for k, v in search.items()]
        return lambda e: all(p(e) for p in preds)
    if isinstance(search, list):
        if all(isinstance(item, dict) for item in search):
            preds = [compile_search(item) for item in search]
            return lambda e: any(p(e) for p in preds)
        if all(not isinstance(item, (dict, list)) for item in search):
            # keywords: substring search over the original message
            matcher = compile_value_matcher  # alias for readability
            preds = [matcher(item, ["contains"]) for item in search]
            return lambda e: any(p(e.get("message")) for p in preds)
    if isinstance(search, (str, int)):
        m = compile_value_matcher(search, ["contains"])
        return lambda e: m(e.get("message"))
    raise SigmaError(f"unsupported search definition: {search!r}")


# --------------------------------------------------------------------------
# Condition parsing (recursive descent)
# --------------------------------------------------------------------------

TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*\-.]+)")


def _tokenize(condition: str) -> List[str]:
    tokens = []
    pos = 0
    condition = condition.strip()
    while pos < len(condition):
        m = TOKEN.match(condition, pos)
        if not m:
            raise SigmaError(f"cannot parse condition near: {condition[pos:]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


class _ConditionParser:
    def __init__(self, tokens: List[str], searches: Dict[str, Predicate]):
        self.tokens = tokens
        self.pos = 0
        self.searches = searches

    def peek(self) -> Optional[str]:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        tok = self.peek()
        if tok is None:
            raise SigmaError("unexpected end of condition")
        self.pos += 1
        return tok

    def parse(self) -> Predicate:
        pred = self.parse_or()
        if self.peek() is not None:
            raise SigmaError(f"unexpected token '{self.peek()}' in condition")
        return pred

    def parse_or(self) -> Predicate:
        left = self.parse_and()
        while self.peek() is not None and self.peek().lower() == "or":
            self.take()
            right = self.parse_and()
            left = (lambda a, b: lambda e: a(e) or b(e))(left, right)
        return left

    def parse_and(self) -> Predicate:
        left = self.parse_not()
        while self.peek() is not None and self.peek().lower() == "and":
            self.take()
            right = self.parse_not()
            left = (lambda a, b: lambda e: a(e) and b(e))(left, right)
        return left

    def parse_not(self) -> Predicate:
        if self.peek() is not None and self.peek().lower() == "not":
            self.take()
            inner = self.parse_not()
            return lambda e: not inner(e)
        return self.parse_atom()

    def _select(self, pattern: str) -> List[Predicate]:
        if pattern == "them":
            names = [n for n in self.searches if not n.startswith("_")]
        else:
            names = [n for n in self.searches if fnmatch.fnmatchcase(n, pattern)]
        if not names:
            raise SigmaError(f"'{pattern}' does not match any search identifier")
        return [self.searches[n] for n in names]

    def parse_atom(self) -> Predicate:
        tok = self.take()
        if tok == "(":
            inner = self.parse_or()
            if self.take() != ")":
                raise SigmaError("missing closing parenthesis")
            return inner
        low = tok.lower()
        if (low in ("all", "any") or low.isdigit()) and (self.peek() or "").lower() == "of":
            self.take()
            preds = self._select(self.take())
            if low == "all":
                return lambda e: all(p(e) for p in preds)
            need = 1 if low == "any" else int(low)
            return lambda e: sum(1 for p in preds if p(e)) >= need
        if tok not in self.searches:
            raise SigmaError(f"unknown search identifier '{tok}' in condition")
        return self.searches[tok]


def compile_condition(condition: Union[str, List[str]], searches: Dict[str, Predicate]) -> Predicate:
    if isinstance(condition, list):
        preds = [compile_condition(c, searches) for c in condition]
        return lambda e: any(p(e) for p in preds)
    if "|" in condition:
        raise SigmaError("aggregation expressions ('| count()') are deprecated - use a correlation rule")
    return _ConditionParser(_tokenize(condition), searches).parse()


# --------------------------------------------------------------------------
# Rule model
# --------------------------------------------------------------------------

LEVELS = ("informational", "low", "medium", "high", "critical")
# Alerts with the same rule + entities are aggregated for this long unless the
# rule sets ``nightwatch: {throttle: ...}`` itself (``0`` disables aggregation).
DEFAULT_THROTTLE = "10m"
TIMESPAN = re.compile(r"^(\d+)\s*([smhd])$")


def parse_timespan(value: Any) -> int:
    if isinstance(value, (int, float)):
        return int(value)
    m = TIMESPAN.match(str(value).strip())
    if not m:
        raise SigmaError(f"invalid timespan {value!r} (use e.g. 30s, 5m, 1h, 1d)")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def _attack_tags(tags: Iterable[str]):
    techniques, tactics = [], []
    for tag in tags:
        t = str(tag).lower()
        if not t.startswith("attack."):
            continue
        rest = t[len("attack."):]
        if re.match(r"^t\d{4}(\.\d{3})?$", rest):
            techniques.append(rest.upper())
        elif re.match(r"^[a-z_\-]+$", rest) and not rest.startswith("g") and not rest.startswith("s0"):
            tactics.append(rest.replace("_", "-"))
    return techniques, tactics


@dataclass
class RuleMeta:
    id: str
    title: str
    name: Optional[str] = None
    description: str = ""
    level: str = "medium"
    status: str = "experimental"
    author: str = ""
    tags: List[str] = field(default_factory=list)
    techniques: List[str] = field(default_factory=list)
    tactics: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    falsepositives: List[str] = field(default_factory=list)
    path: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)
    enabled: bool = True
    # Nightwatch extensions (``nightwatch:`` block in the YAML)
    throttle: int = 0
    entity_fields: List[str] = field(default_factory=list)

    @property
    def kind(self) -> str:
        return "detection"

    def summary(self) -> Dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "title": self.title, "kind": self.kind,
            "description": self.description, "level": self.level, "status": self.status,
            "author": self.author, "tags": self.tags, "techniques": self.techniques,
            "tactics": self.tactics, "references": self.references,
            "falsepositives": self.falsepositives, "path": self.path, "enabled": self.enabled,
        }


@dataclass
class SigmaRule(RuleMeta):
    logsource: Dict[str, Any] = field(default_factory=dict)
    matcher: Predicate = field(default=lambda e: False, repr=False)

    def matches(self, event: Event) -> bool:
        return self.matcher(event)


@dataclass
class CorrelationRule(RuleMeta):
    type: str = "event_count"
    rules: List[str] = field(default_factory=list)
    group_by: List[str] = field(default_factory=list)
    timespan: int = 300
    condition: Dict[str, Any] = field(default_factory=dict)
    generate: bool = False

    @property
    def kind(self) -> str:
        return "correlation"

    def summary(self) -> Dict[str, Any]:
        d = super().summary()
        d.update({"correlation_type": self.type, "rules": self.rules, "group_by": self.group_by,
                  "timespan": self.timespan, "condition": self.condition})
        return d


CORRELATION_TYPES = ("event_count", "value_count", "temporal", "temporal_ordered")


def _meta_kwargs(doc: Dict[str, Any], path: Optional[str]) -> Dict[str, Any]:
    if "title" not in doc:
        raise SigmaError("rule has no title")
    # The readable ``name`` is used as the internal id (alerts, API, UI); the
    # Sigma UUID in ``id`` is kept as an alias so correlations can use either.
    rule_id = str(doc.get("name") or doc.get("id") or re.sub(r"\W+", "_", doc["title"].lower()))
    level = str(doc.get("level", "medium")).lower()
    if level not in LEVELS:
        raise SigmaError(f"invalid level '{level}'")
    tags = [str(t) for t in doc.get("tags", []) or []]
    techniques, tactics = _attack_tags(tags)
    ext = doc.get("nightwatch") or {}
    return dict(
        id=rule_id, title=str(doc["title"]), name=doc.get("name"),
        description=str(doc.get("description", "")).strip(), level=level,
        status=str(doc.get("status", "experimental")), author=str(doc.get("author", "")),
        tags=tags, techniques=techniques, tactics=tactics,
        references=list(doc.get("references", []) or []),
        falsepositives=[str(x) for x in (doc.get("falsepositives", []) or [])],
        path=path, raw=doc,
        throttle=parse_timespan(ext.get("throttle", DEFAULT_THROTTLE)),
        entity_fields=list(ext.get("entity", []) or []),
    )


def parse_rule(doc: Dict[str, Any], path: Optional[str] = None) -> Union[SigmaRule, CorrelationRule]:
    meta = _meta_kwargs(doc, path)

    if "correlation" in doc:
        c = doc["correlation"] or {}
        ctype = str(c.get("type", "")).replace("-", "_")
        if ctype not in CORRELATION_TYPES:
            raise SigmaError(f"unsupported correlation type '{ctype}'")
        rules = c.get("rules") or []
        if isinstance(rules, str):
            rules = [rules]
        if not rules:
            raise SigmaError("correlation needs at least one referenced rule")
        group_by = c.get("group-by") or c.get("group_by") or []
        if isinstance(group_by, str):
            group_by = [group_by]
        condition = c.get("condition") or {}
        if ctype in ("event_count", "value_count"):
            if not any(k in condition for k in ("gt", "gte", "lt", "lte", "eq")):
                raise SigmaError(f"{ctype} correlation needs a numeric condition (gte: N ...)")
            if ctype == "value_count" and "field" not in condition:
                raise SigmaError("value_count correlation needs condition.field")
        return CorrelationRule(
            **meta, type=ctype, rules=[str(r) for r in rules], group_by=list(group_by),
            timespan=parse_timespan(c.get("timespan", "5m")), condition=dict(condition),
            generate=bool(c.get("generate", False)),
        )

    detection = doc.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise SigmaError("rule has no detection.condition")
    searches = {name: compile_search(body) for name, body in detection.items()
                if name not in ("condition", "timeframe")}
    if not searches:
        raise SigmaError("rule has no search identifiers")
    cond = compile_condition(detection["condition"], searches)
    logsource = doc.get("logsource") or {}
    ls_pred = compile_logsource(logsource)
    return SigmaRule(**meta, logsource=logsource, matcher=lambda e: ls_pred(e) and cond(e))


def load_rule_file(path: Union[str, Path]) -> List[Union[SigmaRule, CorrelationRule]]:
    """Load one YAML file (may contain several ``---`` separated documents)."""
    p = Path(path)
    out = []
    with p.open(encoding="utf-8") as fh:
        for doc in yaml.safe_load_all(fh):
            if not doc:
                continue
            if not isinstance(doc, dict):
                raise SigmaError(f"{p}: rule document is not a mapping")
            try:
                out.append(parse_rule(doc, str(p)))
            except SigmaError as exc:
                raise SigmaError(f"{p.name}: {exc}") from exc
    return out
