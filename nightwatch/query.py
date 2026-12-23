"""Hunting query language -> parameterised SQL.

A small Lucene/KQL-like language for searching events::

    source.ip:203.0.113.45 AND event.action:ssh_login
    process.command_line:*shadow* NOT user.name:root
    http.response.status_code>=500 OR url.query:*union*select*
    source.ip:10.0.0.0/8 (event.outcome:failure OR event.code:4625)
    "Failed password"                       <- free text over the raw message
    dns.question.name:*                     <- field exists

* ``AND`` is implicit between terms; ``OR``, ``NOT`` / ``-term`` and
  parentheses are supported (case-insensitive keywords).
* ``*`` is a wildcard; matching is case-insensitive.
* ``>``, ``>=``, ``<``, ``<=``, ``!=`` compare numerically.
* A value in CIDR notation matches IP ranges.

Everything a user types ends up in SQL **parameters**, never in the SQL text
itself (field names are validated against a strict pattern and JSON paths are
passed as parameters too), so the language is not an injection vector.
"""

from __future__ import annotations

import re
from typing import Any, List, Optional, Tuple

from .netutil import is_ip

COLUMN_FIELDS = {
    "@timestamp": "ts",
    "log.source": "source",
    "event.category": "category",
    "event.action": "action",
    "event.outcome": "outcome",
    "host.name": "host",
    "user.name": "user",
    "source.ip": "src_ip",
    "message": "message",
}

FIELD_RE = re.compile(r"^[A-Za-z0-9_@][A-Za-z0-9_.@\-]*$")
CIDR_RE = re.compile(r"^[0-9a-fA-F:.]+/\d{1,3}$")
TOKEN_RE = re.compile(
    r'\s*(?:(?P<lparen>\()|(?P<rparen>\))|(?P<term>-?(?:[A-Za-z0-9_@.\-]+(?:>=|<=|!=|:|>|<))?'
    r'(?:"(?:[^"\\]|\\.)*"|[^\s()"]+)))'
)


class QueryError(ValueError):
    pass


def _expr(field: str, params: List[Any]) -> str:
    if field in COLUMN_FIELDS:
        return COLUMN_FIELDS[field]
    if not FIELD_RE.match(field):
        raise QueryError(f"invalid field name '{field}'")
    params.append('$."' + field + '"')
    return "json_extract(data, ?)"


def _like_pattern(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return escaped.replace("*", "%")


def _is_number(value: str) -> bool:
    try:
        float(value)
        return True
    except ValueError:
        return False


def _compile_term(token: str) -> Tuple[str, List[Any]]:
    params: List[Any] = []
    m = re.match(r'^(?P<field>[A-Za-z0-9_@.\-]+)(?P<op>>=|<=|!=|:|>|<)(?P<value>.*)$', token, re.S)
    if not m:
        value = _unquote(token)
        params.append("%" + _like_pattern(value) + "%")
        return "message LIKE ? ESCAPE '\\'", params

    field, op, raw_value = m["field"], m["op"], m["value"]
    quoted = raw_value.startswith('"')
    value = _unquote(raw_value)
    if value == "":
        raise QueryError(f"missing value for field '{field}'")
    expr = _expr(field, params)

    if op in (">", ">=", "<", "<="):
        if not _is_number(value):
            raise QueryError(f"'{op}' needs a number, got '{value}'")
        params.append(float(value))
        return f"CAST({expr} AS REAL) {op} ?", params

    negate = op == "!="
    if value == "*" and not quoted:
        sql = f"({expr} IS NOT NULL AND {expr} != '')"
        params = params + params  # expr appears twice
    elif not quoted and CIDR_RE.match(value):
        params.append(value)
        sql = f"cidr_match({expr}, ?) = 1"
    elif "*" in value and not quoted:
        params.append(_like_pattern(value))
        sql = f"{expr} LIKE ? ESCAPE '\\'"
    elif _is_number(value):
        num = float(value)
        params2 = list(params)
        params.append(int(num) if num.is_integer() else num)
        params.extend(params2)
        params.append(value)
        sql = f"({expr} = ? OR {expr} = ? COLLATE NOCASE)"
    else:
        params.append(value)
        sql = f"{expr} = ? COLLATE NOCASE"
    if field in ("source.ip", "event.action") and sql == f"{expr} = ? COLLATE NOCASE":
        # Both are stored in lower case; an exact comparison can use their indexes.
        if field == "event.action" or is_ip(value):
            sql, params = f"{expr} = ?", [value.lower()]
    if negate:
        sql = f"NOT COALESCE(({sql}), 0)"
    return sql, params


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return re.sub(r"\\(.)", r"\1", value[1:-1])
    return value


def _tokenize(text: str) -> List[Tuple[str, str]]:
    tokens: List[Tuple[str, str]] = []
    pos = 0
    text = text.strip()
    while pos < len(text):
        m = TOKEN_RE.match(text, pos)
        if not m or m.end() == pos:
            raise QueryError(f"cannot parse query near: {text[pos:pos + 20]!r}")
        pos = m.end()
        if m["lparen"]:
            tokens.append(("(", "("))
        elif m["rparen"]:
            tokens.append((")", ")"))
        else:
            t = m["term"]
            up = t.upper()
            if up in ("AND", "OR", "NOT"):
                tokens.append((up, up))
            elif t == "&&":
                tokens.append(("AND", "AND"))
            elif t == "||":
                tokens.append(("OR", "OR"))
            else:
                tokens.append(("TERM", t))
    return tokens


class _Parser:
    def __init__(self, tokens: List[Tuple[str, str]]):
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> Optional[str]:
        return self.tokens[self.pos][0] if self.pos < len(self.tokens) else None

    def take(self) -> Tuple[str, str]:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> Tuple[str, List[Any]]:
        if not self.tokens:
            return "", []
        sql, params = self.parse_or()
        if self.peek() is not None:
            raise QueryError(f"unexpected '{self.tokens[self.pos][1]}'")
        return sql, params

    def parse_or(self) -> Tuple[str, List[Any]]:
        sql, params = self.parse_and()
        while self.peek() == "OR":
            self.take()
            s2, p2 = self.parse_and()
            sql, params = f"({sql} OR {s2})", params + p2
        return sql, params

    def parse_and(self) -> Tuple[str, List[Any]]:
        sql, params = self.parse_not()
        while self.peek() in ("AND", "NOT", "TERM", "("):
            if self.peek() == "AND":
                self.take()
            s2, p2 = self.parse_not()
            sql, params = f"({sql} AND {s2})", params + p2
        return sql, params

    def parse_not(self) -> Tuple[str, List[Any]]:
        if self.peek() == "NOT":
            self.take()
            s, p = self.parse_not()
            return f"NOT COALESCE(({s}), 0)", p
        return self.parse_atom()

    def parse_atom(self) -> Tuple[str, List[Any]]:
        if self.peek() is None:
            raise QueryError("unexpected end of query")
        kind, value = self.take()
        if kind == "(":
            s, p = self.parse_or()
            if self.peek() != ")":
                raise QueryError("missing ')'")
            self.take()
            return s, p
        if kind == "TERM":
            if value.startswith("-") and len(value) > 1:
                s, p = _compile_term(value[1:])
                return f"NOT COALESCE(({s}), 0)", p
            return _compile_term(value)
        raise QueryError(f"unexpected '{value}'")


def compile_query(text: str) -> Tuple[str, List[Any]]:
    """Compile a hunting query into ``(where_sql, params)``."""
    return _Parser(_tokenize(text or "")).parse()
