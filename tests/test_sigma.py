from datetime import datetime, timedelta, timezone

import pytest
import yaml

from nightwatch.detection.engine import DetectionEngine
from nightwatch.detection.sigma import SigmaError, parse_rule
from nightwatch.schema import to_iso


def rule(text):
    return parse_rule(yaml.safe_load(text))


def ev(**fields):
    e = {"@timestamp": "2026-12-06T10:00:00.000Z", "log.source": "auditd", "event.category": "process",
         "event.action": "process_started"}
    e.update({k.replace("__", "."): v for k, v in fields.items()})
    return e


BASE = """
title: t
logsource: {product: linux, category: process_creation}
detection:
%s
level: high
"""


@pytest.mark.parametrize("detection,event,expected", [
    ("  s: {process.command_line|contains: wget}\n  condition: s", ev(process__command_line="WGET http://x"), True),
    ("  s: {process.command_line|startswith: /tmp}\n  condition: s", ev(process__command_line="/usr/tmp"), False),
    ("  s: {process.command_line|endswith: .sh}\n  condition: s", ev(process__command_line="run.sh"), True),
    ("  s: {process.command_line|contains|all: [curl, '| sh']}\n  condition: s", ev(process__command_line="curl x | sh"), True),
    ("  s: {process.command_line|contains|all: [curl, '| sh']}\n  condition: s", ev(process__command_line="curl x"), False),
    ("  s: {process.name: 'w?et'}\n  condition: s", ev(process__name="wget"), True),
    ("  s: {process.name: 'w*'}\n  condition: s", ev(process__name="whoami"), True),
    ("  s: {process.command_line|re: '^ba(sh|tch)'}\n  condition: s", ev(process__command_line="bash -c"), True),
    ("  s: {source.ip|cidr: 10.0.0.0/8}\n  condition: s", ev(source__ip="10.1.2.3"), True),
    ("  s: {source.ip|cidr: 10.0.0.0/8}\n  condition: s", ev(source__ip="11.1.2.3"), False),
    ("  s: {network.bytes|gt: 100}\n  condition: s", ev(network__bytes=101), True),
    ("  s: {user.name: null}\n  condition: s", ev(), True),
    ("  s: {user.name|exists: true}\n  condition: s", ev(user__name="bob"), True),
    ("  s: {process.command_line|base64offset|contains: 'http://'}\n  condition: s",
     ev(process__command_line="echo " + __import__("base64").b64encode(b"xx http://evil").decode()), True),
    ("  a: {process.name: nc}\n  b: {process.name: ncat}\n  f: {user.name: root}\n  condition: (a or b) and not f",
     ev(process__name="ncat", user__name="bob"), True),
    ("  a: {process.name: nc}\n  b: {process.name: ncat}\n  f: {user.name: root}\n  condition: (a or b) and not f",
     ev(process__name="ncat", user__name="root"), False),
    ("  sel_1: {process.name: a}\n  sel_2: {process.name: b}\n  condition: 1 of sel_*", ev(process__name="b"), True),
    ("  sel_1: {process.name: b}\n  sel_2: {user.name: x}\n  condition: all of sel_*", ev(process__name="b"), False),
    ("  k: [mimikatz, sekurlsa]\n  condition: k", dict(ev(), message="invoke sekurlsa::logonpasswords"), True),
])
def test_matching(detection, event, expected):
    assert rule(BASE % detection).matches(event) is expected


def test_logsource_filters_events():
    r = rule(BASE % "  s: {process.name: wget}\n  condition: s")
    windows_event = dict(ev(process__name="wget"), **{"log.source": "windows"})
    assert r.matches(windows_event) is False


def test_windows_field_names_are_mapped():
    r = rule("""
title: enc
logsource: {product: windows, category: process_creation}
detection:
  s:
    Image|endswith: \\powershell.exe
    CommandLine|windash|contains: ' -enc '
  condition: s
""")
    e = {"@timestamp": "x", "log.source": "windows", "event.category": "process", "event.action": "process_created",
         "process.executable": "C:\\Windows\\powershell.exe", "process.command_line": "powershell /enc AAAA"}
    assert r.matches(e)


@pytest.mark.parametrize("bad", [
    "  s: {a|nosuchmod: 1}\n  condition: s",
    "  s: {a: 1}\n  condition: s and missing",
    "  s: {a: 1}\n  condition: (s",
    "  s: {a: 1}\n  condition: s | count() > 5",
])
def test_invalid_rules_raise(bad):
    with pytest.raises(SigmaError):
        rule(BASE % bad)


def _stream(n, start, step_s, **fields):
    t = datetime(2026, 12, 6, 10, 0, tzinfo=timezone.utc) if start is None else start
    for i in range(n):
        e = {"@timestamp": to_iso(t + timedelta(seconds=i * step_s)), "log.source": "syslog", "service.name": "sshd",
             "event.category": "authentication", "event.action": "ssh_login", "event.outcome": "failure", "_id": i}
        e.update({k.replace("__", "."): (v(i) if callable(v) else v) for k, v in fields.items()})
        yield e


FAILED = """
title: failed
name: failed
logsource: {product: linux, service: sshd}
detection:
  s: {event.action: ssh_login, event.outcome: failure}
  condition: s
"""


def test_event_count_correlation_and_suppression():
    corr = rule("""
title: brute
name: brute
correlation: {type: event_count, rules: [failed], group-by: [source.ip], timespan: 1m, condition: {gte: 5}}
""")
    eng = DetectionEngine([rule(FAILED), corr])
    dets = eng.run(_stream(5, None, 5, source__ip="1.2.3.4"))
    assert [d.rule.id for d in dets] == ["brute"]  # base rule suppressed, correlation fired once
    assert dets[0].details["count"] == 5
    # too slow: 5 events spread over 5 minutes never fall into one 1-minute window
    eng2 = DetectionEngine([rule(FAILED), corr])
    assert eng2.run(_stream(5, None, 70, source__ip="1.2.3.4")) == []


def test_value_count_correlation():
    corr = rule("""
title: spray
name: spray
correlation: {type: value_count, rules: [failed], group-by: [source.ip], timespan: 10m, condition: {field: user.name, gte: 3}}
""")
    eng = DetectionEngine([rule(FAILED), corr])
    same_user = eng.run(_stream(6, None, 1, source__ip="1.2.3.4", user__name="root"))
    assert same_user == []
    many = eng.run(_stream(3, None, 1, source__ip="5.6.7.8", user__name=lambda i: f"u{i}"))
    assert len(many) == 1 and many[0].details["distinct_count"] == 3


def test_temporal_ordered_chain():
    success = rule("""
title: ok
name: ok
logsource: {product: linux, service: sshd}
detection:
  s: {event.action: ssh_login, event.outcome: success}
  condition: s
""")
    brute = rule("""
title: brute
name: brute
correlation: {type: event_count, rules: [failed], group-by: [source.ip], timespan: 5m, condition: {gte: 3}}
""")
    chain = rule("""
title: chain
name: chain
correlation: {type: temporal_ordered, rules: [brute, ok], group-by: [source.ip], timespan: 30m}
""")
    eng = DetectionEngine([rule(FAILED), success, brute, chain])
    # success BEFORE the brute force must not fire the chain
    events = list(_stream(1, None, 1, source__ip="9.9.9.9", event__outcome="success"))
    events += list(_stream(3, datetime(2026, 12, 6, 10, 1, tzinfo=timezone.utc), 1, source__ip="9.9.9.9"))
    assert "chain" not in [d.rule.id for d in eng.run(events)]
    later = list(_stream(1, datetime(2026, 12, 6, 10, 5, tzinfo=timezone.utc), 1, source__ip="9.9.9.9",
                         event__outcome="success"))
    assert "chain" in [d.rule.id for d in eng.run(later)]


def test_unknown_reference_and_cycles_rejected():
    with pytest.raises(SigmaError):
        DetectionEngine([rule("title: c\nname: c\ncorrelation: {type: temporal, rules: [nope], group-by: [x]}")])
