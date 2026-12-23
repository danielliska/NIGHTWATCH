"""Command line interface.

    nightwatch serve                      start API + web UI on http://127.0.0.1:8000
    nightwatch simulate --reset           generate 4h of activity with all attack scenarios
    nightwatch ingest /var/log/auth.log   ingest a real log file
    nightwatch hunt 'event.action:ssh_login AND event.outcome:success'
    nightwatch rules                      list rules and ATT&CK coverage
    nightwatch phish suspicious.eml       analyse a reported e-mail
    nightwatch report 3 -o case3.md       export an incident report
    nightwatch generate -o samples/logs   write simulated raw logs to files
    nightwatch ship --config agent.json   follow live log files and push them to the API
    nightwatch respond --config agent.json  enforce SOAR block_ip decisions on this host
    nightwatch compact                    shrink the database to what the retention settings keep
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional


def _pipeline(args):
    from .api.app import default_path
    from .pipeline import Pipeline
    return Pipeline(db_path=args.db or default_path("NIGHTWATCH_DB", "data/nightwatch.db"),
                    rules_dir=default_path("NIGHTWATCH_RULES", "rules"),
                    playbooks_dir=default_path("NIGHTWATCH_PLAYBOOKS", "playbooks"),
                    assets_path=os.environ.get("NIGHTWATCH_ASSETS") or None)


def cmd_serve(args) -> int:
    import logging

    import uvicorn
    from .api.app import create_app
    if args.db:
        os.environ["NIGHTWATCH_DB"] = args.db
    logging.basicConfig(format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("nightwatch").setLevel(logging.INFO)
    print(f"Nightwatch listening on http://{args.host}:{args.port}  (API docs: /docs)")
    uvicorn.run(create_app(), host=args.host, port=args.port, log_level="warning")
    return 0


def cmd_simulate(args) -> int:
    p = _pipeline(args)
    if args.reset:
        p.store.reset()
    summary = p.simulate(minutes=args.minutes, scenarios=args.scenario or None, seed=args.seed,
                         noise_level=args.noise)
    print(json.dumps(summary, indent=2))
    cases, _ = p.cases.list(open_only=True)
    if cases:
        print("\nOpen cases:")
        for c in cases:
            print(f"  #{c['id']:<3} {c['level']:<9} risk {c['score']:>3}  {c['alert_count']:>2} alerts  {c['title']}")
    return 0


def cmd_ingest(args) -> int:
    p = _pipeline(args)
    total = {}
    for path in args.files:
        with open(path, encoding="utf-8", errors="replace") as fh:
            s = p.ingest_lines(fh, hint=args.parser, host=args.host)
        print(f"{path}: {json.dumps(s)}")
        total = s
    return 0 if total else 1


def cmd_hunt(args) -> int:
    from .query import QueryError, compile_query
    p = _pipeline(args)
    try:
        where, params = compile_query(args.query)
    except QueryError as exc:
        print(f"query error: {exc}", file=sys.stderr)
        return 2
    rows, total = p.store.search_events(where, params, limit=args.limit)
    print(f"{total} matching events (showing {len(rows)})")
    for e in rows:
        msg = e.get("message") or json.dumps({k: v for k, v in e.items() if not k.startswith("_")})
        print(f"{e['@timestamp']}  {e.get('host.name', '-'):<8}  {msg[:160]}")
    return 0


def cmd_rules(args) -> int:
    from .detection import mitre
    from .detection.engine import DetectionEngine, load_rules
    from .api.app import default_path
    rules = load_rules([default_path("NIGHTWATCH_RULES", "rules")])
    eng = DetectionEngine(rules)
    summaries = eng.summaries()
    for r in summaries:
        flag = " (building block)" if r["suppressed"] else ""
        print(f"{r['level']:<13} {r['kind']:<11} {r['id']:<32} {', '.join(r['techniques'])}{flag}")
    cov = mitre.coverage_stats(summaries)
    print(f"\n{len(rules)} rules ({len(eng.correlations)} correlations) - ATT&CK coverage "
          f"{cov['techniques_covered']}/{cov['techniques_total']} techniques ({cov['coverage_pct']}%)")
    return 0


def cmd_phish(args) -> int:
    from .enrichment import Enricher
    from .phishing.analyzer import analyze_email
    from .storage import Store
    with open(args.file, "rb") as fh:
        raw = fh.read()
    result = analyze_email(raw, enricher=Enricher(Store(":memory:")))
    if args.json:
        print(json.dumps(result, indent=2, default=str))
        return 0
    h = result["headers"]
    print(f"Subject : {h['subject']}\nFrom    : {h['from_name']} <{h['from']}>")
    print(f"Auth    : {result['authentication'] or 'none'}")
    print(f"Verdict : {result['verdict'].upper()}  ({result['score']}/100)\n")
    for f in result["findings"]:
        print(f"  +{f['weight']:<3} [{f['category']}] {f['title']}: {f['detail']}")
    print("\nRecommended actions:")
    for a in result["recommended_actions"]:
        print(f"  - {a}")
    return 0


def cmd_report(args) -> int:
    from .report import build_report
    p = _pipeline(args)
    case = p.cases.detail(args.case_id)
    if not case:
        print(f"case {args.case_id} not found", file=sys.stderr)
        return 1
    text = build_report(case)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"report written to {args.output}")
    else:
        print(text)
    return 0


def cmd_generate(args) -> int:
    from .generator import generate, write_files
    lines = generate(minutes=args.minutes, scenarios=args.scenario or None, seed=args.seed, noise_level=args.noise)
    paths = write_files(lines, args.output)
    for source, path in paths.items():
        print(f"{source:<9} -> {path}")
    return 0


def cmd_reset(args) -> int:
    p = _pipeline(args)
    p.store.reset()
    print("all events, alerts and cases deleted")
    return 0


def cmd_compact(args) -> int:
    from .api.app import default_path
    from .maintenance import compact
    result = compact(args.db or default_path("NIGHTWATCH_DB", "data/nightwatch.db"))
    print(json.dumps(result, indent=2))
    return 0


def cmd_agent(args) -> int:
    from .agent.__main__ import main as agent_main
    argv = [args.command, "--config", args.config] + (["--once"] if args.once else [])
    return agent_main(argv)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="nightwatch", description="Nightwatch SIEM + SOAR")
    ap.add_argument("--db", help="SQLite database path (default data/nightwatch.db or $NIGHTWATCH_DB)")
    sub = ap.add_subparsers(dest="command", required=True)

    s = sub.add_parser("serve", help="start the API and web UI")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    s.set_defaults(func=cmd_serve)

    def scenario_args(p):
        p.add_argument("--minutes", type=int, default=240)
        p.add_argument("--scenario", action="append",
                       help="scenario id (repeatable): night_owl, glass_door, black_ledger, open_door")
        p.add_argument("--seed", type=int, default=None)
        p.add_argument("--noise", type=float, default=1.0, help="background noise multiplier")

    s = sub.add_parser("simulate", help="generate activity with attack scenarios and ingest it")
    scenario_args(s)
    s.add_argument("--reset", action="store_true", help="wipe existing data first")
    s.set_defaults(func=cmd_simulate)

    s = sub.add_parser("generate", help="write simulated raw logs to files")
    scenario_args(s)
    s.add_argument("-o", "--output", default="samples/logs")
    s.set_defaults(func=cmd_generate)

    s = sub.add_parser("ingest", help="ingest log files")
    s.add_argument("files", nargs="+")
    s.add_argument("--parser", choices=["syslog", "web", "windows", "suricata", "auditd"])
    s.add_argument("--host", help="host name for formats that do not contain one (web, auditd)")
    s.set_defaults(func=cmd_ingest)

    s = sub.add_parser("hunt", help="search events with the hunting query language")
    s.add_argument("query")
    s.add_argument("--limit", type=int, default=50)
    s.set_defaults(func=cmd_hunt)

    s = sub.add_parser("rules", help="list detection rules and ATT&CK coverage")
    s.set_defaults(func=cmd_rules)

    s = sub.add_parser("phish", help="analyse a .eml file")
    s.add_argument("file")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_phish)

    s = sub.add_parser("report", help="export a case as a Markdown incident report")
    s.add_argument("case_id", type=int)
    s.add_argument("-o", "--output")
    s.set_defaults(func=cmd_report)

    for name, text in (("ship", "follow log files and push new lines to the API (live ingest)"),
                       ("respond", "enforce containment decisions (block_ip) on this host")):
        s = sub.add_parser(name, help=text)
        s.add_argument("--config", required=True, help="agent JSON config")
        s.add_argument("--once", action="store_true", help="single cycle, then exit")
        s.set_defaults(func=cmd_agent)

    s = sub.add_parser("compact", help="shrink the database to what the retention settings keep "
                                       "(stop the server first; the original stays as <db>.old)")
    s.set_defaults(func=cmd_compact)

    s = sub.add_parser("reset", help="delete all data")
    s.set_defaults(func=cmd_reset)
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    sys.exit(main())
