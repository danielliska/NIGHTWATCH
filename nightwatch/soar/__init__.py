"""SOAR - Security Orchestration, Automation and Response.

Playbooks are YAML files describing what to do automatically when certain
alerts fire::

    id: pb_bruteforce_containment
    name: Brute force containment
    trigger:
      rules: [ssh_bruteforce, win_bruteforce]
    steps:
      - action: condition
        field: enrichment.risk.worst_verdict
        in: [malicious, suspicious]
        on_false: stop
      - action: block_ip
        target: "{{ entities.source.ip }}"
        duration: 24h
      - action: add_note
        text: "Blocked {{ entities.source.ip }} at the perimeter for 24h"

Containment actions are *simulated* (recorded in the ``containment`` table,
the equivalent of calling a firewall / EDR / IdP API) and protected by
guardrails that mirror real-world SOC policy:

* never block internal or allow-listed addresses
* isolating a critical asset or disabling a privileged account requires
  analyst approval (status ``pending_approval``)
* every action is idempotent and reversible
"""

from __future__ import annotations

import logging
import os
import re
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import httpx
import yaml

from ..detection.sigma import parse_timespan
from ..netutil import is_internal, is_ip
from ..schema import to_iso, utc_now
from ..storage import Store

log = logging.getLogger(__name__)

LEVEL_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
TEMPLATE = re.compile(r"\{\{\s*([A-Za-z0-9_.@\-]+)\s*\}\}")
PROTECTED_ACCOUNTS = {"administrator", "admin", "root", "krbtgt", "domain admins"}


class PlaybookError(ValueError):
    pass


def get_path(obj: Any, path: str) -> Any:
    """Resolve ``a.b.source.ip`` where keys themselves may contain dots."""
    if obj is None or path == "":
        return obj
    if isinstance(obj, dict):
        if path in obj:
            return obj[path]
        parts = path.split(".")
        for i in range(len(parts), 0, -1):
            key = ".".join(parts[:i])
            if key in obj:
                rest = ".".join(parts[i:])
                return get_path(obj[key], rest) if rest else obj[key]
    if isinstance(obj, list):
        head, _, rest = path.partition(".")
        if head.isdigit() and int(head) < len(obj):
            return get_path(obj[int(head)], rest)
    return None


def render(template: Any, ctx: Dict[str, Any]) -> Any:
    if not isinstance(template, str):
        return template
    m = TEMPLATE.fullmatch(template.strip())
    if m:  # a lone placeholder keeps the original type
        return get_path(ctx, m.group(1))
    return TEMPLATE.sub(lambda mm: str(get_path(ctx, mm.group(1)) if get_path(ctx, mm.group(1)) is not None else "?"),
                        template)


class Playbook:
    def __init__(self, doc: Dict[str, Any], path: Optional[str] = None):
        for key in ("id", "name", "steps"):
            if key not in doc:
                raise PlaybookError(f"playbook {path}: missing '{key}'")
        self.id = str(doc["id"])
        self.name = str(doc["name"])
        self.description = str(doc.get("description", "")).strip()
        self.enabled = bool(doc.get("enabled", True))
        self.trigger = doc.get("trigger") or {}
        self.once_per_case = bool(doc.get("once_per_case", True))
        self.steps: List[Dict[str, Any]] = list(doc["steps"])
        self.path = path
        for i, step in enumerate(self.steps):
            if step.get("action") not in ACTIONS:
                raise PlaybookError(f"playbook {self.id}: step {i + 1} has unknown action '{step.get('action')}'")

    def matches(self, alert: Dict[str, Any]) -> bool:
        if not self.enabled:
            return False
        t = self.trigger
        if t.get("rules") and alert["rule_id"] not in t["rules"]:
            return False
        if t.get("min_level") and LEVEL_RANK.get(alert["level"], 0) < LEVEL_RANK.get(t["min_level"], 0):
            return False
        if t.get("tactics") and not set(t["tactics"]) & set(alert.get("tactics", [])):
            return False
        if t.get("techniques"):
            wanted = {x.upper() for x in t["techniques"]}
            have = {x.upper() for x in alert.get("techniques", [])} | {x.split(".")[0].upper() for x in alert.get("techniques", [])}
            if not wanted & have:
                return False
        return True

    def summary(self) -> Dict[str, Any]:
        return {"id": self.id, "name": self.name, "description": self.description, "enabled": self.enabled,
                "trigger": self.trigger, "steps": self.steps, "once_per_case": self.once_per_case,
                "path": self.path}


def load_playbooks(directory: str) -> List[Playbook]:
    out: List[Playbook] = []
    p = Path(directory)
    if not p.exists():
        return out
    for f in sorted(p.rglob("*.y*ml")):
        with f.open(encoding="utf-8") as fh:
            for doc in yaml.safe_load_all(fh):
                if doc:
                    out.append(Playbook(doc, str(f)))
    ids = [pb.id for pb in out]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise PlaybookError(f"duplicate playbook ids: {', '.join(sorted(dupes))}")
    return out


# ---------------------------------------------------------------------------
# Actions. Each receives (engine, step, ctx) and returns (status, output).
# status: ok | skipped | stop | failed | pending_approval
# ---------------------------------------------------------------------------

def _check(cond: Dict[str, Any], ctx: Dict[str, Any]):
    value = get_path(ctx, cond["field"])
    ok = True
    if "in" in cond:
        ok = value in cond["in"]
    if "not_in" in cond:
        ok = ok and value not in cond["not_in"]
    if "eq" in cond:
        ok = ok and value == cond["eq"]
    for op, fn in (("gte", lambda a, b: a >= b), ("lte", lambda a, b: a <= b),
                   ("gt", lambda a, b: a > b), ("lt", lambda a, b: a < b)):
        if op in cond:
            try:
                ok = ok and fn(float(value), float(cond[op]))
            except (TypeError, ValueError):
                ok = False
    if "exists" in cond:
        ok = ok and ((value not in (None, "", [], {})) == bool(cond["exists"]))
    return ok, f"{cond['field']} = {value!r}"


def _act_condition(eng: "PlaybookEngine", step: Dict[str, Any], ctx: Dict[str, Any]):
    """Gate the rest of the playbook.

    Either a single inline condition (``field`` + operator) or ``any_of`` /
    ``all_of`` lists of conditions.  ``on_false``: ``stop`` (default) ends the
    run, ``skip_next`` skips only the following step, ``continue`` ignores it.
    """
    if "any_of" in step or "all_of" in step:
        conds = step.get("any_of") or step.get("all_of")
        checks = [_check(c, ctx) for c in conds]
        ok = any(c[0] for c in checks) if "any_of" in step else all(c[0] for c in checks)
        desc = ", ".join(c[1] for c in checks)
    else:
        ok, desc = _check(step, ctx)
    if ok:
        return "ok", f"condition met ({desc})"
    mode = step.get("on_false", "stop")
    status = {"stop": "stop", "skip_next": "skip_next"}.get(mode, "skipped")
    return status, f"condition not met ({desc})"


def _containment(eng: "PlaybookEngine", ctx, action: str, target: str, reason: str,
                 duration: Optional[str], pending: bool) -> str:
    now = utc_now()
    existing = eng.store.query(
        "SELECT id, status FROM containment WHERE action=? AND target=? AND status IN ('active','pending_approval') "
        "AND (expires_at IS NULL OR expires_at > ?)", (action, target, to_iso(now)))
    if existing:
        return f"already {existing[0]['status']} (containment #{existing[0]['id']})"
    cid = eng.store.insert("containment", {
        "action": action, "target": target, "status": "pending_approval" if pending else "active",
        "reason": reason, "case_id": ctx.get("case", {}).get("id"), "run_id": ctx.get("run_id"),
        "created_at": to_iso(now),
        "expires_at": to_iso(now + timedelta(seconds=parse_timespan(duration))) if duration else None,
    })
    return f"containment #{cid} {'awaiting approval' if pending else 'active'}"


def _act_block_ip(eng, step, ctx):
    target = render(step.get("target", "{{ entities.source.ip }}"), ctx)
    if not target or not is_ip(str(target)):
        return "skipped", f"no IP address to block (got {target!r})"
    target = str(target)
    if is_internal(target) or (eng.enricher and eng.enricher.is_allowlisted(target)):
        return "skipped", f"guardrail: {target} is internal / allow-listed - refusing to block"
    reason = render(step.get("reason", "Blocked by playbook {{ playbook.name }}"), ctx)
    out = _containment(eng, ctx, "block_ip", target, reason, step.get("duration", "24h"), pending=False)
    return "ok", f"block {target}: {out}"


def _act_isolate_host(eng, step, ctx):
    target = render(step.get("target", "{{ entities.host.name }}"), ctx)
    if not target:
        return "skipped", "no host to isolate"
    target = str(target)
    asset = eng.enricher.asset(host=target) if eng.enricher else None
    critical = bool(asset and asset.get("criticality") == "critical")
    pending = critical and not step.get("allow_critical", False)
    reason = render(step.get("reason", "Isolated by playbook {{ playbook.name }}"), ctx)
    out = _containment(eng, ctx, "isolate_host", target, reason, step.get("duration"), pending=pending)
    if pending:
        return "pending_approval", f"guardrail: {target} is a critical asset - isolation needs analyst approval ({out})"
    return "ok", f"isolate {target}: {out}"


def _act_disable_account(eng, step, ctx):
    target = render(step.get("target", "{{ entities.user.name }}"), ctx)
    if not target:
        return "skipped", "no account to disable"
    target = str(target)
    pending = target.lower().split("\\")[-1] in PROTECTED_ACCOUNTS
    reason = render(step.get("reason", "Disabled by playbook {{ playbook.name }}"), ctx)
    out = _containment(eng, ctx, "disable_account", target, reason, step.get("duration"), pending=pending)
    if pending:
        return "pending_approval", f"guardrail: {target} is a protected account - needs approval ({out})"
    return "ok", f"disable {target}: {out}"


def _act_add_note(eng, step, ctx):
    case = ctx.get("case") or {}
    if not case.get("id"):
        return "skipped", "no case"
    text = render(step["text"], ctx)
    eng.cases.add_note(case["id"], f"playbook:{ctx['playbook']['id']}", text, kind="playbook")
    return "ok", text


def _act_set_severity(eng, step, ctx):
    case = ctx.get("case") or {}
    level = step["level"]
    if LEVEL_RANK.get(level, 0) <= LEVEL_RANK.get(case.get("level"), 0):
        return "skipped", f"case already {case.get('level')}"
    eng.cases.update(case["id"], author=f"playbook:{ctx['playbook']['id']}", level=level)
    return "ok", f"severity -> {level}"


def _act_assign(eng, step, ctx):
    case = ctx.get("case") or {}
    if case.get("assignee"):
        return "skipped", f"already assigned to {case['assignee']}"
    eng.cases.update(case["id"], author=f"playbook:{ctx['playbook']['id']}", assignee=step["to"],
                     status="in_progress" if step.get("start", False) else None)
    return "ok", f"assigned to {step['to']}"


def _act_notify(eng, step, ctx):
    message = render(step["message"], ctx)
    channel = step.get("channel", "soc")
    level = step.get("level", "info")
    eng.store.insert("notifications", {"channel": channel, "level": level, "message": message,
                                       "case_id": (ctx.get("case") or {}).get("id"),
                                       "created_at": to_iso(utc_now())})
    url = os.environ.get("NIGHTWATCH_WEBHOOK_URL")
    if url:
        try:  # Slack / Teams / Discord compatible "text" payload
            httpx.post(url, json={"text": f"[{level.upper()}] {message}"}, timeout=5)
        except httpx.HTTPError as exc:
            log.warning("webhook delivery failed: %s", exc)
            return "ok", f"notified #{channel} (webhook failed: {exc})"
    return "ok", f"notified #{channel}: {message}"


def _act_enrich(eng, step, ctx):
    alert = ctx.get("alert") or {}
    enr = alert.get("enrichment") or {}
    verdicts = {k: v.get("verdict") for k, v in (enr.get("iocs") or {}).items()}
    return "ok", f"IOC verdicts: {verdicts or 'none'}"


ACTIONS: Dict[str, Callable] = {
    "condition": _act_condition,
    "enrich": _act_enrich,
    "block_ip": _act_block_ip,
    "isolate_host": _act_isolate_host,
    "disable_account": _act_disable_account,
    "add_note": _act_add_note,
    "set_severity": _act_set_severity,
    "assign": _act_assign,
    "notify": _act_notify,
}


class PlaybookEngine:
    def __init__(self, store: Store, cases, enricher=None, playbooks: Optional[List[Playbook]] = None):
        self.store = store
        self.cases = cases
        self.enricher = enricher
        self.playbooks: List[Playbook] = playbooks or []

    def get(self, playbook_id: str) -> Optional[Playbook]:
        return next((p for p in self.playbooks if p.id == playbook_id), None)

    def run_for_alert(self, alert: Dict[str, Any], trigger_event: Optional[Dict[str, Any]] = None) -> List[int]:
        run_ids = []
        for pb in self.playbooks:
            if not pb.matches(alert):
                continue
            if pb.once_per_case and alert.get("case_id"):
                done = self.store.scalar("SELECT COUNT(*) FROM playbook_runs WHERE playbook_id=? AND case_id=?",
                                         (pb.id, alert["case_id"]))
                if done:
                    continue
            run_ids.append(self.run(pb, alert, trigger_event))
        return run_ids

    def run(self, pb: Playbook, alert: Dict[str, Any], trigger_event: Optional[Dict[str, Any]] = None) -> int:
        case = self.store.get("cases", alert["case_id"]) if alert.get("case_id") else None
        run_id = self.store.insert("playbook_runs", {
            "playbook_id": pb.id, "playbook": pb.name, "alert_id": alert.get("id"),
            "case_id": alert.get("case_id"), "status": "running", "steps": [], "started_at": to_iso(utc_now())})
        ctx: Dict[str, Any] = {
            "alert": alert, "case": case or {}, "entities": alert.get("entities", {}),
            "enrichment": alert.get("enrichment", {}), "event": trigger_event or {},
            "playbook": {"id": pb.id, "name": pb.name}, "run_id": run_id,
        }
        results = []
        status = "completed"
        skip = False
        for i, step in enumerate(pb.steps):
            action = step["action"]
            if skip:
                skip = False
                results.append({"step": i + 1, "id": step.get("id", action), "action": action,
                                "status": "skipped", "output": "skipped by previous condition"})
                continue
            try:
                st, output = ACTIONS[action](self, step, ctx)
            except Exception as exc:  # one broken step must not crash ingestion
                log.exception("playbook %s step %s failed", pb.id, i)
                st, output = "failed", f"{type(exc).__name__}: {exc}"
            results.append({"step": i + 1, "id": step.get("id", action), "action": action,
                            "status": st, "output": output})
            if case:
                ctx["case"] = self.store.get("cases", case["id"]) or case
            if st == "failed":
                status = "failed"
                break
            if st == "stop":
                status = "stopped"
                break
            if st == "skip_next":
                skip = True
                results[-1]["status"] = "skipped"
            if st == "pending_approval":
                status = "awaiting_approval"
        self.store.update("playbook_runs", run_id, {"steps": results, "status": status,
                                                    "finished_at": to_iso(utc_now())})
        return run_id

    # ---------------------------------------------------- containment control
    def approve(self, containment_id: int, analyst: str = "analyst") -> Dict[str, Any]:
        row = self.store.get("containment", containment_id)
        if not row or row["status"] != "pending_approval":
            raise ValueError("containment action is not awaiting approval")
        self.store.update("containment", containment_id, {"status": "active"})
        if row.get("case_id"):
            self.cases.add_note(row["case_id"], analyst,
                                f"Approved containment #{containment_id}: {row['action']} {row['target']}", kind="system")
        return self.store.get("containment", containment_id)

    def revert(self, containment_id: int, analyst: str = "analyst") -> Dict[str, Any]:
        row = self.store.get("containment", containment_id)
        if not row or row["status"] not in ("active", "pending_approval"):
            raise ValueError("containment action is not active")
        self.store.update("containment", containment_id, {"status": "reverted", "reverted_at": to_iso(utc_now())})
        if row.get("case_id"):
            self.cases.add_note(row["case_id"], analyst,
                                f"Reverted containment #{containment_id}: {row['action']} {row['target']}", kind="system")
        return self.store.get("containment", containment_id)
