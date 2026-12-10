"""REST + WebSocket API (FastAPI).

The React dashboard is a pure client of this API, so everything the UI can do
is also scriptable (``curl``, Python, other tools).  Interactive API docs are
generated automatically at ``/docs``.
"""

import asyncio
import hmac
import json
import logging
import os
import threading
import time
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from fastapi import (Depends, FastAPI, File, Form, Header, HTTPException, Query, UploadFile, WebSocket,
                     WebSocketDisconnect)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .. import __version__
from ..detection import mitre
from ..generator import generate, scenario_catalog
from ..parsers import PARSERS, parse_line
from ..phishing.analyzer import analyze_email
from ..pipeline import Pipeline
from ..query import QueryError, compile_query
from ..report import build_report
from ..schema import FIELD_DOCS, parse_iso, to_iso, utc_now

log = logging.getLogger(__name__)
ROOT = Path(__file__).resolve().parent.parent.parent
STATIC = Path(__file__).resolve().parent / "static"


def default_path(env: str, name: str) -> str:
    if os.environ.get(env):
        return os.environ[env]
    candidate = ROOT / name
    return str(candidate if candidate.exists() or name.endswith(".db") else Path.cwd() / name)


# ------------------------------------------------------------------ schemas
class SimulateRequest(BaseModel):
    minutes: int = Field(240, ge=10, le=24 * 60)
    scenarios: Optional[List[str]] = None
    seed: Optional[int] = None
    noise_level: float = Field(1.0, ge=0, le=5)
    reset: bool = False


class LiveRequest(BaseModel):
    scenarios: Optional[List[str]] = None
    minutes: int = Field(60, ge=5, le=240)
    speed: float = Field(30.0, ge=1, le=600)
    noise_level: float = Field(1.0, ge=0, le=5)


class IngestRequest(BaseModel):
    lines: List[str] = Field(..., max_length=5000)
    hint: Optional[str] = None
    host: Optional[str] = None


class EnforcementReport(BaseModel):
    state: str = Field(..., pattern="^(enforced|failed|refused|removed)$")
    detail: str = Field("", max_length=2000)
    enforcer: str = Field("agent", max_length=100)


class AlertPatch(BaseModel):
    status: str


class CasePatch(BaseModel):
    status: Optional[str] = None
    assignee: Optional[str] = None
    level: Optional[str] = None
    resolution: Optional[str] = None
    author: str = "analyst"


class NoteRequest(BaseModel):
    body: str = Field(..., min_length=1, max_length=10000)
    author: str = "analyst"


class ToggleRequest(BaseModel):
    enabled: bool


class RuleTestRequest(BaseModel):
    yaml: str = Field(..., min_length=10, max_length=50000)


class EnrichRequest(BaseModel):
    value: str = Field(..., min_length=3, max_length=2048)
    refresh: bool = False


# ------------------------------------------------------------ machine auth
def require_agent_token(authorization: Optional[str] = Header(None)) -> None:
    """Protect the machine-to-machine endpoints (log shippers, responders).

    When ``NIGHTWATCH_INGEST_TOKEN`` is set, callers must send
    ``Authorization: Bearer <token>``.  Without the variable the endpoints stay
    open, which keeps local development and the demo simple.
    """
    expected = os.environ.get("NIGHTWATCH_INGEST_TOKEN", "")
    if not expected:
        return
    scheme, _, supplied = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not hmac.compare_digest(supplied.strip().encode(), expected.encode()):
        raise HTTPException(401, "missing or invalid agent token", headers={"WWW-Authenticate": "Bearer"})


# --------------------------------------------------------------- live feed
class Hub:
    """Fan-out of pipeline events to connected WebSocket clients."""

    def __init__(self) -> None:
        self.clients: Set[WebSocket] = set()
        self.loop: Optional[asyncio.AbstractEventLoop] = None

    async def broadcast(self, message: Dict[str, Any]) -> None:
        dead = []
        data = json.dumps(message, default=str)
        for ws in list(self.clients):
            try:
                await ws.send_text(data)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.discard(ws)

    def publish(self, kind: str, payload: Dict[str, Any]) -> None:
        if self.loop is None or not self.clients:
            return
        asyncio.run_coroutine_threadsafe(self.broadcast({"type": kind, "data": payload}), self.loop)


class LiveReplay:
    """Streams a generated scenario into the pipeline in (accelerated) real time."""

    def __init__(self, pipeline: Pipeline, hub: Hub):
        self.pipeline = pipeline
        self.hub = hub
        self.thread: Optional[threading.Thread] = None
        self.stop_flag = threading.Event()
        self.status: Dict[str, Any] = {"running": False}

    def start(self, req: LiveRequest) -> Dict[str, Any]:
        if self.thread and self.thread.is_alive():
            raise HTTPException(409, "a live replay is already running")
        now = utc_now()
        raw = generate(minutes=req.minutes, scenarios=req.scenarios, noise_level=req.noise_level,
                       end=now + timedelta(minutes=req.minutes))
        events = []
        for r in raw:
            e = parse_line(r.line, hint=r.hint)
            if e:
                # compress the timeline: an hour of attack plays in two minutes at speed 30
                offset = (parse_iso(e["@timestamp"]) - now).total_seconds() / req.speed
                e["@timestamp"] = to_iso(now + timedelta(seconds=offset))
                events.append(e)
        events.sort(key=lambda e: e["@timestamp"])
        self.stop_flag.clear()
        self.status = {"running": True, "total": len(events), "ingested": 0, "speed": req.speed,
                       "scenarios": req.scenarios or "all", "started": to_iso(now),
                       "duration_seconds": round(req.minutes * 60 / req.speed)}
        self.thread = threading.Thread(target=self._run, args=(events,), daemon=True)
        self.thread.start()
        return self.status

    def _run(self, events: List[Dict[str, Any]]) -> None:
        i = 0
        while i < len(events) and not self.stop_flag.is_set():
            now_iso = to_iso(utc_now())
            batch = []
            while i < len(events) and events[i]["@timestamp"] <= now_iso:
                batch.append(events[i])
                i += 1
            if batch:
                self.pipeline.ingest_events(batch)
                self.status["ingested"] = i
                self.hub.publish("live", dict(self.status))
            time.sleep(0.5)
        self.status["running"] = False
        self.hub.publish("live", dict(self.status))

    def stop(self) -> Dict[str, Any]:
        self.stop_flag.set()
        return self.status


# ---------------------------------------------------------------------- app
def create_app(pipeline: Optional[Pipeline] = None) -> FastAPI:
    hub = Hub()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        hub.loop = asyncio.get_running_loop()  # lets worker threads publish to WebSockets
        yield

    app = FastAPI(title="Nightwatch SIEM", version=__version__, lifespan=lifespan,
                  description="Open-source SIEM + SOAR: detection engine, correlation, cases and playbooks.")
    app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
                       allow_methods=["*"], allow_headers=["*"])
    pipe = pipeline or Pipeline(db_path=default_path("NIGHTWATCH_DB", "data/nightwatch.db"),
                                rules_dir=default_path("NIGHTWATCH_RULES", "rules"),
                                playbooks_dir=default_path("NIGHTWATCH_PLAYBOOKS", "playbooks"),
                                assets_path=os.environ.get("NIGHTWATCH_ASSETS") or None)
    live = LiveReplay(pipe, hub)
    pipe.subscribe(hub.publish)
    app.state.pipeline = pipe
    store = pipe.store

    # ---------------------------------------------------------------- meta
    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__, "rules": len(pipe.engine.rules),
                "playbooks": len(pipe.soar.playbooks), "events": store.scalar("SELECT COUNT(*) FROM events")}

    @app.get("/api/stats")
    def stats():
        events = int(store.scalar("SELECT COUNT(*) FROM events") or 0)
        span = store.query("SELECT MIN(ts) AS a, MAX(ts) AS b FROM events")[0]
        alert_levels = {r["level"]: r["n"] for r in store.query(
            "SELECT level, COUNT(*) AS n FROM alerts GROUP BY level")}
        case_status = {r["status"]: r["n"] for r in store.query(
            "SELECT status, COUNT(*) AS n FROM cases GROUP BY status")}
        sources = {r["source"]: r["n"] for r in store.query(
            "SELECT source, COUNT(*) AS n FROM events GROUP BY source ORDER BY n DESC")}
        top_rules = [dict(r) for r in store.query(
            "SELECT rule_id, rule_title, level, COUNT(*) AS alerts, SUM(count) AS detections FROM alerts "
            "GROUP BY rule_id ORDER BY detections DESC LIMIT 8")]
        top_ips = [dict(r) for r in store.query(
            "SELECT json_extract(entities, '$.\"source.ip\"') AS ip, COUNT(*) AS alerts, MAX(score) AS max_score "
            "FROM alerts WHERE ip IS NOT NULL GROUP BY ip ORDER BY alerts DESC LIMIT 8")]

        # timeline: events + alerts in 30 buckets across the data range
        timeline = []
        if span["a"] and span["b"]:
            a, b = parse_iso(span["a"]), parse_iso(span["b"])
            total = max(60.0, (b - a).total_seconds())
            size = total / 30
            ev_rows = store.query(
                "SELECT CAST((julianday(ts) - julianday(?)) * 86400 / ? AS INTEGER) AS bucket, COUNT(*) AS n "
                "FROM events GROUP BY bucket", (span["a"], size))
            al_rows = store.query(
                "SELECT CAST((julianday(first_seen) - julianday(?)) * 86400 / ? AS INTEGER) AS bucket, level, "
                "COUNT(*) AS n FROM alerts GROUP BY bucket, level", (span["a"], size))
            buckets = [{"t": to_iso(a + timedelta(seconds=i * size)), "events": 0, "low": 0, "medium": 0,
                        "high": 0, "critical": 0} for i in range(31)]
            for r in ev_rows:
                if r["bucket"] is not None and 0 <= r["bucket"] <= 30:
                    buckets[r["bucket"]]["events"] = r["n"]
            for r in al_rows:
                if r["bucket"] is not None and 0 <= r["bucket"] <= 30 and r["level"] in buckets[0]:
                    buckets[r["bucket"]][r["level"]] += r["n"]
            timeline = buckets

        open_cases = sum(n for s, n in case_status.items() if s not in ("resolved", "false_positive"))
        coverage = mitre.coverage_stats(pipe.engine.summaries())
        return {
            "events": events, "first_event": span["a"], "last_event": span["b"],
            "alerts": int(store.scalar("SELECT COUNT(*) FROM alerts") or 0),
            "alerts_by_level": alert_levels, "detections": int(store.scalar("SELECT COALESCE(SUM(count),0) FROM alerts") or 0),
            "cases_by_status": case_status, "open_cases": open_cases,
            "critical_open_cases": int(store.scalar(
                "SELECT COUNT(*) FROM cases WHERE level='critical' AND status NOT IN ('resolved','false_positive')") or 0),
            "events_by_source": sources, "top_rules": top_rules, "top_source_ips": top_ips,
            "timeline": timeline, "coverage": coverage,
            "containment_active": int(store.scalar("SELECT COUNT(*) FROM containment WHERE status='active'") or 0),
            "containment_pending": int(store.scalar(
                "SELECT COUNT(*) FROM containment WHERE status='pending_approval'") or 0),
            "noise_reduction": round(100 * (1 - (int(store.scalar("SELECT COUNT(*) FROM cases") or 0) /
                                                 max(1, int(store.scalar("SELECT COALESCE(SUM(count),0) FROM alerts") or 0)))), 1),
        }

    @app.get("/api/fields")
    def fields():
        return FIELD_DOCS

    # -------------------------------------------------------------- events
    @app.get("/api/events")
    def events(q: str = "", start: Optional[str] = None, end: Optional[str] = None,
               limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0), order: str = "desc"):
        try:
            where, params = compile_query(q)
        except QueryError as exc:
            raise HTTPException(400, f"query error: {exc}")
        t0 = time.perf_counter()
        rows, total = store.search_events(where, params, limit=limit, offset=offset, start=start, end=end,
                                          order=order)
        return {"total": total, "events": rows, "took_ms": round((time.perf_counter() - t0) * 1000, 1)}

    @app.get("/api/events/{event_id}")
    def event(event_id: int):
        rows = store.get_events([event_id])
        if not rows:
            raise HTTPException(404, "event not found")
        return rows[0]

    @app.post("/api/ingest", dependencies=[Depends(require_agent_token)])
    def ingest_json(req: IngestRequest):
        if req.hint and req.hint not in PARSERS:
            raise HTTPException(400, f"unknown parser '{req.hint}'")
        return pipe.ingest_lines(req.lines, hint=req.hint, host=req.host)

    @app.post("/api/ingest/file")
    async def ingest_file(file: UploadFile = File(...), hint: Optional[str] = Form(None),
                          host: Optional[str] = Form(None)):
        if hint and hint not in PARSERS:
            raise HTTPException(400, f"unknown parser '{hint}'")
        raw = await file.read()
        if len(raw) > 50 * 1024 * 1024:
            raise HTTPException(413, "file too large (max 50 MB)")
        lines = raw.decode("utf-8", errors="replace").splitlines()
        return await asyncio.to_thread(pipe.ingest_lines, lines, hint, host=host)

    # -------------------------------------------------------------- alerts
    @app.get("/api/alerts")
    def alerts(status: Optional[str] = None, level: Optional[str] = None, rule_id: Optional[str] = None,
               case_id: Optional[int] = None, q: Optional[str] = None,
               limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
        rows, total = pipe.alerts.list(status=status, level=level, rule_id=rule_id, case_id=case_id, q=q,
                                       limit=limit, offset=offset)
        return {"total": total, "alerts": rows}

    @app.get("/api/alerts/{alert_id}")
    def alert(alert_id: int):
        a = pipe.alerts.get(alert_id)
        if not a:
            raise HTTPException(404, "alert not found")
        a["events"] = store.get_events(a["event_ids"][-200:])
        rule = pipe.engine.get(a["rule_id"])
        a["rule"] = rule.summary() if rule else None
        return a

    @app.patch("/api/alerts/{alert_id}")
    def patch_alert(alert_id: int, req: AlertPatch):
        try:
            pipe.alerts.set_status(alert_id, req.status)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        return pipe.alerts.get(alert_id)

    # --------------------------------------------------------------- cases
    @app.get("/api/cases")
    def cases(status: Optional[str] = None, open_only: bool = False,
              limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
        rows, total = pipe.cases.list(status=status, open_only=open_only, limit=limit, offset=offset)
        return {"total": total, "cases": rows}

    @app.get("/api/cases/{case_id}")
    def case(case_id: int):
        c = pipe.cases.detail(case_id)
        if not c:
            raise HTTPException(404, "case not found")
        return c

    @app.patch("/api/cases/{case_id}")
    def patch_case(case_id: int, req: CasePatch):
        try:
            return pipe.cases.update(case_id, author=req.author, status=req.status, assignee=req.assignee,
                                     level=req.level, resolution=req.resolution)
        except KeyError:
            raise HTTPException(404, "case not found")
        except ValueError as exc:
            raise HTTPException(400, str(exc))

    @app.post("/api/cases/{case_id}/notes")
    def add_note(case_id: int, req: NoteRequest):
        if not store.get("cases", case_id):
            raise HTTPException(404, "case not found")
        nid = pipe.cases.add_note(case_id, req.author, req.body)
        return {"id": nid}

    @app.get("/api/cases/{case_id}/report", response_class=PlainTextResponse)
    def report(case_id: int):
        c = pipe.cases.detail(case_id)
        if not c:
            raise HTTPException(404, "case not found")
        return PlainTextResponse(build_report(c), media_type="text/markdown; charset=utf-8")

    # --------------------------------------------------------------- rules
    @app.get("/api/rules")
    def rules():
        counts = {r["rule_id"]: dict(r) for r in store.query(
            "SELECT rule_id, COUNT(*) AS alerts, SUM(count) AS detections, MAX(last_seen) AS last_alert "
            "FROM alerts GROUP BY rule_id")}
        out = []
        for r in pipe.engine.summaries():
            c = counts.get(r["id"], {})
            r.update({"alerts": c.get("alerts", 0), "detections": c.get("detections", 0) or 0,
                      "last_alert": c.get("last_alert")})
            out.append(r)
        return {"rules": out, "coverage": mitre.coverage_stats(out)}

    @app.get("/api/rules/{rule_id}")
    def rule(rule_id: str):
        r = pipe.engine.get(rule_id)
        if not r:
            raise HTTPException(404, "rule not found")
        import yaml
        d = r.summary()
        d["yaml"] = yaml.safe_dump(r.raw, sort_keys=False, allow_unicode=True)
        d["suppressed"] = rule_id in pipe.engine.suppressed
        return d

    @app.post("/api/rules/{rule_id}/toggle")
    def toggle(rule_id: str, req: ToggleRequest):
        try:
            pipe.set_rule_enabled(rule_id, req.enabled)
        except KeyError:
            raise HTTPException(404, "rule not found")
        return {"id": rule_id, "enabled": req.enabled}

    @app.post("/api/rules/test")
    def test_rule(req: RuleTestRequest):
        return pipe.test_rule(req.yaml)

    @app.post("/api/rules/reload")
    def reload_rules():
        try:
            return pipe.reload()
        except Exception as exc:
            raise HTTPException(400, f"reload failed: {exc}")

    @app.get("/api/mitre")
    def mitre_matrix():
        counts: Dict[str, int] = {}
        for r in store.query("SELECT techniques, count FROM alerts"):
            for t in json.loads(r["techniques"]):
                counts[t] = counts.get(t, 0) + 1
        rules_ = pipe.engine.summaries()
        return {"tactics": mitre.matrix(rules_, counts), "coverage": mitre.coverage_stats(rules_)}

    # ---------------------------------------------------------------- soar
    @app.get("/api/playbooks")
    def playbooks():
        runs = {r["playbook_id"]: dict(r) for r in store.query(
            "SELECT playbook_id, COUNT(*) AS runs, MAX(started_at) AS last_run FROM playbook_runs GROUP BY playbook_id")}
        return {"playbooks": [{**p.summary(), **{k: v for k, v in runs.get(p.id, {}).items() if k != "playbook_id"}}
                              for p in pipe.soar.playbooks]}

    @app.get("/api/playbook-runs")
    def playbook_runs(case_id: Optional[int] = None, limit: int = Query(100, ge=1, le=500)):
        if case_id is not None:
            rows = store.rows("playbook_runs", "SELECT * FROM playbook_runs WHERE case_id=? ORDER BY id DESC LIMIT ?",
                              (case_id, limit))
        else:
            rows = store.rows("playbook_runs", "SELECT * FROM playbook_runs ORDER BY id DESC LIMIT ?", (limit,))
        return {"runs": rows}

    @app.get("/api/containment")
    def containment(status: Optional[str] = None):
        if status:
            rows = store.rows("containment", "SELECT * FROM containment WHERE status=? ORDER BY id DESC", (status,))
        else:
            rows = store.rows("containment", "SELECT * FROM containment ORDER BY id DESC")
        return {"actions": rows}

    @app.post("/api/containment/{cid}/enforcement", dependencies=[Depends(require_agent_token)])
    def report_enforcement(cid: int, req: EnforcementReport):
        """Called by a responder agent after it applied (or refused) a containment action."""
        row = store.get("containment", cid)
        if not row:
            raise HTTPException(404, "containment action not found")
        store.update("containment", cid, {"enforcement": req.state, "enforcement_detail": req.detail,
                                          "enforced_at": to_iso(utc_now())})
        if row.get("case_id"):
            pipe.cases.add_note(row["case_id"], req.enforcer,
                                f"Containment #{cid} ({row['action']} {row['target']}): {req.state}"
                                + (f" - {req.detail}" if req.detail else ""), kind="system")
        return store.get("containment", cid)

    @app.post("/api/containment/{cid}/approve")
    def approve(cid: int):
        try:
            return pipe.soar.approve(cid)
        except ValueError as exc:
            raise HTTPException(400, str(exc))

    @app.post("/api/containment/{cid}/revert")
    def revert(cid: int):
        try:
            return pipe.soar.revert(cid)
        except ValueError as exc:
            raise HTTPException(400, str(exc))

    @app.get("/api/notifications")
    def notifications(limit: int = Query(50, ge=1, le=500)):
        return {"notifications": [dict(r) for r in store.query(
            "SELECT * FROM notifications ORDER BY id DESC LIMIT ?", (limit,))]}

    # ---------------------------------------------------------- simulation
    @app.get("/api/scenarios")
    def scenarios():
        return {"scenarios": scenario_catalog(), "live": live.status}

    @app.post("/api/simulate")
    def simulate(req: SimulateRequest):
        if req.reset:
            store.reset()
            pipe.engine.correlator.reset()
        try:
            return pipe.simulate(minutes=req.minutes, scenarios=req.scenarios, seed=req.seed,
                                 noise_level=req.noise_level)
        except ValueError as exc:
            raise HTTPException(400, str(exc))

    @app.post("/api/live/start")
    def live_start(req: LiveRequest):
        try:
            return live.start(req)
        except ValueError as exc:
            raise HTTPException(400, str(exc))

    @app.post("/api/live/stop")
    def live_stop():
        return live.stop()

    @app.post("/api/reset")
    def reset():
        live.stop()
        store.reset()
        pipe.engine.correlator.reset()
        return {"status": "reset"}

    # ---------------------------------------------------------- enrichment
    @app.post("/api/enrich")
    def enrich(req: EnrichRequest):
        return pipe.enricher.lookup(req.value.strip(), use_cache=not req.refresh)

    @app.get("/api/assets")
    def assets():
        return {"assets": pipe.enricher.assets}

    @app.post("/api/phishing/analyze")
    async def phishing(file: UploadFile = File(...), create_case: bool = Form(False)):
        raw = await file.read()
        if len(raw) > 15 * 1024 * 1024:
            raise HTTPException(413, "e-mail too large (max 15 MB)")
        result = await asyncio.to_thread(analyze_email, raw, pipe.enricher)
        if create_case and result["verdict"] != "likely_benign":
            result["case_id"] = _phishing_case(pipe, result)
        return result

    # ----------------------------------------------------------- websocket
    @app.websocket("/ws")
    async def ws(socket: WebSocket):
        await socket.accept()
        hub.clients.add(socket)
        try:
            await socket.send_text(json.dumps({"type": "hello", "data": {"version": __version__}}))
            while True:
                await socket.receive_text()  # keep-alive / ignore client messages
        except WebSocketDisconnect:
            pass
        finally:
            hub.clients.discard(socket)

    # ------------------------------------------------------------ frontend
    if STATIC.exists():
        app.mount("/assets", StaticFiles(directory=STATIC / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str):
            target = STATIC / path
            if path and target.is_file() and STATIC in target.resolve().parents:
                return FileResponse(target)
            return FileResponse(STATIC / "index.html")
    else:
        @app.get("/", include_in_schema=False)
        def no_ui():
            return JSONResponse({"message": "Nightwatch API is running. The web UI is not built yet - "
                                            "run `npm run build` in web/ (see README). API docs: /docs"})

    return app


def _phishing_case(pipe: Pipeline, result: Dict[str, Any]) -> int:
    """Turn a phishing verdict into an alert + case so it enters the normal workflow."""
    level = "high" if result["verdict"] == "phishing" else "medium"
    h = result["headers"]
    now = to_iso(utc_now())
    alert = {
        "rule_id": "phishing_report", "rule_title": f"Reported phishing: {h['subject'][:80]}",
        "kind": "detection", "level": level, "score": result["score"], "status": "new",
        "first_seen": h.get("date") and to_iso(parse_iso(h["date"])) or now, "last_seen": now, "count": 1,
        "dedup_key": f"phishing|{h['message_id']}", "entities": {"user.name": h["from"]},
        "techniques": ["T1566.001" if result["attachments"] else "T1566.002"], "tactics": ["initial-access"],
        "event_ids": [], "details": {"findings": result["findings"][:10], "from": h["from"]},
        "enrichment": {"iocs": result["iocs"], "assets": [], "risk": {"score": result["score"]}},
        "created_at": now,
    }
    alert_id = pipe.store.insert("alerts", alert)
    alert["id"] = alert_id
    alert["case_id"] = None
    case_id, _ = pipe.cases.attach(alert)
    pipe.cases.add_note(case_id, "phishing-analyzer",
                        f"Verdict {result['verdict']} ({result['score']}/100). Top findings: " +
                        "; ".join(f["title"] for f in result["findings"][:5]))
    return case_id
