"""Live-ingest agents: shipper (tail -F) and responder (SOAR enforcement)."""

import json
import os
import subprocess
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from nightwatch.agent import ApiError
from nightwatch.agent.responder import CrowdSecBackend, DryRunBackend, Responder
from nightwatch.agent.shipper import FileFollower, Shipper
from nightwatch.api.app import create_app
from nightwatch.schema import to_iso

AUTH_FAIL = ("2026-12-10T17:40:0{i}.123456+01:00 homeserver sshd[4242]: "
             "Failed password for invalid user ghost from 198.51.100.7 port 5022{i} ssh2\n")


# ----------------------------------------------------------------- shipper
class Recorder:
    def __init__(self, fail=False):
        self.batches = []
        self.fail = fail

    def __call__(self, lines, hint, host):
        if self.fail:
            raise ApiError("down")
        self.batches.append((list(lines), hint, host))

    @property
    def lines(self):
        return [ln for b in self.batches for ln in b[0]]


def test_follower_starts_at_end_and_reads_only_complete_lines(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("old line 1\nold line 2\n")
    rec = Recorder()
    sh = Shipper([FileFollower(str(log), hint="syslog", host="srv")], rec)
    assert sh.run_once() == 0  # history is not back-filled
    with log.open("a") as fh:
        fh.write("new 1\nnew 2\nhalf-writt")
    assert sh.run_once() == 2 and rec.lines == ["new 1", "new 2"]
    assert rec.batches[0][1:] == ("syslog", "srv")
    with log.open("a") as fh:
        fh.write("en line\n")
    sh.run_once()
    assert rec.lines[-1] == "half-written line"


def test_follower_handles_rotation_and_truncation(tmp_path):
    log = tmp_path / "ufw.log"
    log.write_text("")
    rec = Recorder()
    sh = Shipper([FileFollower(str(log))], rec)
    sh.run_once()
    with log.open("a") as fh:
        fh.write("a\nb\n")
    sh.run_once()
    os.rename(log, tmp_path / "ufw.log.1")  # logrotate: new inode
    log.write_text("c-longer-line\n")
    sh.run_once()
    log.write_text("")  # copytruncate (detected because the file shrank)
    with log.open("a") as fh:
        fh.write("d\n")
    sh.run_once()
    assert rec.lines == ["a", "b", "c-longer-line", "d"]


def test_offset_only_committed_after_successful_send(tmp_path):
    log = tmp_path / "eve.json"
    state = tmp_path / "state.json"
    log.write_text("")
    Shipper([FileFollower(str(log))], Recorder(), state_file=str(state)).run_once()
    with log.open("a") as fh:
        fh.write('{"event_type":"alert"}\n')
    failing = Shipper([FileFollower(str(log))], Recorder(fail=True), state_file=str(state))
    with pytest.raises(ApiError):
        failing.run_once()
    # a fresh process resumes from the persisted offset and nothing is lost
    rec = Recorder()
    Shipper([FileFollower(str(log))], rec, state_file=str(state)).run_once()
    assert rec.lines == ['{"event_type":"alert"}']
    assert json.loads(state.read_text())[str(log)]["offset"] == log.stat().st_size


def test_filters_drop_noise_at_the_edge(tmp_path):
    log = tmp_path / "eve.json"
    log.write_text("")
    rec = Recorder()
    sh = Shipper([FileFollower(str(log), exclude='"event_type":"stats"')], rec)
    sh.run_once()
    with log.open("a") as fh:
        fh.write('{"event_type":"stats"}\n{"event_type":"alert"}\n')
    sh.run_once()
    assert rec.lines == ['{"event_type":"alert"}']


def test_shipper_to_api_end_to_end(pipeline, tmp_path):
    """Lines appended to a real file end up as events and a brute-force alert."""
    client = TestClient(create_app(pipeline))
    log = tmp_path / "auth.log"
    log.write_text("")

    def send(lines, hint, host):
        r = client.post("/api/ingest", json={"lines": lines, "hint": hint, "host": host})
        assert r.status_code == 200

    sh = Shipper([FileFollower(str(log), hint="syslog")], send)
    sh.run_once()
    with log.open("a") as fh:
        for i in range(10, 22):
            fh.write(AUTH_FAIL.format(i=i).replace(":0" + str(i), ":" + str(i)))
    assert sh.run_once() == 12
    events = client.get("/api/events", params={"q": "host.name:homeserver"}).json()
    assert events["total"] == 12
    rules = {a["rule_id"] for a in client.get("/api/alerts").json()["alerts"]}
    assert "ssh_bruteforce" in rules


# ------------------------------------------------------------- ingest auth
def test_ingest_token_required_when_configured(pipeline, monkeypatch):
    monkeypatch.setenv("NIGHTWATCH_INGEST_TOKEN", "s3cret-token")
    client = TestClient(create_app(pipeline))
    body = {"lines": [AUTH_FAIL.format(i=1)], "hint": "syslog"}
    assert client.post("/api/ingest", json=body).status_code == 401
    assert client.post("/api/ingest", json=body, headers={"Authorization": "Bearer wrong"}).status_code == 401
    ok = client.post("/api/ingest", json=body, headers={"Authorization": "Bearer s3cret-token"})
    assert ok.status_code == 200 and ok.json()["events"] == 1
    assert client.post("/api/containment/1/enforcement", json={"state": "enforced"}).status_code == 401


def test_suricata_host_fallback():
    from nightwatch.parsers import parse_line
    line = '{"timestamp":"2026-12-10T17:00:00.000000+0100","event_type":"alert","src_ip":"198.51.100.9",' \
           '"dest_ip":"192.168.1.10","alert":{"signature":"ET SCAN x","signature_id":1,"severity":2}}'
    assert parse_line(line, hint="suricata", host="homeserver")["host.name"] == "homeserver"


# --------------------------------------------------------------- responder
class FakeApi:
    """The urllib ApiClient interface on top of FastAPI's TestClient."""

    def __init__(self, client):
        self.client = client

    def get(self, path):
        return self.client.get(path).json()

    def post(self, path, body):
        r = self.client.post(path, json=body)
        assert r.status_code == 200, r.text
        return r.json()


def _containment(pipeline, target, minutes=60, status="active"):
    now = datetime.now(timezone.utc)
    return pipeline.store.insert("containment", {
        "action": "block_ip", "target": target, "status": status, "reason": "test",
        "created_at": to_iso(now), "expires_at": to_iso(now + timedelta(minutes=minutes))})


def test_responder_enforces_and_respects_guardrails(pipeline):
    api = FakeApi(TestClient(create_app(pipeline)))
    backend = DryRunBackend()
    ext = _containment(pipeline, "198.51.100.7")
    lan = _containment(pipeline, "192.168.1.20")      # admin Mac on the LAN
    ts = _containment(pipeline, "100.64.0.10")        # Tailscale (CGNAT range)
    allow = _containment(pipeline, "203.0.113.50")
    r = Responder(api, backend, allowlist=["203.0.113.48/30"])
    counts = r.run_once()
    assert counts["enforced"] == 1 and counts["refused"] == 3
    assert backend.calls[0][:2] == ("block", "198.51.100.7") and 3500 < backend.calls[0][2] <= 3600
    rows = {c["id"]: c for c in api.get("/api/containment")["actions"]}
    assert rows[ext]["enforcement"] == "enforced"
    assert all(rows[i]["enforcement"] == "refused" for i in (lan, ts, allow))
    assert "allow-listed" in rows[allow]["enforcement_detail"]
    # idempotent: a second cycle does nothing
    assert not any(r.run_once().values()) and len(backend.calls) == 1
    # analyst reverts in the UI -> responder lifts the block
    pipeline.soar.revert(ext)
    assert r.run_once()["removed"] == 1 and backend.calls[-1] == ("unblock", "198.51.100.7")


def test_responder_rate_limit(pipeline):
    api = FakeApi(TestClient(create_app(pipeline)))
    for i in range(1, 5):
        _containment(pipeline, f"198.51.100.{i}")
    counts = Responder(api, DryRunBackend(), max_active=2).run_once()
    assert counts == {"enforced": 2, "refused": 2, "failed": 0, "removed": 0, "expired": 0}


def test_crowdsec_backend_commands_and_failure(pipeline):
    calls = []

    def runner(cmd):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    cs = CrowdSecBackend(runner=runner)
    cs.block("198.51.100.7", 3600, "nightwatch #1")
    cs.unblock("198.51.100.7")
    assert calls[0] == ["cscli", "decisions", "add", "--ip", "198.51.100.7", "--duration", "3600s",
                        "--type", "ban", "--reason", "nightwatch #1"]
    assert calls[1][:4] == ["cscli", "decisions", "delete", "--ip"]

    api = FakeApi(TestClient(create_app(pipeline)))
    cid = _containment(pipeline, "198.51.100.8")
    broken = CrowdSecBackend(runner=lambda cmd: subprocess.CompletedProcess(cmd, 1, "", "lapi down"))
    assert Responder(api, broken).run_once()["failed"] == 1
    row = next(c for c in api.get("/api/containment")["actions"] if c["id"] == cid)
    assert row["enforcement"] == "failed" and "lapi down" in row["enforcement_detail"]
