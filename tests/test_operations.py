"""Running Nightwatch on a real host: retention, statistics, response safety, web hardening."""

import json
import threading
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from nightwatch.api import app as api_app
from nightwatch.api.app import create_app
from nightwatch.maintenance import GB, Maintenance, RetentionPolicy, compact
from nightwatch.query import compile_query
from nightwatch.schema import make_event, parse_iso, to_iso, utc_now
from nightwatch.storage import QueryTimeout, Store

NOW = parse_iso("2026-12-22T12:00:00Z")


def event(action, age_hours, **fields):
    source = "suricata" if action.startswith("suricata_") or action in ("network_flow", "dns_query") else "syslog"
    return make_event(NOW - timedelta(hours=age_hours), source, "network", action, "success",
                      message="raw " + action, host__name="srv", **fields)


def flow_line(sent, received, dest="185.199.110.133", ts="2026-12-22T11:00:00.000000+0000"):
    return json.dumps({"timestamp": ts, "event_type": "flow", "src_ip": "192.168.1.10", "src_port": 40000,
                       "dest_ip": dest, "dest_port": 443, "proto": "TCP", "app_proto": "tls",
                       "flow": {"bytes_toserver": sent, "bytes_toclient": received, "age": 10}})


def add_alert(store, event_ids):
    return store.insert("alerts", {
        "rule_id": "r", "rule_title": "R", "kind": "detection", "level": "high", "score": 75,
        "first_seen": to_iso(NOW), "last_seen": to_iso(NOW), "dedup_key": "k", "event_ids": event_ids,
        "created_at": to_iso(NOW)})


# ------------------------------------------------------- exfiltration + bans
def test_large_download_is_not_exfiltration(pipeline):
    # a real false positive: the server pulled 70 MB from the GitHub CDN and banned it for a week
    summary = pipeline.ingest_lines([flow_line(sent=1_029_962, received=70_256_594)], hint="suricata")
    assert summary["alerts_new"] == 0
    assert pipeline.store.scalar("SELECT COUNT(*) FROM containment") == 0


def test_large_upload_alerts_but_does_not_ban_an_unknown_destination(pipeline):
    dest = "104.16.0.10"  # e.g. the edge of the Cloudflare tunnel this server publishes its sites through
    summary = pipeline.ingest_lines([flow_line(sent=90_000_000, received=1_000_000, dest=dest)], hint="suricata")
    assert summary["alerts_new"] == 1 and summary["playbook_runs"] >= 1
    assert pipeline.store.scalar("SELECT COUNT(*) FROM notifications") >= 1
    assert pipeline.store.scalar("SELECT COUNT(*) FROM containment WHERE action='block_ip'") == 0


def test_large_upload_to_known_bad_destination_is_banned(pipeline):
    bad = "203.0.113.99"  # listed in the bundled threat intel feed
    pipeline.ingest_lines([flow_line(sent=90_000_000, received=1_000_000, dest=bad)], hint="suricata")
    rows = pipeline.store.query("SELECT target FROM containment WHERE action='block_ip' AND status='active'")
    assert [r["target"] for r in rows] == [bad]


def test_expired_ban_is_closed_and_the_address_can_be_banned_again(pipeline):
    from nightwatch.soar import _containment
    store = pipeline.store
    past = to_iso(utc_now() - timedelta(hours=1))
    old = store.insert("containment", {"action": "block_ip", "target": "203.0.113.5", "status": "active",
                                       "created_at": past, "expires_at": past})
    assert "containment #" in _containment(pipeline.soar, {}, "block_ip", "203.0.113.5", "again", "1h", False)
    assert store.scalar("SELECT COUNT(*) FROM containment") == 2
    assert Maintenance(store, RetentionPolicy()).run_once()["expired"] == 1
    assert store.get("containment", old)["status"] == "expired"
    assert store.scalar("SELECT COUNT(*) FROM containment WHERE status='active'") == 1


# ---------------------------------------------------------------- retention
def test_retention_tiers_keep_evidence_and_totals(tmp_path):
    store = Store(str(tmp_path / "r.db"))
    ids = store.insert_events([
        event("network_flow", 30), event("network_flow", 40), event("suricata_tls", 30), event("dns_query", 2),
        event("ssh_login", 30), event("ssh_login", 24 * 40)])
    add_alert(store, [ids[1]])
    m = Maintenance(store, RetentionPolicy(days=30, network_hours=24))
    assert m.run_once(NOW)["purged"] == 3
    left = {r["id"] for r in store.query("SELECT id FROM events")}
    assert left == {ids[1], ids[3], ids[4]}  # evidence, fresh telemetry, recent login
    assert store.scalar("SELECT SUM(n) FROM event_counts") == 6  # totals are history, not disk usage
    assert m.run_once(NOW)["purged"] == 0
    store.close()


def test_purge_works_in_batches(tmp_path):
    store = Store(str(tmp_path / "b.db"))
    store.insert_events([event("network_flow", 50) for _ in range(25)])
    store.refresh_evidence()
    assert store.purge_events(to_iso(NOW), "network_flow", batch=10, pause=0) == 25
    store.close()


def test_size_cap_drops_oldest_telemetry_first(tmp_path):
    store = Store(str(tmp_path / "s.db"))
    pad = "x" * 2000
    store.insert_events([event("network_flow", h, pad=pad) for h in range(2, 200)] +
                        [event("ssh_login", h, pad=pad) for h in range(2, 20)])
    limit = store.used_bytes() * 0.6
    m = Maintenance(store, RetentionPolicy(max_gb=limit / GB))
    assert m.run_once(NOW)["purged_for_size"] > 0
    assert store.used_bytes() <= limit
    assert store.scalar("SELECT COUNT(*) FROM events WHERE action='ssh_login'") == 18
    newest = to_iso(NOW - timedelta(hours=2))
    assert store.scalar("SELECT COUNT(*) FROM events WHERE action='network_flow' AND ts=?", (newest,)) == 1
    store.close()


def test_compact_keeps_ids_alerts_and_totals(tmp_path):
    path = str(tmp_path / "c.db")
    store = Store(path)
    ids = store.insert_events([event("network_flow", 100 + i) for i in range(50)] + [event("ssh_login", 100)])
    alert = add_alert(store, [ids[3]])
    store.execute("DROP TABLE event_counts")  # a database from before the rollup existed
    store.close()
    result = compact(path, RetentionPolicy(days=30, network_hours=24), now=NOW)
    assert (result["events_before"], result["events_kept"], result["alerts"]) == (51, 2, 1)
    store = Store(path)
    assert store.get_events(store.get("alerts", alert)["event_ids"])[0]["_id"] == ids[3]
    indexes = {r["name"] for r in store.query("SELECT name FROM sqlite_master WHERE type='index'")}
    assert {"ix_events_ts", "ix_events_action", "ix_events_src_ip"} <= indexes
    assert store.insert_events([event("ssh_login", 1)])[0] > ids[-1]
    store.close()
    assert (tmp_path / "c.db.old").exists()
    with pytest.raises(FileExistsError):
        compact(path, RetentionPolicy(), now=NOW)


# ------------------------------------------------------------- read isolation
def test_searches_do_not_wait_for_the_writer(tmp_path):
    store = Store(str(tmp_path / "w.db"))
    store.insert_events([event("ssh_login", 1)])
    found = []
    with store._lock:  # ingestion in progress
        t = threading.Thread(target=lambda: found.append(store.search_events("", [])[1]))
        t.start()
        t.join(timeout=5)
    assert found == [1]
    store.close()


def test_runaway_query_is_stopped(tmp_path):
    store = Store(str(tmp_path / "t.db"))
    endless = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT COUNT(*) FROM c"
    with pytest.raises(QueryTimeout):
        with store.reader(timeout=0.2) as read:
            read(endless)
    with store.reader() as read:  # the connection is usable again
        assert read("SELECT 1")[0][0] == 1
    with pytest.raises(Exception, match="readonly"):
        with store.reader() as read:
            read("DELETE FROM events")
    store.close()


@pytest.mark.parametrize("query,index", [("source.ip:203.0.113.9", "ix_events_src_ip"),
                                         ("event.action:SSH_login", "ix_events_action")])
def test_common_hunts_use_an_index(tmp_path, query, index):
    store = Store(str(tmp_path / "i.db"))
    where, params = compile_query(query)
    plan = store.query(f"EXPLAIN QUERY PLAN SELECT * FROM events WHERE {where}", params)
    assert index in plan[0]["detail"]
    store.close()


def test_stats_from_rollup_match_exact_stats(pipeline, monkeypatch):
    client = TestClient(create_app(pipeline))
    client.post("/api/simulate", json={"minutes": 240, "scenarios": ["open_door"], "seed": 2, "reset": True})
    exact = client.get("/api/stats").json()
    monkeypatch.setattr(api_app, "EXACT_STATS_LIMIT", 0)
    rollup = client.get("/api/stats").json()
    assert rollup["events"] == exact["events"] and rollup["events_by_source"] == exact["events_by_source"]
    assert sum(b["events"] for b in rollup["timeline"]) == exact["events"]


# ------------------------------------------------------------- web hardening
@pytest.fixture
def live(pipeline, monkeypatch):
    monkeypatch.setenv("NIGHTWATCH_LIVE", "1")
    monkeypatch.setenv("NIGHTWATCH_INGEST_TOKEN", "s3cret")
    monkeypatch.setenv("NIGHTWATCH_ALLOWED_HOSTS", "siem.example,localhost")
    return TestClient(create_app(pipeline), base_url="https://siem.example")


def test_live_mode_disables_simulator_and_reset(live, pipeline):
    pipeline.store.insert_events([event("ssh_login", 1)])
    for path in ("/api/simulate", "/api/live/start", "/api/live/stop", "/api/reset"):
        assert live.post(path, json={}).status_code == 403, path
    assert pipeline.store.scalar("SELECT COUNT(*) FROM events") == 1
    assert live.get("/api/health").json()["mode"] == "live"


def test_live_mode_refuses_to_start_without_a_token(pipeline, monkeypatch):
    monkeypatch.setenv("NIGHTWATCH_LIVE", "1")
    monkeypatch.delenv("NIGHTWATCH_INGEST_TOKEN", raising=False)
    with pytest.raises(RuntimeError, match="INGEST_TOKEN"):
        create_app(pipeline)


def test_file_ingest_needs_the_agent_token(live):
    files = {"file": ("x.log", b"Dec 22 10:00:00 srv sshd[1]: Accepted password for root from 203.0.113.9 port 1 ssh2")}
    assert live.post("/api/ingest/file", files=files).status_code == 401
    ok = live.post("/api/ingest/file", files=files, headers={"Authorization": "Bearer s3cret"})
    assert ok.status_code == 200 and ok.json()["events"] == 1


@pytest.mark.parametrize("origin,allowed", [
    (None, True), ("https://siem.example", True), ("https://evil.example", False), ("null", False),
    ("https://siem.example.evil.example", False)])
def test_cross_site_requests_are_refused(live, origin, allowed):
    headers = {"Origin": origin} if origin else {}
    r = live.post("/api/containment/999/revert", headers=headers)
    assert r.status_code == (400 if allowed else 403)  # 400 = reached the handler, no such action
    assert live.get("/api/health", headers=headers).status_code == 200


def test_cross_site_websocket_is_refused(live):
    from starlette.websockets import WebSocketDisconnect
    with live.websocket_connect("/ws", headers={"Host": "siem.example", "Origin": "https://siem.example"}) as ws:
        assert ws.receive_json()["type"] == "hello"
    with pytest.raises(WebSocketDisconnect):
        with live.websocket_connect("/ws", headers={"Host": "siem.example", "Origin": "https://evil.example"}) as ws:
            ws.receive_json()


def test_unknown_host_header_and_security_headers(live):
    assert live.get("/api/health", headers={"Host": "rebind.example"}).status_code == 400
    headers = live.get("/api/health").headers
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert headers["x-frame-options"] == "DENY"
