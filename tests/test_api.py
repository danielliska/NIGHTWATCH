import pytest
from fastapi.testclient import TestClient

from nightwatch.api.app import create_app

from .conftest import ROOT


@pytest.fixture
def client(pipeline):
    return TestClient(create_app(pipeline))


def test_simulate_and_browse(client):
    r = client.post("/api/simulate", json={"minutes": 120, "scenarios": ["night_owl"], "seed": 3, "reset": True})
    assert r.status_code == 200 and r.json()["alerts_new"] > 5
    stats = client.get("/api/stats").json()
    assert stats["events"] > 1000 and stats["open_cases"] == 1 and len(stats["timeline"]) == 31
    case = client.get("/api/cases").json()["cases"][0]
    detail = client.get(f"/api/cases/{case['id']}").json()
    assert detail["alerts"] and detail["events"] and detail["iocs"]
    assert client.get(f"/api/cases/{case['id']}/report").text.startswith("# Incident Report")
    alert = client.get("/api/alerts?limit=1").json()["alerts"][0]
    assert client.get(f"/api/alerts/{alert['id']}").json()["events"]
    hunt = client.get("/api/events", params={"q": "event.action:ssh_login event.outcome:success"}).json()
    assert hunt["total"] >= 1


def test_validation_errors(client):
    assert client.get("/api/events", params={"q": "source.ip:"}).status_code == 400
    assert client.post("/api/simulate", json={"scenarios": ["nope"]}).status_code == 400
    assert client.patch("/api/cases/999", json={"status": "resolved"}).status_code == 404
    assert client.post("/api/ingest", json={"lines": ["x"], "hint": "nope"}).status_code == 400


def test_case_update_and_notes(client):
    client.post("/api/simulate", json={"minutes": 60, "scenarios": ["open_door"], "seed": 1, "reset": True})
    cid = client.get("/api/cases").json()["cases"][0]["id"]
    assert client.patch(f"/api/cases/{cid}", json={"status": "bogus"}).status_code == 400
    assert client.patch(f"/api/cases/{cid}", json={"status": "in_progress", "assignee": "anna"}).json()["assignee"] == "anna"
    client.post(f"/api/cases/{cid}/notes", json={"body": "looking into it"})
    assert any(n["body"] == "looking into it" for n in client.get(f"/api/cases/{cid}").json()["notes"])


def test_rules_and_mitre(client):
    rules = client.get("/api/rules").json()
    assert len(rules["rules"]) > 50 and rules["coverage"]["techniques_covered"] > 30
    assert client.post("/api/rules/web_sqli/toggle", json={"enabled": False}).json()["enabled"] is False
    matrix = client.get("/api/mitre").json()
    assert len(matrix["tactics"]) == 14


def test_phishing_upload_creates_case(client):
    with open(ROOT / "samples/phishing/01_invoice_macro.eml", "rb") as fh:
        r = client.post("/api/phishing/analyze", files={"file": ("x.eml", fh, "message/rfc822")},
                        data={"create_case": "true"})
    body = r.json()
    assert body["verdict"] == "phishing" and body["case_id"]


def test_ingest_lines(client):
    r = client.post("/api/ingest", json={"lines": [
        "Dec  6 10:15:01 web01 sshd[1]: Accepted password for root from 203.0.113.9 port 4000 ssh2"]})
    assert r.json()["events"] == 1 and r.json()["alerts_new"] == 1  # ssh_root_login


def test_websocket_hello(client):
    with client.websocket_connect("/ws") as ws:
        assert ws.receive_json()["type"] == "hello"
