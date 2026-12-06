from nightwatch.report import build_report


def test_simulation_produces_one_case_per_attack(simulated):
    p, summary = simulated
    assert summary["parse"]["failed"] == 0
    cases, _ = p.cases.list()
    assert len(cases) == 4
    titles = " ".join(c["title"] for c in cases)
    for ip_or_host in ("203.0.113.45", "198.51.100.77", "203.0.113.200", "WS-ANNA"):
        assert ip_or_host in titles
    assert all(c["level"] == "critical" for c in cases)


def test_alert_aggregation(simulated):
    p, summary = simulated
    assert summary["detections"] > summary["alerts_new"]  # throttling folded repeats
    sqli = p.store.rows("alerts", "SELECT * FROM alerts WHERE rule_id='web_sqli'")
    assert len(sqli) == 1 and sqli[0]["count"] > 5


def test_enrichment_and_risk(simulated):
    p, _ = simulated
    a = p.store.rows("alerts", "SELECT * FROM alerts WHERE rule_id='ssh_bruteforce'")[0]
    ioc = a["enrichment"]["iocs"]["203.0.113.45"]
    assert ioc["verdict"] == "malicious"
    risk = a["enrichment"]["risk"]
    assert risk["intel_bonus"] > 0 and risk["asset_bonus"] > 0  # known-bad IP + high-value web server
    assert a["score"] == risk["score"] > 75


def test_soar_guardrails(simulated):
    p, _ = simulated
    rows = p.store.rows("containment", "SELECT * FROM containment")
    blocked = {r["target"] for r in rows if r["action"] == "block_ip"}
    assert "203.0.113.45" in blocked
    assert not any(t.startswith("10.") for t in blocked), "internal addresses must never be blocked"
    admin = [r for r in rows if r["action"] == "disable_account" and r["target"] == "administrator"]
    assert admin and admin[0]["status"] == "pending_approval"
    # analyst approves -> active, reverts -> reverted
    p.soar.approve(admin[0]["id"])
    assert p.store.get("containment", admin[0]["id"])["status"] == "active"
    p.soar.revert(admin[0]["id"])
    assert p.store.get("containment", admin[0]["id"])["status"] == "reverted"


def test_case_workflow_and_report(simulated):
    p, _ = simulated
    case = p.cases.list()[0][0]
    p.cases.update(case["id"], status="in_progress", assignee="me")
    p.cases.add_note(case["id"], "me", "Confirmed malicious <script>alert(1)</script>")
    detail = p.cases.detail(case["id"])
    report = build_report(detail)
    assert f"Case #{detail['id']}" in report
    assert "## Attack timeline" in report and "## Recommendations" in report
    assert "<script>" not in report  # log / analyst text is escaped
    p.cases.update(case["id"], status="resolved", resolution="contained")
    assert all(a["status"] == "closed" for a in p.cases.detail(case["id"])["alerts"])


def test_rule_testing_lab(simulated):
    p, _ = simulated
    res = p.test_rule("title: t\nlogsource: {product: linux}\ndetection:\n  s: {process.command_line|contains: kworkerd}\n"
                      "  condition: s\n")
    assert res["ok"] and res["match_count"] >= 2
    assert not p.test_rule("title: broken\ndetection: {condition: x}")["ok"]


def test_disabling_a_rule_stops_alerts(pipeline):
    pipeline.set_rule_enabled("web_sqli", False)
    line = ('198.51.100.1 - - [06/Dec/2026:10:15:01 +0000] "GET /p.php?id=1%27%20union%20select%201 HTTP/1.1" '
            '200 1 "-" "x"')
    s = pipeline.ingest_lines([line])
    assert s["alerts_new"] == 0
    pipeline.set_rule_enabled("web_sqli", True)
    assert pipeline.ingest_lines([line])["alerts_new"] == 1
