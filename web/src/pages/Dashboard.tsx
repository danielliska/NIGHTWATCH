import { Link, useNavigate } from "react-router-dom";
import { Case, Stats } from "../api";
import { AlertTimeline, EventTimeline, HBars } from "../components/charts";
import { Card, Empty, ErrorBox, fmtAgo, fmtNum, fmtTime, Score, Severity, Status, useApi } from "../components/ui";
import { useLive } from "../main";

export default function Dashboard() {
  const { tick, feed } = useLive();
  const { data: s, error } = useApi<Stats>("/api/stats", [tick]);
  const { data: cases } = useApi<{ cases: Case[] }>("/api/cases?open_only=true&limit=6", [tick]);
  const { data: recent } = useApi<{ alerts: any[] }>("/api/alerts?limit=12", [tick]);
  const nav = useNavigate();

  if (error) return <div className="page"><ErrorBox error={error} /></div>;
  if (!s) return <div className="page"><Empty>Loading...</Empty></div>;

  if (s.events === 0) {
    return (
      <div className="page">
        <div className="page-head"><div><h1>Security Overview</h1><p>No data yet.</p></div></div>
        <Card>
          <Empty>
            <p style={{ fontSize: 16, color: "var(--text-primary)" }}>Nightwatch has not ingested any logs yet.</p>
            <p>Run an attack simulation to populate the SIEM with realistic background traffic and four complete intrusions,
              or ingest your own log files from the command line.</p>
            <Link className="btn primary" to="/simulator">Open the Attack Simulator</Link>
          </Empty>
        </Card>
      </div>
    );
  }

  const levels = ["critical", "high", "medium", "low"];
  const liveIds = new Set(feed.map((f) => f.id));
  const alerts = [...feed.map((f) => ({ ...f, fresh: Date.now() - f.received < 4000 })),
    ...(recent?.alerts ?? []).filter((a) => !liveIds.has(a.id))].slice(0, 12);

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Security Overview</h1>
          <p>{fmtTime(s.first_event)} – {fmtTime(s.last_event)} · {Object.keys(s.events_by_source).length} log sources</p>
        </div>
      </div>

      <div className="stats">
        <div className="card stat">
          <div className="stat-label">Events ingested</div>
          <div className="stat-value">{fmtNum(s.events)}</div>
          <div className="stat-foot">normalized to one schema</div>
        </div>
        <div className="card stat">
          <div className="stat-label">Detections</div>
          <div className="stat-value">{fmtNum(s.detections)}</div>
          <div className="stat-foot">aggregated into {fmtNum(s.alerts)} alerts</div>
        </div>
        <div className="card stat">
          <div className="stat-label">Open cases</div>
          <div className="stat-value">{s.open_cases}</div>
          <div className="stat-foot" style={{ color: s.critical_open_cases ? "#ff8a8a" : undefined }}>
            {s.critical_open_cases} critical
          </div>
        </div>
        <div className="card stat">
          <div className="stat-label">Noise reduction</div>
          <div className="stat-value">{s.noise_reduction}%</div>
          <div className="stat-foot">detections → cases</div>
        </div>
        <div className="card stat">
          <div className="stat-label">Active containment</div>
          <div className="stat-value">{s.containment_active}</div>
          <div className="stat-foot" style={{ color: s.containment_pending ? "#ffb48f" : undefined }}>
            {s.containment_pending} awaiting approval
          </div>
        </div>
        <div className="card stat">
          <div className="stat-label">ATT&CK coverage</div>
          <div className="stat-value">{s.coverage.coverage_pct}%</div>
          <div className="stat-foot">{s.coverage.techniques_covered}/{s.coverage.techniques_total} techniques</div>
        </div>
      </div>

      <div className="grid g-2-1">
        <Card title="New alerts by severity" sub="first occurrence of each alert, across the ingested time range">
          <AlertTimeline data={s.timeline} />
        </Card>
        <Card title="Alerts by severity">
          <HBars items={levels.map((l) => ({ label: l[0].toUpperCase() + l.slice(1), value: s.alerts_by_level[l] ?? 0,
            color: `var(--sev-${l})`, onClick: () => nav(`/alerts?level=${l}`) }))} />
          <div style={{ height: 14 }} />
          <h3 style={{ marginBottom: 8 }}>Events by source</h3>
          <HBars items={Object.entries(s.events_by_source).map(([k, v]) => ({ label: k, value: v }))} color="var(--seq-3)" />
        </Card>
      </div>

      <div className="grid g-2-1">
        <Card title="Open cases" actions={<Link to="/cases" className="btn small">All cases</Link>}>
          {cases?.cases.length ? (
            <table>
              <thead><tr><th>Case</th><th>Severity</th><th>Risk</th><th>Alerts</th><th>Status</th><th>Last activity</th></tr></thead>
              <tbody>
                {cases.cases.map((c) => (
                  <tr key={c.id} className="clickable" onClick={() => nav(`/cases/${c.id}`)}>
                    <td><span className="muted">#{c.id}</span> {c.title}</td>
                    <td><Severity level={c.level} /></td>
                    <td><Score value={c.score} /></td>
                    <td className="num">{c.alert_count}</td>
                    <td><Status value={c.status} /></td>
                    <td className="muted" style={{ whiteSpace: "nowrap" }}>{fmtTime(c.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <Empty>No open cases</Empty>}
        </Card>
        <Card title="Alert feed" sub="live via WebSocket">
          <div className="feed">
            {alerts.map((a: any) => (
              <div key={a.id} className={`feed-item ${a.fresh ? "fresh" : ""}`} style={{ cursor: "pointer" }}
                   onClick={() => nav(a.case_id ? `/cases/${a.case_id}` : "/alerts")}>
                <Severity level={a.level} />
                <div>
                  <div>{a.rule_title}</div>
                  <div className="muted mono" style={{ fontSize: 11.5 }}>
                    {Object.values(a.entities ?? {}).slice(0, 2).join(" · ")} · {fmtAgo(a.first_seen)}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </Card>
      </div>

      <div className="grid g-3">
        <Card title="Ingested events" sub="all sources">
          <EventTimeline data={s.timeline} />
        </Card>
        <Card title="Top detections" sub="by number of detections">
          <HBars items={s.top_rules.map((r) => ({ label: r.rule_title, value: r.detections, onClick: () => nav(`/alerts?rule_id=${r.rule_id}`) }))} />
        </Card>
        <Card title="Top attacking addresses" sub="alerts per source IP">
          <HBars color="var(--sev-high)" items={s.top_source_ips.map((r) => ({ label: r.ip, value: r.alerts,
            onClick: () => nav(`/hunt?q=${encodeURIComponent("source.ip:" + r.ip)}`) }))} />
        </Card>
      </div>
    </div>
  );
}
