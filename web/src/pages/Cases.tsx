import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Case } from "../api";
import { Card, Empty, ErrorBox, fmtAgo, fmtTime, Score, Severity, Status, Tech, useApi } from "../components/ui";
import { useLive } from "../main";

const FILTERS = [
  { key: "open", label: "Open" },
  { key: "all", label: "All" },
  { key: "resolved", label: "Resolved" },
  { key: "false_positive", label: "False positive" },
];

export default function Cases() {
  const [filter, setFilter] = useState("open");
  const { tick } = useLive();
  const path = filter === "open" ? "/api/cases?open_only=true" : filter === "all" ? "/api/cases" : `/api/cases?status=${filter}`;
  const { data, error } = useApi<{ cases: Case[]; total: number }>(path, [tick]);
  const nav = useNavigate();

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Cases</h1>
          <p>Related alerts are grouped automatically by shared entities (attacker IPs, hosts, accounts).</p>
        </div>
        <div className="row">
          {FILTERS.map((f) => (
            <button key={f.key} className={`btn small ${filter === f.key ? "primary" : ""}`} onClick={() => setFilter(f.key)}>{f.label}</button>
          ))}
        </div>
      </div>
      <ErrorBox error={error} />
      <Card>
        {!data ? <Empty>Loading...</Empty> : data.cases.length === 0 ? <Empty>No cases</Empty> : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>#</th><th>Case</th><th>Severity</th><th>Risk</th><th>Status</th><th>Assignee</th>
                  <th className="num">Alerts</th><th>Techniques</th><th>Entities</th><th>Last activity</th><th>SLA</th></tr>
              </thead>
              <tbody>
                {data.cases.map((c) => {
                  const overdue = c.sla_due && new Date(c.sla_due) < new Date() && !["resolved", "false_positive"].includes(c.status);
                  return (
                    <tr key={c.id} className="clickable" onClick={() => nav(`/cases/${c.id}`)}>
                      <td className="muted">{c.id}</td>
                      <td style={{ fontWeight: 560 }}>{c.title}</td>
                      <td><Severity level={c.level} /></td>
                      <td><Score value={c.score} /></td>
                      <td><Status value={c.status} /></td>
                      <td>{c.assignee ?? <span className="muted">unassigned</span>}</td>
                      <td className="num">{c.alert_count}</td>
                      <td><div className="chips">{c.techniques.slice(0, 4).map((t) => <Tech key={t} id={t} />)}
                        {c.techniques.length > 4 && <span className="muted">+{c.techniques.length - 4}</span>}</div></td>
                      <td className="mono" style={{ fontSize: 12 }}>
                        {[...(c.entities.ips ?? []), ...(c.entities.hosts ?? [])].slice(0, 3).join(", ")}
                      </td>
                      <td className="muted" style={{ whiteSpace: "nowrap" }}>{fmtTime(c.last_seen)}</td>
                      <td style={{ whiteSpace: "nowrap", color: overdue ? "#ff8a8a" : "var(--text-secondary)" }}>
                        {c.sla_due ? (overdue ? `overdue ${fmtAgo(c.sla_due)}` : fmtAgo(c.sla_due)) : "-"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
