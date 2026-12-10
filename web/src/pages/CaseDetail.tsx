import { marked } from "marked";
import { FormEvent, Fragment, useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, Case, Containment, PlaybookRun } from "../api";
import {
  Card, Empty, ErrorBox, eventSummary, EventTable, fmtAgo, fmtTime, Score, Severity, Status, Tech, useApi, Verdict,
} from "../components/ui";
import { useLive } from "../main";

const TACTICS = [
  ["reconnaissance", "Recon"], ["resource-development", "Resource Dev"], ["initial-access", "Initial Access"],
  ["execution", "Execution"], ["persistence", "Persistence"], ["privilege-escalation", "Privilege Esc."],
  ["defense-evasion", "Defense Evasion"], ["credential-access", "Credential Access"], ["discovery", "Discovery"],
  ["lateral-movement", "Lateral Movement"], ["collection", "Collection"], ["command-and-control", "C2"],
  ["exfiltration", "Exfiltration"], ["impact", "Impact"],
];
const STATUSES = ["new", "in_progress", "on_hold", "resolved", "false_positive"];

// Defence in depth: the backend already escapes log-derived values, but the
// renderer additionally refuses raw HTML and non-http(s) links.
const escapeHtml = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
marked.use({
  renderer: { html: (token: { text: string }) => escapeHtml(token.text) },
  walkTokens: (token: any) => {
    if (token.type === "link" && !/^(https?:|#|\/)/i.test(token.href ?? "")) token.href = "#";
  },
});
type Tab = "overview" | "timeline" | "alerts" | "evidence" | "response" | "notes" | "report";

export default function CaseDetail() {
  const { id } = useParams();
  const { tick } = useLive();
  const { data: c, error, reload } = useApi<Case>(`/api/cases/${id}`, [tick]);
  const [tab, setTab] = useState<Tab>("overview");
  const [err, setErr] = useState<string | null>(null);

  if (error) return <div className="page"><ErrorBox error={error} /></div>;
  if (!c) return <div className="page"><Empty>Loading...</Empty></div>;

  const patch = async (body: Record<string, unknown>) => {
    try {
      await api.patch(`/api/cases/${c.id}`, body);
      setErr(null);
      reload();
    } catch (e) {
      setErr((e as Error).message);
    }
  };

  const tabs: [Tab, string, number?][] = [
    ["overview", "Overview"], ["timeline", "Timeline"], ["alerts", "Alerts", c.alerts?.length],
    ["evidence", "Evidence", c.event_total], ["response", "Response", (c.playbook_runs?.length ?? 0)],
    ["notes", "Notes", c.notes?.filter((n) => n.kind === "note").length], ["report", "Report"],
  ];

  return (
    <div className="page">
      <div>
        <Link to="/cases" className="muted">← Cases</Link>
        <div className="page-head" style={{ marginTop: 8 }}>
          <div>
            <div className="row" style={{ marginBottom: 6 }}>
              <Severity level={c.level} /><Status value={c.status} /><Score value={c.score} />
              <span className="muted">Case #{c.id} · opened {fmtAgo(c.created_at)}</span>
            </div>
            <h1>{c.title}</h1>
            <p>{fmtTime(c.first_seen)} – {fmtTime(c.last_seen)} · {c.alerts?.length} alerts · {c.event_total} evidence events</p>
          </div>
          <div className="row">
            <label className="secondary">Status
              <select value={c.status} onChange={(e) => patch({ status: e.target.value })} style={{ marginLeft: 6 }}>
                {STATUSES.map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}
              </select>
            </label>
            <AssigneeEditor value={c.assignee} onSave={(v) => patch({ assignee: v })} />
          </div>
        </div>
      </div>
      <ErrorBox error={err} />

      <KillChain tactics={c.tactics} />

      <div className="tabs" role="tablist">
        {tabs.map(([key, label, n]) => (
          <button key={key} role="tab" className={tab === key ? "active" : ""} onClick={() => setTab(key)}>
            {label}{n !== undefined && <span className="count">{n}</span>}
          </button>
        ))}
      </div>

      {tab === "overview" && <Overview c={c} />}
      {tab === "timeline" && <Timeline c={c} />}
      {tab === "alerts" && <AlertsTab c={c} />}
      {tab === "evidence" && (
        <Card title="Evidence" sub={`${c.events?.length} of ${c.event_total} events referenced by this case's alerts`}>
          <EventTable events={c.events ?? []} />
        </Card>
      )}
      {tab === "response" && <ResponseTab c={c} onChange={reload} />}
      {tab === "notes" && <Notes c={c} onChange={reload} onResolve={patch} />}
      {tab === "report" && <Report id={c.id} />}
    </div>
  );
}

function AssigneeEditor({ value, onSave }: { value: string | null; onSave: (v: string) => void }) {
  const [v, setV] = useState(value ?? "");
  useEffect(() => setV(value ?? ""), [value]);
  return (
    <form className="row" onSubmit={(e) => { e.preventDefault(); onSave(v); }}>
      <input type="text" placeholder="assignee" value={v} onChange={(e) => setV(e.target.value)} style={{ width: 150 }} />
      <button className="btn small" disabled={v === (value ?? "")}>Assign</button>
    </form>
  );
}

function KillChain({ tactics }: { tactics: string[] }) {
  const set = new Set(tactics);
  return (
    <Card title="Kill chain" sub="ATT&CK tactics observed in this case">
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(104px, 1fr))", gap: 4 }}>
        {TACTICS.map(([key, label]) => (
          <div key={key} title={key} style={{
            padding: "8px 6px", borderRadius: 6, fontSize: 11.5, textAlign: "center", fontWeight: 600,
            whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis",
            background: set.has(key) ? "rgba(220,60,61,0.18)" : "var(--surface-2)",
            color: set.has(key) ? "#ff9a9a" : "var(--text-muted)",
            border: `1px solid ${set.has(key) ? "rgba(220,60,61,0.45)" : "transparent"}`,
          }}>
            {set.has(key) ? "● " : ""}{label}
          </div>
        ))}
      </div>
    </Card>
  );
}

function Overview({ c }: { c: Case }) {
  const iocs = (c.iocs ?? []).filter((i) => i.verdict !== "internal");
  return (
    <div className="grid g-1-2">
      <div className="grid">
        <Card title="Entities">
          <dl className="kv">
            <dt>External IPs</dt><dd className="chips">{(c.entities.ips ?? []).map((i) =>
              <Link key={i} className="chip" to={`/hunt?q=${encodeURIComponent("source.ip:" + i + " OR destination.ip:" + i)}`}>{i}</Link>)}
              {!c.entities.ips?.length && <span className="muted">none</span>}</dd>
            <dt>Hosts</dt><dd className="chips">{(c.entities.hosts ?? []).map((h) =>
              <Link key={h} className="chip" to={`/hunt?q=${encodeURIComponent("host.name:" + h)}`}>{h}</Link>)}</dd>
            <dt>Accounts</dt><dd className="chips">{(c.entities.users ?? []).map((u) => <span key={u} className="chip">{u}</span>)}
              {!c.entities.users?.length && <span className="muted">none</span>}</dd>
            <dt>Assignee</dt><dd>{c.assignee ?? "unassigned"}</dd>
            <dt>SLA due</dt><dd>{c.sla_due ? `${fmtTime(c.sla_due)} (${fmtAgo(c.sla_due)})` : "-"}</dd>
          </dl>
        </Card>
        <Card title="Affected assets">
          {c.assets?.length ? c.assets.map((a) => (
            <div key={a.name} style={{ padding: "8px 0", borderBottom: "1px solid var(--border)" }}>
              <div className="row"><b>{a.name}</b><span className="mono muted">{a.ip}</span><span className="spacer" />
                <span className={`badge sev sev-${a.criticality === "critical" ? "critical" : a.criticality === "high" ? "high" : "medium"}`}>{a.criticality}</span></div>
              <div className="secondary" style={{ fontSize: 12.5 }}>{a.role} · {a.os} · owner: {a.owner}</div>
            </div>
          )) : <Empty>No inventory match</Empty>}
        </Card>
        <Card title="ATT&CK techniques">
          <div className="chips">{c.techniques.map((t) => <Tech key={t} id={t} />)}</div>
        </Card>
      </div>
      <Card title="Indicators of compromise" sub="enriched with threat intelligence">
        {iocs.length ? (
          <table>
            <thead><tr><th>Indicator</th><th>Type</th><th>Verdict</th><th>Intelligence</th></tr></thead>
            <tbody>
              {iocs.map((i) => (
                <tr key={i.value}>
                  <td className="mono" style={{ wordBreak: "break-all" }}>{i.value}</td>
                  <td>{i.type}</td>
                  <td><Verdict value={i.verdict} /></td>
                  <td className="secondary" style={{ fontSize: 12.5 }}>{i.summary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : <Empty>No external indicators</Empty>}
      </Card>
    </div>
  );
}

function Timeline({ c }: { c: Case }) {
  const items = useMemo(() => {
    const out: { ts: string; kind: string; level?: string; title: string; body?: string; raw?: string }[] = [];
    const byId = new Map((c.events ?? []).map((e) => [e._id, e]));
    for (const a of c.alerts ?? []) {
      const first = a.event_ids.map((i) => byId.get(i)).find(Boolean);
      out.push({ ts: a.first_seen, kind: "alert", level: a.level, title: a.rule_title,
        body: `${a.count > 1 ? `${a.count}× · ` : ""}${Object.entries(a.entities).map(([k, v]) => `${k}=${v}`).join("  ")}`,
        // text logs read well raw; JSON sources (Windows, Suricata) get a field summary
        raw: first ? (["syslog", "web", "auditd"].includes(first["log.source"]) ? first.message : eventSummary(first)) : undefined });
    }
    for (const n of c.notes ?? []) {
      if (n.kind === "system" && n.body.startsWith("Alert #")) continue;
      out.push({ ts: n.created_at, kind: "note", title: `${n.author}`, body: n.body });
    }
    return out.sort((a, b) => a.ts.localeCompare(b.ts));
  }, [c]);

  return (
    <Card title="Attack timeline" sub="alerts in the order the attacker performed them, followed by analyst / automation activity">
      <div className="timeline">
        {items.map((i, n) => (
          <div key={n} className={`tl-item ${i.kind === "note" ? "note" : i.level}`}>
            <div className="tl-time">{fmtTime(i.ts)}</div>
            <div className="tl-body">
              {i.kind === "alert" ? <><Severity level={i.level!} /> <b>{i.title}</b></> : <span className="secondary"><b>{i.title}</b></span>}
              {i.body && <div className="secondary" style={{ fontSize: 12.5, marginTop: 2 }}>{i.body}</div>}
              {i.raw && <div className="tl-raw">{i.raw}</div>}
            </div>
          </div>
        ))}
      </div>
    </Card>
  );
}

function AlertsTab({ c }: { c: Case }) {
  const [open, setOpen] = useState<number | null>(null);
  return (
    <Card>
      <table>
        <thead><tr><th>First seen</th><th>Alert</th><th>Severity</th><th>Risk</th><th className="num">Count</th><th>Techniques</th><th>Entities</th></tr></thead>
        <tbody>
          {(c.alerts ?? []).map((a) => (
            <Fragment key={a.id}>
              <tr className="clickable" onClick={() => setOpen(open === a.id ? null : a.id)}>
                <td className="mono" style={{ whiteSpace: "nowrap" }}>{fmtTime(a.first_seen)}</td>
                <td>{a.rule_title} <span className="muted">({a.kind})</span></td>
                <td><Severity level={a.level} /></td>
                <td><Score value={a.score} /></td>
                <td className="num">{a.count}</td>
                <td><div className="chips">{a.techniques.map((t) => <Tech key={t} id={t} />)}</div></td>
                <td className="mono" style={{ fontSize: 12 }}>{Object.values(a.entities).join(", ")}</td>
              </tr>
              {open === a.id && (
                <tr>
                  <td colSpan={7}>
                    <div className="grid g-2">
                      <div>
                        <h3 style={{ marginBottom: 6 }}>Risk scoring</h3>
                        {a.enrichment?.risk && (
                          <dl className="kv">
                            <dt>Rule severity</dt><dd>{a.enrichment.risk.base}</dd>
                            <dt>Threat intel</dt><dd>+{a.enrichment.risk.intel_bonus} ({a.enrichment.risk.worst_verdict})</dd>
                            <dt>Asset criticality</dt><dd>+{a.enrichment.risk.asset_bonus} ({a.enrichment.risk.asset_criticality})</dd>
                            <dt>Final score</dt><dd><b>{a.enrichment.risk.score}</b></dd>
                          </dl>
                        )}
                      </div>
                      <div>
                        <h3 style={{ marginBottom: 6 }}>Details</h3>
                        <pre className="json" style={{ maxHeight: 180 }}>{JSON.stringify(a.details, null, 2)}</pre>
                      </div>
                    </div>
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
    </Card>
  );
}

export function RunView({ run }: { run: PlaybookRun }) {
  return (
    <div style={{ marginBottom: 14 }}>
      <div className="row" style={{ marginBottom: 6 }}>
        <b>{run.playbook}</b><Status value={run.status} /><span className="muted">{fmtTime(run.started_at)} · alert #{run.alert_id}</span>
      </div>
      <div className="step-list">
        {run.steps.map((s) => (
          <div className="step" key={s.step}>
            <span className="step-n">{s.step}</span>
            <span className="mono">{s.action}</span>
            <span className="secondary" style={{ fontSize: 12.5 }}>{s.output}</span>
            <Status value={s.status} />
          </div>
        ))}
      </div>
    </div>
  );
}

export function ContainmentTable({ rows, onChange }: { rows: Containment[]; onChange: () => void }) {
  const [err, setErr] = useState<string | null>(null);
  const act = async (id: number, what: "approve" | "revert") => {
    try {
      await api.post(`/api/containment/${id}/${what}`);
      setErr(null);
      onChange();
    } catch (e) {
      setErr((e as Error).message);
    }
  };
  if (!rows.length) return <Empty>No containment actions</Empty>;
  return (
    <>
      <ErrorBox error={err} />
      <div className="table-wrap">
      <table>
        <thead><tr><th>#</th><th>Action</th><th>Target</th><th>Status</th><th>On host</th><th>Reason</th><th>Expires</th><th /></tr></thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id}>
              <td className="muted">{r.id}</td>
              <td className="mono">{r.action}</td>
              <td className="mono"><b>{r.target}</b></td>
              <td><Status value={r.status} /></td>
              <td title={r.enforcement_detail ?? "no responder agent has picked this up (simulated only)"}
                  className={r.enforcement === "enforced" ? "" : "muted"} style={{ fontSize: 12.5 }}>
                {r.enforcement ?? "simulated"}
              </td>
              <td className="secondary" style={{ fontSize: 12.5 }}>{r.reason}</td>
              <td className="muted" style={{ whiteSpace: "nowrap" }}>{r.expires_at ? fmtAgo(r.expires_at) : "-"}</td>
              <td style={{ whiteSpace: "nowrap" }}>
                {r.status === "pending_approval" && <button className="btn small primary" onClick={() => act(r.id, "approve")}>Approve</button>}{" "}
                {["active", "pending_approval"].includes(r.status) && <button className="btn small" onClick={() => act(r.id, "revert")}>Revert</button>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
    </>
  );
}

function ResponseTab({ c, onChange }: { c: Case; onChange: () => void }) {
  return (
    <div className="grid g-2">
      <Card title="Containment" sub="simulated firewall / EDR / IdP actions with guardrails">
        <ContainmentTable rows={c.containment ?? []} onChange={onChange} />
      </Card>
      <Card title="Playbook runs">
        {c.playbook_runs?.length ? c.playbook_runs.map((r) => <RunView key={r.id} run={r} />) : <Empty>No playbooks ran</Empty>}
      </Card>
    </div>
  );
}

function Notes({ c, onChange, onResolve }: { c: Case; onChange: () => void; onResolve: (b: Record<string, unknown>) => void }) {
  const [body, setBody] = useState("");
  const [resolution, setResolution] = useState(c.resolution ?? "");
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!body.trim()) return;
    await api.post(`/api/cases/${c.id}/notes`, { body, author: "analyst" });
    setBody("");
    onChange();
  };
  return (
    <div className="grid g-2-1">
      <Card title="Activity">
        <div className="timeline">
          {(c.notes ?? []).map((n) => (
            <div key={n.id} className="tl-item note">
              <div className="tl-time">{fmtTime(n.created_at)} · {n.author} · {n.kind}</div>
              <div className="tl-body" style={{ whiteSpace: "pre-wrap" }}>{n.body}</div>
            </div>
          ))}
        </div>
        <form onSubmit={submit} style={{ marginTop: 10 }}>
          <textarea rows={3} placeholder="Add an investigation note..." value={body} onChange={(e) => setBody(e.target.value)}
                    style={{ fontFamily: "var(--font)" }} />
          <div className="row" style={{ marginTop: 8 }}><span className="spacer" /><button className="btn primary" disabled={!body.trim()}>Add note</button></div>
        </form>
      </Card>
      <Card title="Close the case">
        <p className="secondary" style={{ marginTop: 0 }}>Document the root cause and what was done, then resolve or mark as false positive.</p>
        <textarea rows={6} value={resolution} onChange={(e) => setResolution(e.target.value)} style={{ fontFamily: "var(--font)" }}
                  placeholder="Root cause, scope, containment and eradication steps..." />
        <div className="row" style={{ marginTop: 8 }}>
          <button className="btn primary" onClick={() => onResolve({ status: "resolved", resolution })}>Resolve</button>
          <button className="btn" onClick={() => onResolve({ status: "false_positive", resolution })}>False positive</button>
        </div>
      </Card>
    </div>
  );
}

function Report({ id }: { id: number }) {
  const { data, error } = useApi<string>(`/api/cases/${id}/report`);
  const html = useMemo(() => (data ? (marked.parse(data, { async: false }) as string) : ""), [data]);
  const download = () => {
    if (!data) return;
    const url = URL.createObjectURL(new Blob([data], { type: "text/markdown" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `nightwatch-case-${id}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };
  return (
    <Card title="Incident report" sub="generated from the case data" actions={<button className="btn" onClick={download} disabled={!data}>Download .md</button>}>
      <ErrorBox error={error} />
      {/* Report HTML: backend-escaped values + raw-HTML-free renderer (see marked.use above). */}
      <div className="markdown" dangerouslySetInnerHTML={{ __html: html }} />
    </Card>
  );
}
