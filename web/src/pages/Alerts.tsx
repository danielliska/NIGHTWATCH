import { Fragment, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Alert, api, qs } from "../api";
import {
  Card, Drawer, Empty, ErrorBox, EventTable, fmtTime, Score, Severity, Status, Tech, useApi, Verdict,
} from "../components/ui";
import { useLive } from "../main";

export default function Alerts() {
  const [params, setParams] = useSearchParams();
  const level = params.get("level") ?? "";
  const status = params.get("status") ?? "";
  const ruleId = params.get("rule_id") ?? "";
  const [q, setQ] = useState("");
  const [selected, setSelected] = useState<number | null>(null);
  const { tick } = useLive();
  const { data, error } = useApi<{ alerts: Alert[]; total: number }>(
    `/api/alerts${qs({ level, status, rule_id: ruleId, q, limit: 300 })}`, [tick]);

  const set = (k: string, v: string) => {
    const p = new URLSearchParams(params);
    if (v) p.set(k, v); else p.delete(k);
    setParams(p);
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Alert queue</h1>
          <p>Repeated detections of the same rule and entities are aggregated into one alert (see the count column).</p>
        </div>
      </div>
      <Card>
        <div className="row" style={{ marginBottom: 12 }}>
          <select value={level} onChange={(e) => set("level", e.target.value)} aria-label="Severity">
            <option value="">All severities</option>
            {["critical", "high", "medium", "low", "informational"].map((l) => <option key={l}>{l}</option>)}
          </select>
          <select value={status} onChange={(e) => set("status", e.target.value)} aria-label="Status">
            <option value="">All statuses</option>
            {["new", "acknowledged", "closed"].map((l) => <option key={l}>{l}</option>)}
          </select>
          <input type="search" placeholder="Filter by title or entity" value={q} onChange={(e) => setQ(e.target.value)} />
          {ruleId && <button className="btn small" onClick={() => set("rule_id", "")}>rule: {ruleId} ✕</button>}
          <span className="spacer" />
          <span className="muted">{data?.total ?? 0} alerts</span>
        </div>
        <ErrorBox error={error} />
        {!data ? <Empty>Loading...</Empty> : data.alerts.length === 0 ? <Empty>No alerts match the filter</Empty> : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Last seen</th><th>Alert</th><th>Severity</th><th>Risk</th><th className="num">Count</th>
                  <th>Entities</th><th>Techniques</th><th>Status</th><th>Case</th></tr>
              </thead>
              <tbody>
                {data.alerts.map((a) => (
                  <tr key={a.id} className={`clickable ${selected === a.id ? "selected" : ""}`} onClick={() => setSelected(a.id)}>
                    <td className="mono" style={{ whiteSpace: "nowrap" }}>{fmtTime(a.last_seen)}</td>
                    <td>{a.rule_title}{a.kind === "correlation" && <span className="badge" style={{ marginLeft: 6 }}>correlation</span>}</td>
                    <td><Severity level={a.level} /></td>
                    <td><Score value={a.score} /></td>
                    <td className="num">{a.count}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{Object.values(a.entities).slice(0, 3).join(", ")}</td>
                    <td><div className="chips">{a.techniques.slice(0, 2).map((t) => <Tech key={t} id={t} />)}</div></td>
                    <td><Status value={a.status} /></td>
                    <td>{a.case_id ? <Link to={`/cases/${a.case_id}`} onClick={(e) => e.stopPropagation()}>#{a.case_id}</Link> : "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {selected !== null && <AlertDrawer id={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}

function AlertDrawer({ id, onClose }: { id: number; onClose: () => void }) {
  const { data: a, error, reload } = useApi<Alert>(`/api/alerts/${id}`);
  const setStatus = async (status: string) => {
    await api.patch(`/api/alerts/${id}`, { status });
    reload();
  };
  return (
    <Drawer onClose={onClose}>
      <ErrorBox error={error} />
      {!a ? <Empty>Loading...</Empty> : (
        <>
          <div>
            <div className="row" style={{ marginBottom: 6 }}><Severity level={a.level} /><Status value={a.status} /><Score value={a.score} /></div>
            <h1 style={{ fontSize: 19 }}>{a.rule_title}</h1>
            <p className="secondary" style={{ margin: "6px 0 0" }}>{a.rule?.description}</p>
          </div>
          <div className="row">
            {a.case_id && <Link className="btn primary" to={`/cases/${a.case_id}`}>Open case #{a.case_id}</Link>}
            <button className="btn" onClick={() => setStatus("acknowledged")}>Acknowledge</button>
            <button className="btn" onClick={() => setStatus("closed")}>Close</button>
          </div>
          <Card title="Summary">
            <dl className="kv">
              <dt>Rule</dt><dd className="mono">{a.rule_id} ({a.kind})</dd>
              <dt>First / last seen</dt><dd>{fmtTime(a.first_seen)} → {fmtTime(a.last_seen)}</dd>
              <dt>Detections</dt><dd>{a.count}</dd>
              {Object.entries(a.entities).map(([k, v]) => (<Fragment key={k}><dt>{k}</dt><dd className="mono">{v}</dd></Fragment>))}
              <dt>Techniques</dt><dd className="chips">{a.techniques.map((t) => <Tech key={t} id={t} />)}</dd>
              {a.rule?.falsepositives?.length ? <><dt>False positives</dt><dd>{a.rule.falsepositives.join("; ")}</dd></> : null}
            </dl>
          </Card>
          {a.enrichment && (
            <Card title="Enrichment" sub={`risk ${a.enrichment.risk.base} base +${a.enrichment.risk.intel_bonus} intel +${a.enrichment.risk.asset_bonus} asset`}>
              <table>
                <tbody>
                  {Object.values(a.enrichment.iocs).map((i) => (
                    <tr key={i.value}>
                      <td className="mono" style={{ wordBreak: "break-all" }}>{i.value}</td>
                      <td><Verdict value={i.verdict} /></td>
                      <td className="secondary" style={{ fontSize: 12.5 }}>{i.summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
          )}
          <Card title="Evidence" sub={`${a.events?.length ?? 0} events`}>
            <EventTable events={a.events ?? []} compact />
          </Card>
        </>
      )}
    </Drawer>
  );
}
