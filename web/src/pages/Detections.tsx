import { useMemo, useState } from "react";
import { api, Coverage, NwEvent, Rule } from "../api";
import { Card, Drawer, Empty, ErrorBox, EventTable, fmtNum, Severity, Tech, Toggle, useApi } from "../components/ui";

interface Matrix {
  tactics: { id: string; name: string; external_id: string;
    techniques: { id: string; name: string; url: string; rule_count: number; alerts: number;
      rules: { id: string; title: string; technique: string; level: string }[] }[] }[];
  coverage: Coverage;
}

const DRAFT = `title: Netcat Listener Started
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    process.name:
      - nc
      - ncat
    process.command_line|contains: " -l"
  condition: selection
level: medium
tags:
  - attack.command_and_control
  - attack.t1571
`;

export default function Detections() {
  const [tab, setTab] = useState<"matrix" | "rules" | "lab">("matrix");
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Detection engineering</h1>
          <p>Sigma rules compiled by Nightwatch's own engine, mapped to MITRE ATT&CK.</p>
        </div>
      </div>
      <div className="tabs">
        <button className={tab === "matrix" ? "active" : ""} onClick={() => setTab("matrix")}>ATT&CK coverage</button>
        <button className={tab === "rules" ? "active" : ""} onClick={() => setTab("rules")}>Rules</button>
        <button className={tab === "lab" ? "active" : ""} onClick={() => setTab("lab")}>Detection lab</button>
      </div>
      {tab === "matrix" && <MatrixView />}
      {tab === "rules" && <RulesView />}
      {tab === "lab" && <Lab />}
    </div>
  );
}

function level(n: number) {
  return n === 0 ? "" : n === 1 ? "l1" : n === 2 ? "l2" : n <= 4 ? "l3" : "l4";
}

function MatrixView() {
  const { data, error } = useApi<Matrix>("/api/mitre");
  const [sel, setSel] = useState<Matrix["tactics"][number]["techniques"][number] | null>(null);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Empty>Loading...</Empty>;
  return (
    <>
      <Card title={`${data.coverage.techniques_covered} of ${data.coverage.techniques_total} techniques covered (${data.coverage.coverage_pct}%)`}
            sub="cell colour = number of rules (sequential scale); red badge = alerts raised">
        <div className="legend" style={{ marginBottom: 12 }}>
          <span><i className="swatch" style={{ background: "var(--seq-0)", border: "1px solid var(--border-strong)" }} />no rule</span>
          <span><i className="swatch" style={{ background: "var(--seq-1)" }} />1 rule</span>
          <span><i className="swatch" style={{ background: "var(--seq-2)" }} />2 rules</span>
          <span><i className="swatch" style={{ background: "var(--seq-3)" }} />3–4 rules</span>
          <span><i className="swatch" style={{ background: "var(--seq-4)" }} />5+ rules</span>
        </div>
        <div className="matrix">
          {data.tactics.map((t) => (
            <div key={t.id} className="matrix-col">
              <div className="matrix-head">{t.name}<small>{t.techniques.filter((x) => x.rule_count).length}/{t.techniques.length} · {t.external_id}</small></div>
              {t.techniques.map((c) => (
                <div key={c.id} className={`cell ${level(c.rule_count)} ${sel?.id === c.id ? "selected" : ""}`}
                     title={`${c.id} ${c.name}: ${c.rule_count} rules, ${c.alerts} alerts`} onClick={() => setSel(c)}>
                  <span className="cid">{c.id}</span>{c.name}
                  {c.alerts > 0 && <span className="hits">{c.alerts}</span>}
                </div>
              ))}
            </div>
          ))}
        </div>
      </Card>
      {sel && (
        <Card title={<>{sel.id} {sel.name}</>} actions={<a className="btn small" href={sel.url} target="_blank" rel="noreferrer">ATT&CK page</a>}>
          {sel.rules.length ? (
            <table><tbody>{sel.rules.map((r) => (
              <tr key={r.id + r.technique}><td>{r.title}</td><td className="mono muted">{r.id}</td><td><Tech id={r.technique} /></td><td><Severity level={r.level} /></td></tr>
            ))}</tbody></table>
          ) : <Empty>No detection for this technique yet - a gap to close.</Empty>}
        </Card>
      )}
    </>
  );
}

function RulesView() {
  const { data, error, reload } = useApi<{ rules: Rule[] }>("/api/rules");
  const [filter, setFilter] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const rules = useMemo(() => (data?.rules ?? []).filter((r) =>
    !filter || (r.title + r.id + r.techniques.join(" ")).toLowerCase().includes(filter.toLowerCase())), [data, filter]);
  const toggle = async (id: string, enabled: boolean) => {
    await api.post(`/api/rules/${id}/toggle`, { enabled });
    reload();
  };
  return (
    <Card>
      <ErrorBox error={error} />
      <div className="row" style={{ marginBottom: 10 }}>
        <input type="search" placeholder="Filter rules" value={filter} onChange={(e) => setFilter(e.target.value)} />
        <span className="spacer" /><span className="muted">{rules.length} rules</span>
      </div>
      <div className="table-wrap">
        <table>
          <thead><tr><th>On</th><th>Rule</th><th>Type</th><th>Severity</th><th>Techniques</th><th className="num">Alerts</th><th className="num">Detections</th></tr></thead>
          <tbody>
            {rules.map((r) => (
              <tr key={r.id} className="clickable" onClick={() => setOpen(r.id)}>
                <td><Toggle on={r.enabled} onChange={(v) => toggle(r.id, v)} label={`Enable ${r.title}`} /></td>
                <td>
                  <div>{r.title}</div>
                  <div className="mono muted" style={{ fontSize: 11.5 }}>{r.id}{r.suppressed && " · building block (feeds a correlation)"}</div>
                </td>
                <td>{r.kind === "correlation" ? <span className="badge">{r.correlation_type}</span> : <span className="muted">detection</span>}</td>
                <td><Severity level={r.level} /></td>
                <td><div className="chips">{r.techniques.map((t) => <Tech key={t} id={t} />)}</div></td>
                <td className="num">{fmtNum(r.alerts)}</td>
                <td className="num">{fmtNum(r.detections)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {open && <RuleDrawer id={open} onClose={() => setOpen(null)} />}
    </Card>
  );
}

function RuleDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const { data: r } = useApi<Rule>(`/api/rules/${id}`);
  return (
    <Drawer onClose={onClose}>
      {!r ? <Empty>Loading...</Empty> : (
        <>
          <div className="row"><Severity level={r.level} /><span className="badge">{r.kind}</span><span className="badge">{r.status}</span></div>
          <h1 style={{ fontSize: 19 }}>{r.title}</h1>
          <p className="secondary" style={{ whiteSpace: "pre-wrap", margin: 0 }}>{r.description}</p>
          <dl className="kv">
            <dt>Techniques</dt><dd className="chips">{r.techniques.map((t) => <Tech key={t} id={t} />)}</dd>
            <dt>False positives</dt><dd>{r.falsepositives.join("; ") || "-"}</dd>
            {r.references.length > 0 && <><dt>References</dt><dd>{r.references.map((u) => <div key={u}><a href={u} target="_blank" rel="noreferrer">{u}</a></div>)}</dd></>}
          </dl>
          <h3>Sigma YAML</h3>
          <pre className="json" style={{ maxHeight: "none" }}>{r.yaml}</pre>
        </>
      )}
    </Drawer>
  );
}

function Lab() {
  const [yaml, setYaml] = useState(DRAFT);
  const [res, setRes] = useState<{ ok: boolean; error?: string; match_count?: number; scanned?: number; matches?: NwEvent[]; by_host?: Record<string, number> } | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async () => {
    setBusy(true);
    try {
      setRes(await api.post("/api/rules/test", { yaml }));
    } catch (e) {
      setRes({ ok: false, error: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="grid g-2">
      <Card title="Draft a Sigma rule" sub="test it against every stored event before deploying - no alerts are raised"
            actions={<button className="btn primary" onClick={run} disabled={busy}>{busy ? "Running..." : "Run against data"}</button>}>
        <textarea rows={24} value={yaml} onChange={(e) => setYaml(e.target.value)} spellCheck={false} aria-label="Sigma rule YAML" />
        <p className="hint">Supported: field maps, lists, keywords, modifiers contains / startswith / endswith / all / re / cidr / gt / lt / base64 / windash,
          conditions with and / or / not / 1 of / all of. Fields can be normalized names or Sigma names (CommandLine, Image, EventID...).</p>
      </Card>
      <Card title="Result">
        {!res ? <Empty>Run the rule to see what it would match.</Empty> : !res.ok ? <div className="error">{res.error}</div> : (
          <>
            <div className="row" style={{ marginBottom: 10 }}>
              <span style={{ fontSize: 26, fontWeight: 700 }}>{fmtNum(res.match_count)}</span>
              <span className="secondary">matches in {fmtNum(res.scanned)} events</span>
              <span className="spacer" />
              {Object.entries(res.by_host ?? {}).map(([h, n]) => <span key={h} className="chip">{h}: {n}</span>)}
            </div>
            <EventTable events={res.matches ?? []} compact />
          </>
        )}
      </Card>
    </div>
  );
}
