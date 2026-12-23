import { FormEvent, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, Ioc, NwEvent, qs } from "../api";
import { Card, ErrorBox, EventTable, useApi, Verdict } from "../components/ui";

interface Result { total: number; total_capped?: boolean; events: NwEvent[]; took_ms: number }

const EXAMPLES = [
  "event.action:ssh_login event.outcome:success NOT source.ip:10.0.0.0/8",
  "process.command_line:*/dev/tcp/*",
  "url.query:*union*select*",
  "http.response.status_code>=500",
  "event.code:4625 OR event.code:4740",
  "dns.question.name:*.cdn-update-check.example",
  "log.source:windows process.parent.name:WINWORD.EXE",
  '"Failed password for invalid user"',
];

export default function Hunt() {
  const [params, setParams] = useSearchParams();
  const initial = params.get("q") ?? "";
  const [q, setQ] = useState(initial);
  const [result, setResult] = useState<Result | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const { data: fields } = useApi<Record<string, string>>("/api/fields");

  const run = async (query: string) => {
    setBusy(true);
    try {
      const r = await api.get<Result>(`/api/events${qs({ q: query, limit: 300 })}`);
      setResult(r);
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    setQ(initial);
    run(initial);
  }, [initial]);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    setParams(q ? { q } : {});
    if (q === initial) run(q);
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Threat hunting</h1>
          <p>Search every normalized event. Terms are ANDed; use OR, NOT, parentheses, * wildcards, CIDR ranges and &gt; &lt; comparisons.</p>
        </div>
      </div>
      <Card>
        <form onSubmit={submit} className="row">
          <input type="search" value={q} onChange={(e) => setQ(e.target.value)} style={{ flex: 1, fontFamily: "var(--mono)" }}
                 placeholder="field:value AND other.field:*wildcard* NOT ..." aria-label="Query" />
          <button className="btn primary" disabled={busy}>{busy ? "Searching..." : "Search"}</button>
        </form>
        <div className="query-examples" style={{ marginTop: 10 }}>
          {EXAMPLES.map((ex) => <button key={ex} type="button" onClick={() => setParams({ q: ex })}>{ex}</button>)}
        </div>
      </Card>
      <ErrorBox error={error} />
      <div className="grid g-2-1" style={{ gridTemplateColumns: "minmax(0,3fr) minmax(0,1fr)" }}>
        <Card title={result ? `${result.total.toLocaleString()}${result.total_capped ? "+" : ""} events` : "Results"}
              sub={result ? `showing ${result.events.length}, ${result.took_ms} ms` : ""}>
          {result && <EventTable events={result.events} />}
        </Card>
        <div className="grid" style={{ alignContent: "start" }}>
          <IntelLookup />
          <Card title="Fields">
            <div style={{ maxHeight: 460, overflowY: "auto" }}>
              {fields && Object.entries(fields).map(([k, v]) => (
                <div key={k} style={{ padding: "5px 0", borderBottom: "1px solid var(--border)", cursor: "pointer" }}
                     onClick={() => setQ((prev) => (prev ? prev + " " : "") + k + ":")} title="Add to query">
                  <div className="mono" style={{ color: "var(--accent)" }}>{k}</div>
                  <div className="muted" style={{ fontSize: 12 }}>{v}</div>
                </div>
              ))}
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}

function IntelLookup() {
  const [value, setValue] = useState("");
  const [res, setRes] = useState<Ioc | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      setRes(await api.post<Ioc>("/api/enrich", { value }));
      setErr(null);
    } catch (ex) {
      setErr((ex as Error).message);
    }
  };
  return (
    <Card title="Threat intel lookup" sub="IP, domain, URL or hash">
      <form onSubmit={submit} className="row">
        <input type="text" value={value} onChange={(e) => setValue(e.target.value)} placeholder="203.0.113.99" style={{ flex: 1 }} />
        <button className="btn" disabled={value.trim().length < 3}>Lookup</button>
      </form>
      <ErrorBox error={err} />
      {res && (
        <div style={{ marginTop: 10 }}>
          <div className="row"><span className="mono">{res.value}</span><Verdict value={res.verdict} /><span className="muted">{res.type}</span></div>
          <p className="secondary" style={{ fontSize: 12.5 }}>{res.summary}</p>
          {res.sources?.map((s) => <div key={s.provider} className="muted" style={{ fontSize: 12 }}>{s.provider}: {s.verdict} ({s.score})</div>)}
        </div>
      )}
    </Card>
  );
}
