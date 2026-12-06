import { DragEvent, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { Card, Empty, ErrorBox, fmtNum, Score, Verdict } from "../components/ui";

interface Finding { weight: number; category: string; title: string; detail: string }
interface Result {
  verdict: string; score: number; case_id?: number;
  headers: { from: string; from_name: string; from_domain: string; reply_to: string[]; return_path: string; subject: string; date: string | null; message_id: string; x_mailer: string | null };
  authentication: Record<string, string>;
  received_chain: { from: string | null; by: string | null; ip: string | null; date: string | null }[];
  urls: { url: string; text: string; domain: string; issues: string[] }[];
  attachments: { filename: string; content_type: string; size: number; sha256: string }[];
  findings: Finding[];
  iocs: Record<string, { value: string; type: string; verdict: string; summary?: string }>;
  recommended_actions: string[];
  body_preview: string;
}

export default function Phishing() {
  const [res, setRes] = useState<Result | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [over, setOver] = useState(false);
  const [busy, setBusy] = useState(false);
  const input = useRef<HTMLInputElement>(null);

  const analyze = async (f: File, createCase = false) => {
    setBusy(true);
    setFile(f);
    const form = new FormData();
    form.append("file", f);
    form.append("create_case", String(createCase));
    try {
      setRes(await api.upload<Result>("/api/phishing/analyze", form));
      setErr(null);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const drop = (e: DragEvent) => {
    e.preventDefault();
    setOver(false);
    const f = e.dataTransfer.files[0];
    if (f) analyze(f);
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Phishing analyzer</h1>
          <p>Triage a user-reported e-mail: headers, sender authentication, links, attachments, language and threat intel.</p>
        </div>
      </div>
      <div className={`dropzone ${over ? "over" : ""}`} onDragOver={(e) => { e.preventDefault(); setOver(true); }}
           onDragLeave={() => setOver(false)} onDrop={drop} onClick={() => input.current?.click()} role="button" tabIndex={0}>
        <input ref={input} type="file" accept=".eml,message/rfc822" hidden onChange={(e) => e.target.files?.[0] && analyze(e.target.files[0])} />
        <div style={{ fontSize: 16, color: "var(--text-primary)", fontWeight: 600 }}>{busy ? "Analyzing..." : "Drop a .eml file here or click to choose"}</div>
        <div className="hint" style={{ marginTop: 6 }}>Try the samples in <span className="mono">samples/phishing/</span> - nothing is sent anywhere unless threat-intel API keys are configured.</div>
      </div>
      <ErrorBox error={err} />
      {res && <ResultView res={res} onCase={() => file && analyze(file, true)} />}
    </div>
  );
}

function ResultView({ res, onCase }: { res: Result; onCase: () => void }) {
  const h = res.headers;
  const iocs = Object.values(res.iocs);
  return (
    <>
      <Card>
        <div className="row" style={{ gap: 18 }}>
          <div>
            <div className="muted" style={{ fontSize: 12 }}>Verdict</div>
            <div className="row" style={{ marginTop: 4 }}><span style={{ fontSize: 15 }}><Verdict value={res.verdict} /></span><Score value={res.score} /></div>
          </div>
          <div style={{ flex: 1, minWidth: 260 }}>
            <div style={{ fontWeight: 650, fontSize: 16 }}>{h.subject}</div>
            <div className="secondary">{h.from_name} &lt;{h.from}&gt;</div>
          </div>
          {res.case_id ? <Link className="btn primary" to={`/cases/${res.case_id}`}>Open case #{res.case_id}</Link>
            : res.verdict !== "likely_benign" && <button className="btn primary" onClick={onCase}>Create case</button>}
        </div>
      </Card>

      <div className="grid g-2">
        <Card title="Findings" sub="weighted indicators behind the verdict">
          {res.findings.length ? res.findings.map((f, i) => (
            <div key={i} style={{ display: "grid", gridTemplateColumns: "42px 1fr", gap: 10, padding: "8px 0", borderBottom: "1px solid var(--border)" }}>
              <span className="mono" style={{ fontWeight: 700, color: f.weight >= 25 ? "#ff8a8a" : f.weight >= 12 ? "#ffb48f" : "var(--text-secondary)" }}>+{f.weight}</span>
              <div><b>{f.title}</b> <span className="badge">{f.category}</span><div className="secondary" style={{ fontSize: 12.5, wordBreak: "break-word" }}>{f.detail}</div></div>
            </div>
          )) : <Empty>No suspicious indicators</Empty>}
          <h3 style={{ margin: "16px 0 8px" }}>Recommended actions</h3>
          <ul style={{ margin: 0, paddingLeft: 18 }}>{res.recommended_actions.map((a) => <li key={a}>{a}</li>)}</ul>
        </Card>
        <div className="grid" style={{ alignContent: "start" }}>
          <Card title="Sender & authentication">
            <dl className="kv">
              <dt>From</dt><dd className="mono">{h.from}</dd>
              <dt>Return-Path</dt><dd className="mono">{h.return_path || "-"}</dd>
              <dt>Reply-To</dt><dd className="mono">{h.reply_to.join(", ") || "-"}</dd>
              <dt>SPF / DKIM / DMARC</dt>
              <dd className="row">{["spf", "dkim", "dmarc"].map((m) => (
                <span key={m} className={`badge ${res.authentication[m] === "pass" ? "verdict-benign" : res.authentication[m] ? "verdict-malicious" : ""}`}>
                  {m}: {res.authentication[m] ?? "n/a"}</span>))}</dd>
              <dt>Date</dt><dd>{h.date ?? "-"}</dd>
              <dt>Mailer</dt><dd>{h.x_mailer ?? "-"}</dd>
            </dl>
          </Card>
          <Card title="Delivery path" sub="Received headers, oldest first">
            {res.received_chain.map((r, i) => (
              <div key={i} className="mono" style={{ fontSize: 12, padding: "4px 0" }}>
                {i + 1}. {r.from ?? "?"} {r.ip && <b>[{r.ip}]</b>} → {r.by ?? "?"}
              </div>
            ))}
          </Card>
        </div>
      </div>

      <div className="grid g-2">
        <Card title={`Links (${res.urls.length})`}>
          {res.urls.length ? res.urls.map((u) => (
            <div key={u.url} style={{ padding: "7px 0", borderBottom: "1px solid var(--border)" }}>
              {/* rendered as text on purpose - never make a suspicious link clickable */}
              <div className="mono" style={{ fontSize: 12, wordBreak: "break-all" }}>{u.url}</div>
              {u.text && <div className="muted" style={{ fontSize: 12 }}>text: “{u.text}”</div>}
              {u.issues.map((i) => <div key={i} style={{ color: "#ffb48f", fontSize: 12 }}>⚠ {i}</div>)}
            </div>
          )) : <Empty>No links</Empty>}
        </Card>
        <Card title="Attachments & IOCs">
          {res.attachments.map((a) => (
            <div key={a.sha256} style={{ padding: "6px 0", borderBottom: "1px solid var(--border)" }}>
              <b>{a.filename}</b> <span className="muted">{a.content_type} · {fmtNum(a.size)} B</span>
              <div className="mono muted" style={{ fontSize: 11.5, wordBreak: "break-all" }}>SHA256 {a.sha256}</div>
            </div>
          ))}
          <table style={{ marginTop: 8 }}>
            <tbody>{iocs.map((i) => (
              <tr key={i.value}><td className="mono" style={{ wordBreak: "break-all", fontSize: 12 }}>{i.value}</td><td>{i.type}</td><td><Verdict value={i.verdict} /></td></tr>
            ))}</tbody>
          </table>
        </Card>
      </div>
    </>
  );
}
