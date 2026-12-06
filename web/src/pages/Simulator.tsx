import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, Scenario } from "../api";
import { Card, ErrorBox, Tech, useApi } from "../components/ui";
import { useLive } from "../main";

export default function Simulator() {
  const { data } = useApi<{ scenarios: Scenario[]; live: any }>("/api/scenarios");
  const { live } = useLive();
  const [chosen, setChosen] = useState<string[] | null>(null);
  const [minutes, setMinutes] = useState(240);
  const [noise, setNoise] = useState(1);
  const [reset, setReset] = useState(true);
  const [speed, setSpeed] = useState(30);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const nav = useNavigate();

  const scenarios = data?.scenarios ?? [];
  const selected = chosen ?? scenarios.map((s) => s.id);
  const toggle = (id: string) => setChosen(selected.includes(id) ? selected.filter((x) => x !== id) : [...selected, id]);
  const liveStatus = live ?? data?.live;

  const run = async () => {
    setBusy(true);
    setMsg(null);
    try {
      const r = await api.post<any>("/api/simulate", { minutes, scenarios: selected, noise_level: noise, reset });
      setErr(null);
      setMsg(`Ingested ${r.events.toLocaleString()} events → ${r.detections} detections → ${r.alerts_new} alerts → ${r.cases_new} cases, ${r.playbook_runs} playbook runs.`);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const startLive = async () => {
    try {
      await api.post("/api/live/start", { scenarios: selected, minutes: 60, speed, noise_level: noise });
      setErr(null);
      nav("/");
    } catch (e) {
      setErr((e as Error).message);
    }
  };

  const wipe = async () => {
    if (!window.confirm("Delete all events, alerts and cases?")) return;
    await api.post("/api/reset");
    setMsg("All data deleted.");
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Attack simulator</h1>
          <p>Generates raw logs (syslog, web access, Windows, Suricata, auditd) for a fictional company with realistic
            background noise and complete intrusions - then pushes them through the real parsing and detection pipeline.</p>
        </div>
      </div>

      <div className="grid g-2">
        {scenarios.map((s) => (
          <Card key={s.id} className={selected.includes(s.id) ? "" : "muted"}
                title={<label className="row" style={{ cursor: "pointer" }}>
                  <input type="checkbox" checked={selected.includes(s.id)} onChange={() => toggle(s.id)} />{s.title}</label>}
                sub={`~${s.duration_minutes} min · attacker ${s.attacker_ips.join(", ")}`}>
            <p className="secondary" style={{ marginTop: 0 }}>{s.summary}</p>
            <div className="chips">{s.techniques.map((t) => <Tech key={t} id={t} />)}</div>
            <div className="hint" style={{ marginTop: 8 }}>Expected detections: {s.expected_rules.length}</div>
          </Card>
        ))}
      </div>

      <div className="grid g-2">
        <Card title="Batch simulation" sub="generate a time window ending now and ingest it at once">
          <div className="row" style={{ marginBottom: 12 }}>
            <label>Time window <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
              {[60, 120, 240, 480, 1440].map((m) => <option key={m} value={m}>{m >= 60 ? `${m / 60} h` : `${m} min`}</option>)}
            </select></label>
            <label>Background noise <select value={noise} onChange={(e) => setNoise(Number(e.target.value))}>
              {[0, 0.5, 1, 2, 4].map((n) => <option key={n} value={n}>{n}×</option>)}
            </select></label>
            <label className="row"><input type="checkbox" checked={reset} onChange={(e) => setReset(e.target.checked)} />wipe existing data</label>
          </div>
          <div className="row">
            <button className="btn primary" onClick={run} disabled={busy || !selected.length}>{busy ? "Simulating..." : "Run simulation"}</button>
            <button className="btn danger" onClick={wipe}>Delete all data</button>
          </div>
          {msg && <p className="secondary">{msg}</p>}
        </Card>
        <Card title="Live replay" sub="stream one hour of activity in accelerated real time - watch alerts appear on the dashboard">
          <div className="row" style={{ marginBottom: 12 }}>
            <label>Speed <select value={speed} onChange={(e) => setSpeed(Number(e.target.value))}>
              {[10, 30, 60, 120].map((n) => <option key={n} value={n}>{n}× (≈{Math.round(60 / n * 60)} s)</option>)}
            </select></label>
          </div>
          <div className="row">
            <button className="btn primary" onClick={startLive} disabled={!selected.length || liveStatus?.running}>Start live replay</button>
            {liveStatus?.running && <button className="btn" onClick={() => api.post("/api/live/stop")}>Stop</button>}
          </div>
          {liveStatus?.running && <p className="secondary">Streaming... {liveStatus.ingested?.toLocaleString()} / {liveStatus.total?.toLocaleString()} events</p>}
        </Card>
      </div>
      <ErrorBox error={err} />
    </div>
  );
}
