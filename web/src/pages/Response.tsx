import { Containment, PlaybookRun } from "../api";
import { Card, Empty, fmtAgo, fmtTime, useApi } from "../components/ui";
import { useLive } from "../main";
import { ContainmentTable, RunView } from "./CaseDetail";

interface Playbook {
  id: string; name: string; description: string; enabled: boolean; trigger: Record<string, any>;
  steps: { action: string; id?: string }[]; runs?: number; last_run?: string;
}

export default function Response() {
  const { tick } = useLive();
  const { data: pbs } = useApi<{ playbooks: Playbook[] }>("/api/playbooks", [tick]);
  const { data: cont, reload } = useApi<{ actions: Containment[] }>("/api/containment", [tick]);
  const { data: runs } = useApi<{ runs: PlaybookRun[] }>("/api/playbook-runs?limit=15", [tick]);
  const { data: notes } = useApi<{ notifications: any[] }>("/api/notifications?limit=20", [tick]);

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Automated response (SOAR)</h1>
          <p>YAML playbooks run automatically on new alerts. Containment is protected by guardrails:
            internal addresses are never blocked, critical assets and privileged accounts need analyst approval.
            Without a responder agent actions are simulated; with one (<span className="mono">nightwatch respond</span>)
            block_ip becomes a real CrowdSec ban on the host - see the "On host" column.</p>
        </div>
      </div>

      <Card title="Containment actions" sub="approve pending actions or roll back active ones">
        <ContainmentTable rows={cont?.actions ?? []} onChange={reload} />
      </Card>

      <div className="grid g-2">
        <Card title="Playbooks">
          {(pbs?.playbooks ?? []).map((p) => (
            <div key={p.id} style={{ padding: "10px 0", borderBottom: "1px solid var(--border)" }}>
              <div className="row">
                <b>{p.name}</b><span className="mono muted" style={{ fontSize: 11.5 }}>{p.id}</span><span className="spacer" />
                <span className="muted" style={{ fontSize: 12 }}>{p.runs ?? 0} runs{p.last_run ? ` · last ${fmtAgo(p.last_run)}` : ""}</span>
              </div>
              <div className="secondary" style={{ fontSize: 12.5, margin: "3px 0 6px", whiteSpace: "pre-wrap" }}>{p.description}</div>
              <div className="row" style={{ fontSize: 12 }}>
                <span className="muted">Trigger:</span>
                <span className="mono">{p.trigger.rules ? p.trigger.rules.join(", ") : JSON.stringify(p.trigger)}</span>
              </div>
              <div className="chips" style={{ marginTop: 6 }}>
                {p.steps.map((s, i) => <span key={i} className="chip">{i + 1}. {s.action}</span>)}
              </div>
            </div>
          ))}
        </Card>
        <div className="grid" style={{ alignContent: "start" }}>
          <Card title="Notifications" sub="sent to SOC channels (and to a webhook if NIGHTWATCH_WEBHOOK_URL is set)">
            {notes?.notifications.length ? notes.notifications.map((n) => (
              <div key={n.id} className="feed-item" style={{ gridTemplateColumns: "auto 1fr" }}>
                <span className={`badge sev sev-${n.level === "critical" ? "critical" : n.level === "high" ? "high" : "low"}`}>#{n.channel}</span>
                <div><div>{n.message}</div><div className="muted" style={{ fontSize: 11.5 }}>{fmtTime(n.created_at)}</div></div>
              </div>
            )) : <Empty>No notifications</Empty>}
          </Card>
          <Card title="Recent playbook runs">
            {runs?.runs.length ? runs.runs.slice(0, 6).map((r) => <RunView key={r.id} run={r} />) : <Empty>No runs yet</Empty>}
          </Card>
        </div>
      </div>
    </div>
  );
}
