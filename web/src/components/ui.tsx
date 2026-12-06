import { Fragment, ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { api, NwEvent } from "../api";

// ----------------------------------------------------------------- data hook
export function useApi<T>(path: string | null, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const seq = useRef(0);

  const load = useCallback(async () => {
    if (!path) return;
    const id = ++seq.current;
    setLoading(true);
    try {
      const d = await api.get<T>(path);
      if (id === seq.current) {
        setData(d);
        setError(null);
      }
    } catch (e) {
      if (id === seq.current) setError((e as Error).message);
    } finally {
      if (id === seq.current) setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, ...deps]);

  useEffect(() => {
    load();
  }, [load]);

  return { data, error, loading, reload: load, setData };
}

// ------------------------------------------------------------------ formats
export function fmtTime(iso?: string | null, withDate = true): string {
  if (!iso) return "-";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  const time = d.toLocaleTimeString("en-GB", { hour12: false });
  if (!withDate) return time;
  return `${d.toLocaleDateString("en-GB", { day: "2-digit", month: "short" })} ${time}`;
}

export function fmtAgo(iso?: string | null): string {
  if (!iso) return "-";
  const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 0) return "in " + fmtDuration(-s);
  if (s < 60) return `${s}s ago`;
  return fmtDuration(s) + " ago";
}

export function fmtDuration(s: number): string {
  if (s < 60) return `${Math.round(s)}s`;
  if (s < 3600) return `${Math.round(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.round((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}

export function fmtNum(n?: number | null): string {
  if (n === undefined || n === null) return "-";
  return n.toLocaleString("en-US");
}

// ------------------------------------------------------------------- badges
export function Severity({ level }: { level: string }) {
  return <span className={`badge sev sev-${level}`}>{level === "informational" ? "info" : level}</span>;
}

export function Status({ value }: { value: string }) {
  return <span className={`badge status-${value}`}>{value.replace(/_/g, " ")}</span>;
}

export function Verdict({ value }: { value: string }) {
  return <span className={`badge verdict-${value}`}>{value.replace(/_/g, " ")}</span>;
}

export function Tech({ id }: { id: string }) {
  return (
    <a className="tech" href={`https://attack.mitre.org/techniques/${id.replace(".", "/")}/`} target="_blank"
       rel="noreferrer" title="Open in MITRE ATT&CK">
      {id}
    </a>
  );
}

export function scoreColor(score: number): string {
  if (score >= 85) return "var(--sev-critical)";
  if (score >= 65) return "var(--sev-high)";
  if (score >= 40) return "var(--sev-medium)";
  return "var(--sev-low)";
}

export function Score({ value }: { value: number }) {
  return (
    <span className="score" title={`Risk score ${value}/100`}>
      <span className="score-bar"><span style={{ width: `${value}%`, background: scoreColor(value) }} /></span>
      {value}
    </span>
  );
}

// ---------------------------------------------------------------- layout bits
export function Card({ title, sub, actions, children, className = "" }: {
  title?: ReactNode; sub?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string;
}) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && (
        <div className="card-head">
          <div>
            {title && <h2>{title}</h2>}
            {sub && <div className="sub">{sub}</div>}
          </div>
          {actions && <div className="row">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

export function Loading() {
  return <div className="empty">Loading...</div>;
}

export function ErrorBox({ error }: { error: string | null }) {
  return error ? <div className="error">{error}</div> : null;
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

export function Drawer({ onClose, children }: { onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const h = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [onClose]);
  return (
    <>
      <div className="drawer-backdrop" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-modal="true">
        <div className="row"><span className="spacer" /><button className="btn ghost" onClick={onClose}>Close (Esc)</button></div>
        {children}
      </aside>
    </>
  );
}

export function Json({ value }: { value: unknown }) {
  return <pre className="json">{JSON.stringify(value, null, 2)}</pre>;
}

export function Toggle({ on, onChange, label }: { on: boolean; onChange: (v: boolean) => void; label: string }) {
  return (
    <button type="button" role="switch" aria-checked={on} aria-label={label}
            className={`toggle ${on ? "on" : ""}`} onClick={(e) => { e.stopPropagation(); onChange(!on); }} />
  );
}

// ------------------------------------------------------------------- events
const SUMMARY_FIELDS = ["event.action", "event.outcome", "user.name", "source.ip", "destination.ip",
  "process.command_line", "url.original", "rule.name", "dns.question.name", "file.path"];

// Text formats read well raw; JSON and auditd (hex-encoded args) get a field summary.
const RAW_READABLE = ["syslog", "web"];

export function eventSummary(e: NwEvent): string {
  const parts: string[] = [];
  for (const f of SUMMARY_FIELDS) {
    if (e[f] !== undefined && e[f] !== null && e[f] !== "") parts.push(`${f.split(".").pop()}=${e[f]}`);
  }
  return parts.join("  ");
}

export function EventTable({ events, compact = false }: { events: NwEvent[]; compact?: boolean }) {
  const [open, setOpen] = useState<number | null>(null);
  if (!events.length) return <Empty>No events</Empty>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Time</th>
            <th>Source</th>
            <th>Host</th>
            {!compact && <th>Action</th>}
            <th>Details</th>
          </tr>
        </thead>
        <tbody>
          {events.map((e) => (
            <Fragment key={e._id}>
              <tr className="clickable" onClick={() => setOpen(open === e._id ? null : e._id)}>
                <td className="mono" style={{ whiteSpace: "nowrap" }}>{fmtTime(e["@timestamp"])}</td>
                <td><span className="badge">{e["log.source"]}</span></td>
                <td>{e["host.name"] ?? "-"}</td>
                {!compact && (
                  <td style={{ whiteSpace: "nowrap" }}>
                    {e["event.action"]}
                    {e["event.outcome"] === "failure" && <span className="muted"> (failure)</span>}
                  </td>
                )}
                <td className="mono truncate" title={e.message}>{RAW_READABLE.includes(e["log.source"]) && e.message ? e.message : eventSummary(e)}</td>
              </tr>
              {open === e._id && (
                <tr>
                  <td colSpan={compact ? 4 : 5}><Json value={e} /></td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
    </div>
  );
}
