import { createContext, FormEvent, ReactNode, StrictMode, useContext, useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, NavLink, Navigate, Route, Routes, useNavigate } from "react-router-dom";
import "./styles.css";
import { api, Stats } from "./api";
import Dashboard from "./pages/Dashboard";
import Cases from "./pages/Cases";
import CaseDetail from "./pages/CaseDetail";
import Alerts from "./pages/Alerts";
import Hunt from "./pages/Hunt";
import Detections from "./pages/Detections";
import Response from "./pages/Response";
import Phishing from "./pages/Phishing";
import Simulator from "./pages/Simulator";

// ------------------------------------------------------------ live context
export interface LiveAlert {
  id: number; rule_id: string; rule_title: string; level: string; score: number; case_id: number;
  entities: Record<string, string>; first_seen: string; received: number;
}
// "live" = this instance watches a real host: no simulator, calmer refresh
type Mode = "live" | "demo" | null;
interface LiveState { connected: boolean; feed: LiveAlert[]; tick: number; live: any; mode: Mode }
const LiveCtx = createContext<LiveState>({ connected: false, feed: [], tick: 0, live: null, mode: null });
export const useLive = () => useContext(LiveCtx);

function LiveProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<LiveState>({ connected: false, feed: [], tick: 0, live: null, mode: null });
  const retry = useRef<number>();
  const refreshMs = useRef(1000);

  useEffect(() => {
    api.get<{ mode: Mode }>("/api/health").then((h) => {
      if (h.mode === "live") refreshMs.current = 5000; // logs arrive all the time - no need to redraw every second
      setState((s) => ({ ...s, mode: h.mode }));
    }).catch(() => undefined);
  }, []);

  useEffect(() => {
    let ws: WebSocket | null = null;
    let closed = false;
    let pending = false;
    const connect = () => {
      const proto = location.protocol === "https:" ? "wss" : "ws";
      ws = new WebSocket(`${proto}://${location.host}/ws`);
      ws.onopen = () => setState((s) => ({ ...s, connected: true }));
      ws.onclose = () => {
        setState((s) => ({ ...s, connected: false }));
        if (!closed) retry.current = window.setTimeout(connect, 2000);
      };
      ws.onmessage = (msg) => {
        const m = JSON.parse(msg.data);
        if (m.type === "alert") {
          setState((s) => ({ ...s, feed: [{ ...m.data, received: Date.now() }, ...s.feed].slice(0, 60) }));
        } else if (m.type === "ingest" && !pending) {
          // coalesce bursts of ingest notifications into one refresh
          pending = true;
          setTimeout(() => { pending = false; setState((s) => ({ ...s, tick: s.tick + 1 })); }, refreshMs.current);
        } else if (m.type === "live") {
          setState((s) => ({ ...s, live: m.data }));
        }
      };
    };
    connect();
    return () => { closed = true; window.clearTimeout(retry.current); ws?.close(); };
  }, []);

  return <LiveCtx.Provider value={state}>{children}</LiveCtx.Provider>;
}

// ------------------------------------------------------------------ layout
const I = {
  dash: <path d="M3 13h8V3H3zm10 8h8V11h-8zM3 21h8v-6H3zm10-18v6h8V3z" />,
  cases: <path d="M10 4H4a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-8z" />,
  alerts: <path d="M12 22a2 2 0 0 0 2-2h-4a2 2 0 0 0 2 2zm6-6V11a6 6 0 0 0-5-5.9V4a1 1 0 1 0-2 0v1.1A6 6 0 0 0 6 11v5l-2 2v1h16v-1z" />,
  hunt: <path d="M15.5 14h-.8l-.3-.3A6.5 6.5 0 1 0 14 15.5l.3.3v.8l5 5 1.5-1.5zm-6 0A4.5 4.5 0 1 1 14 9.5 4.5 4.5 0 0 1 9.5 14z" />,
  det: <path d="M12 2 4 5v6c0 5 3.4 9.7 8 11 4.6-1.3 8-6 8-11V5zm-1 14-4-4 1.4-1.4L11 13.2l5.6-5.6L18 9z" />,
  resp: <path d="M13 2 3 14h7l-1 8 10-12h-7z" />,
  phish: <path d="M20 4H4a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2zm0 4-8 5-8-5V6l8 5 8-5z" />,
  sim: <path d="M8 5v14l11-7z" />,
};
const Icon = ({ d }: { d: ReactNode }) => <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden>{d}</svg>;

function Layout({ children }: { children: ReactNode }) {
  const { connected, tick, mode } = useLive();
  const [stats, setStats] = useState<Stats | null>(null);
  const [q, setQ] = useState("");
  const nav = useNavigate();

  useEffect(() => {
    api.get<Stats>("/api/stats").then(setStats).catch(() => undefined);
  }, [tick]);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    nav(`/hunt?q=${encodeURIComponent(q)}`);
  };

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <svg className="brand-mark" viewBox="0 0 32 32" aria-hidden>
            <circle cx="16" cy="16" r="14" fill="#101418" stroke="#338ced" strokeWidth="2.5" />
            <path d="M5 16c3-5.5 7-8 11-8s8 2.5 11 8c-3 5.5-7 8-11 8s-8-2.5-11-8z" fill="none" stroke="#338ced" strokeWidth="2" />
            <circle cx="16" cy="16" r="4" fill="#338ced" />
          </svg>
          <div>
            <div className="brand-name">NIGHTWATCH</div>
            <div className="brand-sub">SIEM + SOAR</div>
          </div>
        </div>
        <nav className="nav">
          <NavLink to="/" end><Icon d={I.dash} />Overview</NavLink>
          <NavLink to="/cases"><Icon d={I.cases} />Cases
            {stats && stats.critical_open_cases > 0 && <span className="nav-count">{stats.critical_open_cases}</span>}
          </NavLink>
          <NavLink to="/alerts"><Icon d={I.alerts} />Alerts</NavLink>
          <NavLink to="/hunt"><Icon d={I.hunt} />Threat Hunting</NavLink>
          <NavLink to="/detections"><Icon d={I.det} />Detections</NavLink>
          <NavLink to="/response"><Icon d={I.resp} />Response</NavLink>
          <NavLink to="/phishing"><Icon d={I.phish} />Phishing Analyzer</NavLink>
          {mode === "demo" && <NavLink to="/simulator"><Icon d={I.sim} />Attack Simulator</NavLink>}
        </nav>
        <div className="sidebar-foot">
          {stats ? <>{stats.events.toLocaleString()} events · {stats.coverage.techniques_covered} ATT&CK techniques covered</> : "Connecting..."}
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          <form onSubmit={submit}>
            <input type="search" placeholder='Hunt: source.ip:203.0.113.45 AND event.action:ssh_login' value={q}
                   onChange={(e) => setQ(e.target.value)} aria-label="Hunting query" />
          </form>
          <span className="spacer" />
          <span className={`live-dot ${connected ? "on" : ""}`}>{connected ? "Live feed connected" : "Live feed offline"}</span>
        </header>
        {children}
      </div>
    </div>
  );
}

function App() {
  return (
    <BrowserRouter>
      <LiveProvider>
        <Layout>
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/cases" element={<Cases />} />
            <Route path="/cases/:id" element={<CaseDetail />} />
            <Route path="/alerts" element={<Alerts />} />
            <Route path="/hunt" element={<Hunt />} />
            <Route path="/detections" element={<Detections />} />
            <Route path="/response" element={<Response />} />
            <Route path="/phishing" element={<Phishing />} />
            <Route path="/simulator" element={<Simulator />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Layout>
      </LiveProvider>
    </BrowserRouter>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
