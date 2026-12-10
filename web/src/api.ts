// Thin typed client for the Nightwatch REST API.

export type Level = "informational" | "low" | "medium" | "high" | "critical";
export type NwEvent = Record<string, any> & { _id: number; "@timestamp": string };

export interface Alert {
  id: number;
  rule_id: string;
  rule_title: string;
  kind: string;
  level: Level;
  score: number;
  status: string;
  first_seen: string;
  last_seen: string;
  count: number;
  entities: Record<string, string>;
  techniques: string[];
  tactics: string[];
  event_ids: number[];
  details: Record<string, any>;
  enrichment?: Enrichment;
  case_id: number | null;
  events?: NwEvent[];
  rule?: Rule | null;
}

export interface Ioc {
  value: string;
  type: string;
  verdict: string;
  score: number;
  summary?: string;
  sources?: { provider: string; verdict: string; score: number; summary: string }[];
}

export interface Asset {
  name: string;
  ip: string;
  os: string;
  role: string;
  owner: string;
  criticality: string;
}

export interface Enrichment {
  iocs: Record<string, Ioc>;
  assets: Asset[];
  risk: { base: number; intel_bonus: number; asset_bonus: number; score: number; worst_verdict: string; asset_criticality: string };
}

export interface Note { id: number; author: string; kind: string; body: string; created_at: string }
export interface PlaybookStep { step: number; id: string; action: string; status: string; output: string }
export interface PlaybookRun {
  id: number; playbook_id: string; playbook: string; alert_id: number; case_id: number;
  status: string; steps: PlaybookStep[]; started_at: string; finished_at: string;
}
export interface Containment {
  id: number; action: string; target: string; status: string; reason: string;
  case_id: number | null; created_at: string; expires_at: string | null; reverted_at: string | null;
  enforcement?: string | null; enforcement_detail?: string | null; enforced_at?: string | null;
}

export interface Case {
  id: number;
  title: string;
  status: string;
  level: Level;
  score: number;
  assignee: string | null;
  first_seen: string;
  last_seen: string;
  entities: { ips?: string[]; hosts?: string[]; users?: string[] };
  techniques: string[];
  tactics: string[];
  sla_due: string | null;
  resolution: string | null;
  created_at: string;
  updated_at: string;
  alert_count?: number;
  alerts?: Alert[];
  notes?: Note[];
  playbook_runs?: PlaybookRun[];
  containment?: Containment[];
  events?: NwEvent[];
  event_total?: number;
  iocs?: Ioc[];
  assets?: Asset[];
}

export interface Rule {
  id: string; name: string | null; title: string; kind: string; description: string; level: Level;
  status: string; author: string; tags: string[]; techniques: string[]; tactics: string[];
  references: string[]; falsepositives: string[]; enabled: boolean; suppressed: boolean;
  alerts?: number; detections?: number; last_alert?: string | null; yaml?: string;
  correlation_type?: string; rules?: string[]; group_by?: string[]; timespan?: number;
}

export interface Coverage { techniques_total: number; techniques_covered: number; coverage_pct: number; per_tactic: Record<string, number> }

export interface Stats {
  events: number; first_event: string | null; last_event: string | null; alerts: number;
  alerts_by_level: Record<string, number>; detections: number; cases_by_status: Record<string, number>;
  open_cases: number; critical_open_cases: number; events_by_source: Record<string, number>;
  top_rules: { rule_id: string; rule_title: string; level: Level; alerts: number; detections: number }[];
  top_source_ips: { ip: string; alerts: number; max_score: number }[];
  timeline: { t: string; events: number; low: number; medium: number; high: number; critical: number }[];
  coverage: Coverage; containment_active: number; containment_pending: number; noise_reduction: number;
}

export interface Scenario {
  id: string; title: string; summary: string; attacker_ips: string[]; techniques: string[];
  expected_rules: string[]; duration_minutes: number;
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const init: RequestInit = { method, headers: {} };
  if (body instanceof FormData) {
    init.body = body;
  } else if (body !== undefined) {
    init.body = JSON.stringify(body);
    (init.headers as Record<string, string>)["Content-Type"] = "application/json";
  }
  const res = await fetch(path, init);
  const text = await res.text();
  if (!res.ok) {
    let msg = text;
    try {
      const j = JSON.parse(text);
      msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail ?? j);
    } catch {
      /* plain text error */
    }
    throw new ApiError(res.status, msg || res.statusText);
  }
  const type = res.headers.get("content-type") || "";
  return (type.includes("json") ? JSON.parse(text) : text) as T;
}

export const api = {
  get: <T,>(path: string) => request<T>("GET", path),
  post: <T,>(path: string, body?: unknown) => request<T>("POST", path, body ?? {}),
  patch: <T,>(path: string, body: unknown) => request<T>("PATCH", path, body),
  upload: <T,>(path: string, form: FormData) => request<T>("POST", path, form),
};

export function qs(params: Record<string, string | number | boolean | undefined | null>): string {
  const p = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== "") p.set(k, String(v));
  });
  const s = p.toString();
  return s ? `?${s}` : "";
}
