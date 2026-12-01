// Thin client for the TwinProof backend on the UNO Q (same origin; Vite proxies /api in development).

export type Verdict = "NORMAL" | "SUSPICIOUS" | "CONFIRMED_EVIL_TWIN";
export type Mode = "live" | "simulated";

export interface TPEvent {
  seq: number; event_id: string; t: number; event_type: string; severity: string; verdict: Verdict | null;
  ssid: string | null; bssid: string | null; channel: number | null; rssi: number | null; detection_timestamp: number;
  sensor_id: string | null; evidence: EvidenceLite[] | null; verification_status: string | null; confidence: string | null;
  acknowledgement_status: string | null; incident_id: string | null; alarm_id: string | null; mode: Mode | null;
  message: string | null; data: any;
}
export interface EvidenceLite { code: string; title: string; severity: string; category?: string; detail?: string }
export interface Evidence extends EvidenceLite {
  detail: string; category: "identity" | "configuration" | "physical" | "active"; expected: any; observed: any;
  sensors: string[]; first_seen: number; data: any;
}
export interface Status {
  level: Verdict; mode: Mode; silenced: boolean; trusted_aps: number; approved_total: number; suspicious: number; confirmed: number;
  open_incidents: number; sensors_active: number; sensors_total: number; latest_event: TPEvent | null; uptime_s: number;
  observations: number; dropped: number; learning: { started: number; seconds: number } | null; source_error: string | null;
  protected: string[]; auto_verify: boolean; canary_busy: boolean; seq: number; server_time: number; job: Job | null;
}
export interface APRow {
  bssid: string; ssid: string; channel: number | null; security: string; best_rssi: number | null; rssi: Record<string, number>;
  approved: boolean; label: string | null; verdict: Verdict; classification: string; strength: string; evidence_count: number;
  last_seen_s: number; first_seen: number; beacons: number; sensors: string[]; incident_id: string | null; mode: Mode; stale: boolean;
}
export interface Sensor {
  id: string; label: string; kind?: string; position?: number[]; status: string; channel?: number | null; port?: string | null;
  fw?: string; heartbeat_age_s?: number | null; last_obs_age_s?: number | null; frames?: number; protected_frames?: number;
  error?: string | null; mode?: Mode; other_aps_seen?: number; kept?: number;
}
export interface Verification {
  id: string; bssid: string; ssid: string; security: string; mode: Mode; status: string; result: string | null; summary: string;
  expected: any; observed: any; started: number | null; finished: number | null; duration_s: number | null; log: string[];
  phases: { name: string; detail: string }[]; trigger?: string;
}
export interface Incident {
  id: string; bssid: string; ssid: string; opened: number; updated: number; verdict: Verdict; max_verdict: Verdict;
  classification: string; strength: string; classes?: string[]; evidence: Evidence[]; codes: string[]; verification: Verification | null;
  ack: { t: number; via: string; by: string } | null; resolved: { t: number; reason: string; how: string } | null;
  channel: number | null; rssi: Record<string, number> | null; sensors: string[]; mode: Mode;
  timeline: { t: number; kind: string; text: string; severity?: string; verdict?: string; result?: string }[];
  alarms: { id: string; t: number; verdict: Verdict }[]; evidence_pcap: number | false; snapshot: boolean;
  latency: Record<string, number>;
}
export interface Track { id: number; tsf_s: number; uptime_h: number; beacons_30s: number; last_seen_s: number }
export interface APDetail {
  ap: { bssid: string; ssid: string; first_seen: number; last_seen: number; beacons: number; channel: number | null; mode: Mode;
    identity: { security: string; ie_sig: string; rsn_hash: string; beacon_interval: number; channels: number[]; rates: string;
      vendor: string; country: string; phy: string; sec_detail: any };
    rssi: Record<string, number>; best_rssi: number | null;
    sensors: Record<string, { n: number; last_s: number; channels: Record<string, number>; rate_per_s: number | null; tracks: Track[]; seq_counters: number }>;
    skew: Record<string, Record<string, { ppm: number; se_ppm: number; n: number; span_s: number; resid_us: number }>> };
  assessment: { verdict: Verdict; classification: string; strength: string; classes: string[]; approved: boolean; evidence: Evidence[] } | null;
  expected: any; expected_is_self: boolean; network: any; rssi_history: Record<string, [number, number][]>;
  rf_score: { bssid: string; d: number; p: number; dof: number; sensors: string[]; delta_db: Record<string, number> } | null;
  verification: Verification | null; incident_id: string | null; deauth_10s: number; model: any;
}
export interface Check { id: string; group: string; label: string; status: "ok" | "warn" | "fail" | "off" | "sim"; detail: string; hint: string; data: any; uses: string }
export interface JobEvent { seq: number; t: number; time: string; stage: string; state: "start" | "progress" | "done" | "error" | "info"; message: string; data?: any }
export interface Job { id: string; kind: string; title: string; status: "running" | "done" | "error"; events: JobEvent[]; result: any;
  error: { code: string; message: string; hint: string } | null; started: number }
export interface Scenario { id: string; title: string; short: string; setup: string; expect: string; physical: boolean; profile?: string }
export interface Run {
  id: string; scenario: string; title: string; mode: Mode; started: number; finished: number; duration_s: number; truth: Record<string, string>;
  outcome: Record<string, string>; latency: Record<string, number>; alarms_on_trusted: number; pass: boolean;
}
export interface Stat { n: number; min: number; median: number; max: number; mean: number; values: number[] }
export interface ModeMetrics {
  runs: number; attack_runs: number; detected: number; detection_rate: number | null; benign_runs: number; false_alarm_runs: number;
  false_alarms: number; confirmations: number; confirm_runs: number; detect_latency_s: Stat | null; detect_from_switch_on_s: Stat | null;
  verify_duration_s: Stat | null; confirm_after_suspicious_s: Stat | null; by_scenario: Record<string, { runs: number; passed: number }>;
}

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public hint = "") { super(message); }
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  let r: Response;
  try {
    r = await fetch(path, { ...init, headers: { "Content-Type": "application/json", ...(init?.headers || {}) } });
  } catch {
    throw new ApiError(0, "backend_unavailable", "TwinProof on the UNO Q is not reachable.", "Check the board is on and the backend service is running.");
  }
  if (!r.ok) {
    let body: any = {};
    try { body = await r.json(); } catch { /* not JSON */ }
    throw new ApiError(r.status, body.code || String(r.status), body.message || r.statusText, body.hint || "");
  }
  return r.json() as Promise<T>;
}
const post = <T,>(p: string, b?: unknown) => req<T>(p, { method: "POST", body: JSON.stringify(b ?? {}) });

export const api = {
  status: () => req<Status>("/api/status"),
  config: () => req<any>("/api/config"),
  aps: () => req<APRow[]>("/api/aps"),
  ap: (b: string) => req<APDetail>(`/api/aps/${b}`),
  sensors: () => req<Sensor[]>("/api/sensors"),
  hardware: () => req<{ checks: Check[]; t: number; mode: Mode }>("/api/hardware"),
  events: (n = 300) => req<TPEvent[]>(`/api/events?n=${n}`),
  incidents: () => req<Incident[]>("/api/incidents"),
  incident: (id: string) => req<Incident>(`/api/incidents/${id}`),
  ack: (id: string, via = "dashboard") => post<Incident>(`/api/incidents/${id}/ack`, { via }),
  ackAll: (via = "dashboard") => post<Status>("/api/incidents/ack-all", { via }),
  resolve: (id: string) => post<Incident>(`/api/incidents/${id}/resolve`),
  baseline: () => req<any>("/api/baseline"),
  learn: (seconds: number) => post<Job>("/api/baseline/learn", { seconds, auto_approve: true }),
  approve: (bssid: string, label = "") => post<any>("/api/baseline/approve", { bssid, label }),
  unapprove: (bssid: string) => req<any>(`/api/baseline/${bssid}`, { method: "DELETE" }),
  clearBaseline: () => post<any>("/api/baseline/clear"),
  verify: (bssid: string) => post<Verification>(`/api/verify/${bssid}`),
  verifications: () => req<{ current: Verification[]; history: Verification[] }>("/api/verifications"),
  scenarios: () => req<{ scenarios: Scenario[]; mode: Mode; profiles: string[] }>("/api/scenarios"),
  runScenario: (id: string) => post<Job>(`/api/scenarios/${id}/run`),
  lab: () => req<Record<string, any>>("/api/lab"),
  labReset: () => post<any>("/api/lab/reset"),
  labProfile: (role: string, profile: string | null) => post<any>("/api/lab/profile", { role, profile }),
  runs: () => req<Run[]>("/api/runs"),
  clearRuns: (mode?: Mode) => post<any>("/api/runs/clear", { mode }),
  metrics: () => req<Record<Mode, ModeMetrics> & { model: any; pipeline: any }>("/api/metrics"),
  job: (id: string) => req<Job>(`/api/jobs/${id}`),
  cancelJob: () => post<any>("/api/jobs/cancel"),
  setMode: (mode: Mode) => post<Status>("/api/mode", { mode }),
  settings: (s?: Record<string, unknown>) => (s ? post<any>("/api/settings", s) : req<any>("/api/settings")),
  alertTest: (verdict: Verdict = "SUSPICIOUS", via = "dashboard") => post<TPEvent>("/api/alerts/test", { verdict, via }),
};

/** Follow a job's events over SSE; falls back to polling if EventSource fails. */
export function followJob(id: string, onEvent: (e: JobEvent) => void, onEnd: (j: Job) => void): () => void {
  let closed = false;
  let seen = -1;
  const es = new EventSource(`/api/jobs/${id}/events`);
  const deliver = (e: JobEvent) => { if (e.seq > seen) { seen = e.seq; onEvent(e); } };
  es.onmessage = (m) => deliver(JSON.parse(m.data));
  es.addEventListener("end", (m) => { closed = true; es.close(); onEnd(JSON.parse((m as MessageEvent).data)); });
  es.onerror = () => {
    if (closed) return;
    es.close();
    const poll = async () => {
      while (!closed) {
        try {
          const j = await api.job(id);
          j.events.forEach(deliver);
          if (j.status !== "running") { closed = true; onEnd(j); return; }
        } catch { /* backend restarting */ }
        await new Promise((r) => setTimeout(r, 600));
      }
    };
    poll();
  };
  return () => { closed = true; es.close(); };
}

export const fmt = {
  time: (t: number) => new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }),
  dateTime: (t: number) => new Date(t * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "medium" }),
  ago: (s: number | null | undefined) => (s == null ? "-" : s < 1.5 ? "now" : s < 60 ? `${s.toFixed(0)} s ago` : `${(s / 60).toFixed(0)} min ago`),
  dbm: (v: number | null | undefined) => (v == null ? "-" : `${v.toFixed(0)} dBm`),
  verdict: (v: string | null | undefined) => ({ CONFIRMED_EVIL_TWIN: "Confirmed evil twin", SUSPICIOUS: "Suspicious", NORMAL: "Normal" } as Record<string, string>)[v ?? ""] ?? (v ?? "").replace(/_/g, " ").toLowerCase(),
  pct: (v: number | null | undefined) => (v == null ? "-" : `${(v * 100).toFixed(0)} %`),
};

export const SENSOR_NAMES: Record<string, string> = { "unoq-alfa": "UNO Q (AWUS1900)", "esp32-a": "Sensor A", "esp32-b": "Sensor B" };
export const sensorName = (id: string) => SENSOR_NAMES[id] ?? id;
