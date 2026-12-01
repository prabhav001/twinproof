import type { Evidence, EvidenceLite, JobEvent, Mode, Verdict } from "../lib/api";
import { fmt, sensorName } from "../lib/api";

export type LampColor = "green" | "yellow" | "red" | "blue" | "teal" | "grey";

export function Lamp({ color, pulse }: { color: LampColor; pulse?: boolean }) {
  return <span className={`lamp ${color} ${pulse ? "pulse" : ""}`} aria-hidden />;
}

/** Small sentence-case caption.  `idx` is accepted for compatibility and ignored (no codes or numbering). */
export function Eyebrow({ children }: { idx?: string; children: React.ReactNode }) {
  return <span className="eyebrow">{children}</span>;
}

export const verdictColor = (v: Verdict | string | null | undefined): LampColor =>
  v === "CONFIRMED_EVIL_TWIN" ? "red" : v === "SUSPICIOUS" ? "blue" : v === "NORMAL" ? "green" : "grey";

export function VerdictBadge({ v, big }: { v: Verdict | string | null | undefined; big?: boolean }) {
  const cls = v === "CONFIRMED_EVIL_TWIN" ? "adv" : v === "SUSPICIOUS" ? "sus" : v === "NORMAL" ? "clean" : "";
  const text = v === "CONFIRMED_EVIL_TWIN" ? "Confirmed evil twin" : v === "SUSPICIOUS" ? "Suspicious" : v === "NORMAL" ? "Normal" : v ?? "-";
  return (
    <span className={`chip ${cls}`} style={big ? { height: 32, fontSize: 14, padding: "0 12px", fontWeight: 600 } : undefined}>{text}</span>
  );
}

/** The examiner's stamp: the one bold element of the interface.  Re-inks (one short motion) when the verdict changes. */
export function VerdictStamp({ v, note }: { v: Verdict | string | null | undefined; note?: string }) {
  const cls = v === "CONFIRMED_EVIL_TWIN" ? "bad" : v === "SUSPICIOUS" ? "sus" : "ok";
  const word = v === "CONFIRMED_EVIL_TWIN" ? "Evil twin" : v === "SUSPICIOUS" ? "Suspect" : "Verified";
  return <span key={String(v)} className={`vstamp thump ${cls}`} role="img" aria-label={`Verdict: ${word}`}>{word}{note && <small>{note}</small>}</span>;
}

export function ModeStamp({ mode }: { mode: Mode | null | undefined }) {
  if (mode === "simulated") return <span className="stamp replay" title="Frames and sensor data are synthesised by the simulated RF environment">Simulated RF</span>;
  if (mode === "live") return <span className="stamp live">Live RF capture</span>;
  return null;
}

export const SEV_COLOR: Record<string, string> = {
  critical: "var(--bad)", high: "#c2410c", medium: "var(--caution)", low: "var(--live)", info: "var(--ink-4)",
};
export const CAT_LABEL: Record<string, string> = {
  identity: "Identity", configuration: "Configuration", physical: "Physical layer", active: "Active verification",
};

export function SevPill({ s }: { s: string }) {
  return <span className="sev" style={{ color: SEV_COLOR[s], borderColor: SEV_COLOR[s] }}>{s}</span>;
}

function show(v: any): string {
  if (v == null) return "-";
  if (typeof v === "string" || typeof v === "number") return String(v);
  if (Array.isArray(v)) return v.map(show).join(", ");
  return Object.entries(v).filter(([, x]) => x != null).map(([k, x]) => `${k}: ${typeof x === "object" ? JSON.stringify(x) : x}`).join(", ");
}

export function EvidenceList({ items, compact }: { items: (Evidence | EvidenceLite)[]; compact?: boolean }) {
  if (!items?.length) return <div className="mute small">No evidence: the observations match the baseline.</div>;
  return (
    <ol className="evlist">
      {items.map((e) => {
        const full = e as Evidence;
        return (
          <li key={e.code} className={`ev sev-${e.severity}`}>
            <div className="row" style={{ gap: 8, alignItems: "baseline" }}>
              <SevPill s={e.severity} />
              {full.category && <span className="xs mono mute">{CAT_LABEL[full.category] ?? full.category}</span>}
              <span className="spacer" />
              <span className="xs mute">{e.code}</span>
            </div>
            <div className="ev-title">{e.title}</div>
            {!compact && full.detail && <div className="small mute" style={{ marginTop: 3 }}>{full.detail}</div>}
            {!compact && (full.expected != null || full.observed != null) && (
              <dl className="kv" style={{ marginTop: 6 }}>
                {full.expected != null && <><dt>expected</dt><dd>{show(full.expected)}</dd></>}
                {full.observed != null && <><dt>observed</dt><dd>{show(full.observed)}</dd></>}
              </dl>
            )}
            {!compact && full.sensors?.length ? <div className="xs mono mute" style={{ marginTop: 4 }}>seen by {full.sensors.map(sensorName).join(", ")}</div> : null}
          </li>
        );
      })}
    </ol>
  );
}

interface StageState { id: string; label: string; state: "wait" | "run" | "done" | "err"; msg?: string; t?: number }

export function deriveStages(events: JobEvent[]): StageState[] {
  const plan = events.find((e) => e.stage === "plan")?.data?.stages as [string, string][] | undefined;
  if (!plan) return [];
  const st: StageState[] = plan.map(([id, label]) => ({ id, label, state: "wait" }));
  const idx = (id: string) => st.findIndex((s) => s.id === id || (id.startsWith(s.id + "-")));
  for (const e of events) {
    const k = idx(e.stage);
    if (k >= 0) {
      if (e.state === "start" || e.state === "progress") { if (st[k].state !== "done") st[k].state = "run"; }
      if (e.state === "done" && e.stage === st[k].id) st[k].state = "done";
      if (e.state === "error") st[k].state = "err";
      st[k].msg = e.message;
      st[k].t = e.t;
    }
    if (e.stage === "error") {
      const running = st.find((s) => s.state === "run") ?? st.find((s) => s.state === "wait");
      if (running) { running.state = "err"; running.msg = e.message; }
    }
  }
  return st;
}

export function StageList({ events }: { events: JobEvent[] }) {
  const stages = deriveStages(events);
  if (!stages.length) return null;
  return (
    <ol className="stages">
      {stages.map((s, i) => (
        <li key={s.id} className={`stage ${s.state}`}>
          <span className="dot">{s.state === "run" ? <span className="spin" /> : s.state === "done" ? "✓" : s.state === "err" ? "!" : i + 1}</span>
          <div>
            <div className="lbl">{s.label}</div>
            {s.msg && <div className="msg">{s.msg}</div>}
          </div>
          <span className="tm">{s.t !== undefined && s.state !== "wait" ? `${s.t.toFixed(1)}s` : ""}</span>
        </li>
      ))}
    </ol>
  );
}

export function ErrorBanner({ err, onClose }: { err: { message: string; hint?: string; code?: string } | null; onClose?: () => void }) {
  if (!err) return null;
  return (
    <div className="banner err fade-in" role="alert">
      <span style={{ fontWeight: 700 }}>!</span>
      <div style={{ flex: 1 }}>
        <b>{err.message}</b>
        {err.hint && <div style={{ marginTop: 4 }}>{err.hint}</div>}
        {err.code && <div className="mono xs" style={{ marginTop: 4, opacity: 0.75 }}>code: {err.code}</div>}
      </div>
      {onClose && <button className="btn ghost sm" onClick={onClose} aria-label="Dismiss">✕</button>}
    </div>
  );
}

/** Mark: a network seal and its offset forgery. */
export function Logo({ size = 28 }: { size?: number }) {
  return (
    <svg className="brand-mark" viewBox="0 0 28 28" width={size} height={size} aria-hidden>
      <rect x="7.5" y="7.5" width="18" height="18" fill="none" stroke="#b0142c" strokeWidth="2" />
      <rect x="2" y="2" width="18" height="18" fill="#1f2847" />
      <path d="M6.2 9.6a8 8 0 0 1 9.6 0M8.2 12.4a4.6 4.6 0 0 1 5.6 0" stroke="#e8ede8" strokeWidth="1.6" fill="none" />
      <rect x="9.9" y="14.6" width="2.2" height="2.2" fill="#e8ede8" />
    </svg>
  );
}

export function Timeline({ items }: { items: { t: number; text: string; kind: string; severity?: string; verdict?: string }[] }) {
  return (
    <ol className="tl">
      {items.map((it, i) => (
        <li key={i} className={`tl-item k-${it.kind}`}>
          <span className="tl-t mono">{fmt.time(it.t)}</span>
          <span className="tl-dot" style={{ background: it.verdict ? `var(--${it.verdict === "CONFIRMED_EVIL_TWIN" ? "bad" : it.verdict === "SUSPICIOUS" ? "sus" : "ok"})` : it.severity ? SEV_COLOR[it.severity] : "var(--ink-4)" }} />
          <span className="tl-text">{it.text}</span>
        </li>
      ))}
    </ol>
  );
}

export const CLASS_LABEL: Record<string, string> = {
  trusted: "Trusted AP", observing: "Collecting beacons", suspected_twin: "Suspected evil twin", rogue_ap: "Rogue AP (backed by our RADIUS)",
  anomalous_trusted: "Trusted BSSID behaving abnormally", evil_twin: "Evil twin (proven)", cloned_bssid: "Cloned BSSID (proven)",
};

const CANARY_TEXT: Record<string, string> = {
  cert_mismatch: "certificate is not ours",
  ca_untrusted: "certificate signed by an unknown CA",
  cert_pinned_ok: "certificate matches the pinned lab cert",
  unreachable: "could not reach the access point",
  inconclusive: "inconclusive",
  running: "running",
};
export function canaryText(r: string | null | undefined): string {
  if (!r) return "pending";
  return CANARY_TEXT[r] ?? r.replace(/_/g, " ");
}
