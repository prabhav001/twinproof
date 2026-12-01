import { useEffect, useState } from "react";
import { api, fmt, sensorName, type APRow, type Incident } from "../lib/api";
import { useTP } from "../lib/store";
import { CLASS_LABEL, EvidenceList, Lamp, ModeStamp, Timeline, VerdictBadge, VerdictStamp } from "../components/common";
import { BenchMap } from "../components/Explainers";

export function useIncidents() {
  const { events } = useTP();
  const [list, setList] = useState<Incident[]>([]);
  const n = events.filter((e) => ["alarm", "evidence_added", "verification_result", "verification_started", "incident_resolved",
    "incident_acknowledged", "state_reset"].includes(e.event_type)).length;
  useEffect(() => { api.incidents().then(setList).catch(() => {}); }, [n]);
  useEffect(() => {
    const id = setInterval(() => api.incidents().then(setList).catch(() => {}), 5000);
    return () => clearInterval(id);
  }, []);
  return list;
}

export function StatusHero({ incidents }: { incidents: Incident[] }) {
  const { status } = useTP();
  const open = incidents.filter((i) => !i.resolved);
  const top = [...open].sort((a, b) => (b.verdict === "CONFIRMED_EVIL_TWIN" ? 1 : 0) - (a.verdict === "CONFIRMED_EVIL_TWIN" ? 1 : 0))[0];
  const lvl = status?.level ?? "NORMAL";
  const cls = lvl === "CONFIRMED_EVIL_TWIN" ? "hero-red" : lvl === "SUSPICIOUS" ? "hero-blue" : "hero-green";
  return (
    <div className={`status-hero ${cls}`}>
      <div>
        <div className="eyebrow">{status?.protected.join(", ") || "Protected network"}</div>
        <div className="hero-title">
          {lvl === "CONFIRMED_EVIL_TWIN" ? "An evil twin is broadcasting our network" : lvl === "SUSPICIOUS" ? "An unverified access point is using our name"
            : "Every access point matches the baseline"}
        </div>
        <div className="hero-sub">
          {top ? <>Access point <span className="mono">{top.bssid}</span> on channel {top.channel ?? "-"}. {CLASS_LABEL[top.classification] ?? top.classification}. {top.strength}.</>
            : status?.learning ? "Learning the trusted baseline." : status ? `${status.trusted_aps} of ${status.approved_total} approved access points on air.` : "Connecting to the UNO Q."}
        </div>
        <div className="row wrap" style={{ marginTop: 14, gap: 10 }}>
          {top && !top.ack && <button className="btn dark" onClick={() => api.ack(top.id)}>Acknowledge</button>}
          {top && top.ack && <span className="chip">Acknowledged on the {top.ack.via}</span>}
          {top && <a className="btn" href={`#/incident/${top.id}`}>Show evidence</a>}
          <ModeStamp mode={status?.mode} />
        </div>
      </div>
      <div className="hero-actions" style={{ paddingRight: 10 }}>
        <VerdictStamp v={lvl} note={top?.verification?.result === "cert_mismatch" ? "certificate is not ours" : lvl === "NORMAL" ? "baseline match" : undefined} />
      </div>
    </div>
  );
}

export function KPIs() {
  const { status } = useTP();
  const items = [
    { k: "Trusted APs", v: status ? `${status.trusted_aps}` : "-", s: status ? `of ${status.approved_total} approved` : "", c: "var(--clean-ink)" },
    { k: "Suspicious", v: status?.suspicious ?? "-", s: "unconfirmed anomalies", c: "var(--sus)" },
    { k: "Confirmed impostors", v: status?.confirmed ?? "-", s: "proven by canary or physics", c: "var(--adv-ink)" },
    { k: "Receivers", v: status ? `${status.sensors_active}/${status.sensors_total}` : "-", s: "AWUS1900 and two ESP32-S3", c: "var(--ink)" },
  ];
  return (
    <div className="grid g4 kpis">
      {items.map((it) => (
        <div key={it.k} className="panel kpi">
          <div className="metric"><span className="k">{it.k}</span><span className="v" style={{ color: it.c, fontSize: 38 }}>{it.v}</span></div>
          <div className="xs mute">{it.s}</div>
        </div>
      ))}
    </div>
  );
}

export function APTable({ rows, onPick }: { rows: APRow[]; onPick?: (b: string) => void }) {
  if (!rows.length) return <div className="mute small" style={{ padding: 16 }}>No access point on a protected SSID has been heard yet.</div>;
  return (
    <div className="tbl-wrap">
      <table className="tbl">
        <thead><tr><th>Verdict</th><th>BSSID</th><th>Ch</th><th>Security</th><th>RSSI by receiver</th><th>Classification</th><th>Seen</th></tr></thead>
        <tbody>
          {rows.map((a) => (
            <tr key={a.bssid} className={`click ${a.stale ? "stale" : ""}`} onClick={() => (onPick ? onPick(a.bssid) : (window.location.hash = `#/ap/${a.bssid}`))}>
              <td><VerdictBadge v={a.verdict} /></td>
              <td><div className="mono small">{a.bssid}</div><div className="xs mute">{a.ssid}{a.label ? `, ${a.label}` : ""}{a.approved ? ", approved" : ", not in baseline"}</div></td>
              <td className="mono">{a.channel ?? "-"}</td>
              <td className="mono small">{a.security || "-"}</td>
              <td>
                <div className="rssi-bars">
                  {["unoq-alfa", "esp32-a", "esp32-b"].map((s) => {
                    const r = a.rssi[s];
                    const w = r == null ? 0 : Math.max(4, Math.min(100, (r + 90) * 1.6));
                    return <div key={s} title={`${sensorName(s)}: ${r == null ? "not heard" : r.toFixed(0) + " dBm"}`}>
                      <span className="xs mono mute">{s === "unoq-alfa" ? "Q" : s.slice(-1).toUpperCase()}</span>
                      <i style={{ width: `${w}%`, background: r == null ? "var(--surface-3)" : "var(--hw)" }} />
                      <span className="xs mono">{r == null ? "–" : r.toFixed(0)}</span>
                    </div>;
                  })}
                </div>
              </td>
              <td className="small">{CLASS_LABEL[a.classification] ?? a.classification}<div className="xs mute">{a.evidence_count} finding(s)</div></td>
              <td className="xs mono mute">{fmt.ago(a.last_seen_s)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function EventFeed({ n = 14 }: { n?: number }) {
  const { events } = useTP();
  const shown = events.filter((e) => ["alarm", "evidence_added", "verification_started", "verification_result", "incident_resolved",
    "incident_acknowledged", "ap_discovered", "baseline_updated", "scenario_started", "scenario_finished", "learning", "mode_changed", "alert_test"].includes(e.event_type)).slice(-n).reverse();
  return (
    <Timeline items={shown.map((e) => ({ t: e.t, kind: e.event_type, severity: e.severity, verdict: e.event_type === "alarm" ? e.verdict ?? undefined : undefined,
      text: `${e.mode === "simulated" ? "[sim] " : ""}${e.message ?? e.event_type}` }))} />
  );
}

export function CameraTile() {
  const [ok, setOk] = useState(true);
  const [key, setKey] = useState(0);
  return (
    <div className="panel">
      <div className="panel-head"><h3 className="h3">Test bench, live camera</h3><span className="spacer" />
        <span className="xs mute">USB camera on the bench</span></div>
      <div className="cam">
        {ok ? <img key={key} src={`/api/camera.mjpg?k=${key}`} alt="Live view of the test bench" onError={() => setOk(false)} />
          : <div className="cam-off"><div>No camera stream</div><button className="btn sm" onClick={() => { setOk(true); setKey(key + 1); }}>Retry</button></div>}
      </div>
    </div>
  );
}

export function SensorStrip() {
  const { sensors } = useTP();
  return (
    <div className="grid g3">
      {sensors.map((s) => {
        const c = s.status === "connected" ? "green" : s.status === "stale" ? "yellow" : "red";
        return (
          <div key={s.id} className="panel" style={{ padding: 14 }}>
            <div className="row" style={{ alignItems: "flex-start", flexWrap: "nowrap" }}><span style={{ marginTop: 5 }}><Lamp color={c} pulse={c === "green"} /></span><b className="small" style={{ fontWeight: 600, lineHeight: 1.35 }}>{s.label}</b></div>
            {s.mode === "simulated" && <span className="chip replay" style={{ height: 20, marginTop: 8 }}>Simulated</span>}
            <div className="xs mono mute" style={{ marginTop: 6 }}>
              {s.kind ?? ""}, ch {s.channel ?? "-"}, {s.status}
              {s.heartbeat_age_s != null && `, heartbeat ${s.heartbeat_age_s}s`}
              {s.frames != null && `, ${s.frames} frames`}
            </div>
            {s.error && <div className="xs" style={{ color: "var(--adv-ink)", marginTop: 4 }}>{s.error}</div>}
          </div>
        );
      })}
    </div>
  );
}

export default function Ops() {
  const { aps, sensors, status, config, backendDown } = useTP();
  const incidents = useIncidents();
  const open = incidents.filter((i) => !i.resolved);
  const focus = open.find((i) => i.verdict === "CONFIRMED_EVIL_TWIN") ?? open[0] ?? null;
  return (
    <>
      <section className="pad" style={{ paddingBottom: 18, paddingTop: 28 }}>
        {backendDown && <div className="banner err" style={{ marginBottom: 14 }}><b>UNO Q not reachable.</b>&nbsp;Retrying every 2 s.</div>}
        {status?.source_error && <div className="banner warn" style={{ marginBottom: 14 }}><b>{status.source_error}</b></div>}
        <StatusHero incidents={incidents} />
        <div style={{ marginTop: 16 }}><KPIs /></div>
      </section>
      <section className="band pad" style={{ paddingTop: 22 }}>
        <div className="grid" style={{ gridTemplateColumns: "minmax(0, 1.55fr) minmax(0, 1fr)", gap: 16 }} id="ops-grid">
          <div className="stack">
            <div className="panel">
              <div className="panel-head"><h3 className="h3">Live RF monitoring, protected SSIDs</h3><span className="spacer" />
                <span className="xs mono mute">{status?.observations ?? 0} observations, other networks counted, not stored</span></div>
              <APTable rows={aps} />
            </div>
            <div className="panel">
              <div className="panel-head"><h3 className="h3">Distributed receivers</h3><span className="spacer" /><a className="btn sm ghost" href="#/hardware">Hardware</a></div>
              <div className="panel-body"><SensorStrip /></div>
            </div>
            <div className="panel">
              <div className="panel-head"><h3 className="h3">Bench map</h3></div>
              <div className="panel-body"><BenchMap sensors={sensors} aps={aps.filter((a) => !a.stale)} layout={config?.sim_layout} /></div>
            </div>
          </div>
          <div className="stack">
            <div className="panel">
              <div className="panel-head"><h3 className="h3">Evidence</h3><span className="spacer" />
                {focus && <VerdictBadge v={focus.verdict} />}</div>
              <div className="panel-body">
                {focus ? (
                  <>
                    <div className="mono small" style={{ marginBottom: 8 }}>{focus.bssid}, {focus.ssid}, {focus.strength}</div>
                    <EvidenceList items={focus.evidence} compact />
                    {focus.verification && <div className={`banner ${focus.verification.result === "cert_mismatch" || focus.verification.result === "ca_untrusted" ? "err" : focus.verification.status !== "done" ? "info" : "ok"}`} style={{ marginTop: 10 }}>
                      <div><b>{focus.verification.status !== "done" ? "Canary check running" : ({ cert_mismatch: "Canary: certificate is not ours", ca_untrusted: "Canary: certificate signed by an unknown CA", cert_pinned_ok: "Canary: certificate matches the pinned lab cert", unreachable: "Canary could not reach the access point", inconclusive: "Canary result inconclusive" } as Record<string, string>)[focus.verification.result ?? ""] ?? `Canary: ${String(focus.verification.result ?? "").replace(/_/g, " ")}`}</b><div className="small">{focus.verification.summary}</div></div>
                    </div>}
                    <div className="row" style={{ marginTop: 12 }}>
                      <a className="btn sm dark" href={`#/incident/${focus.id}`}>Full evidence</a>
                      <a className="btn sm" href={`#/ap/${focus.bssid}`}>Fingerprint</a>
                    </div>
                  </>
                ) : <div className="mute small">No open incident. Every observed BSSID on the protected SSID matches the baseline.</div>}
              </div>
            </div>
            <div className="panel">
              <div className="panel-head"><h3 className="h3">Threat timeline</h3></div>
              <div className="panel-body" style={{ maxHeight: 360, overflow: "auto" }}><EventFeed n={18} /></div>
            </div>
            <CameraTile />
          </div>
        </div>
      </section>
    </>
  );
}
