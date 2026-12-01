import { useEffect, useRef, useState } from "react";
import { api, fmt, sensorName, type APDetail, type Incident, type TPEvent, type Verdict } from "../lib/api";
import { useTP } from "../lib/store";
import { alarm, keepAwake, notify } from "../lib/alarm";
import { canaryText, CLASS_LABEL, EvidenceList, Logo, Timeline } from "../components/common";

const HANDLED = "tp-m-handled";
const loadHandled = (): Set<string> => { try { return new Set(JSON.parse(localStorage.getItem(HANDLED) || "[]")); } catch { return new Set(); } };
const saveHandled = (s: Set<string>) => { try { localStorage.setItem(HANDLED, JSON.stringify([...s].slice(-300))); } catch { /* storage unavailable */ } };

interface Active {
  alarm_id: string; incident_id: string; verdict: Verdict; ssid: string; bssid: string; channel: number | null; rssi: number | null;
  t: number; evidence: { code: string; title: string; severity: string; detail?: string }[]; mode: string | null; sensor: string | null;
  acked: boolean; verification: string | null; test?: boolean;
}

function fromEvent(e: TPEvent): Active {
  return { alarm_id: e.alarm_id!, incident_id: e.incident_id!, verdict: e.verdict as Verdict, ssid: e.ssid ?? "", bssid: e.bssid ?? "",
    channel: e.channel, rssi: e.rssi, t: e.detection_timestamp, evidence: e.evidence ?? [], mode: e.mode, sensor: e.sensor_id,
    acked: false, verification: e.verification_status };
}
function fromIncident(i: Incident): Active | null {
  const a = i.alarms[i.alarms.length - 1];
  if (!a) return null;
  return { alarm_id: a.id, incident_id: i.id, verdict: i.verdict, ssid: i.ssid, bssid: i.bssid, channel: i.channel,
    rssi: i.rssi ? Math.max(...Object.values(i.rssi)) : null, t: a.t, evidence: i.evidence, mode: i.mode, sensor: i.sensors.join(","),
    acked: !!i.ack, verification: i.verification ? (i.verification.status === "done" ? i.verification.result : "running") : null };
}

function TopStrip({ armed, onArm }: { armed: boolean; onArm: () => void }) {
  const { conn, status, backendDown } = useTP();
  const ok = conn === "live" && !backendDown;
  return (
    <>
      <div className="m-strip">
        <span className="row" style={{ gap: 6 }}><Logo size={20} /><b>TwinProof</b></span>
        <span className="spacer" />
        <span className={`m-pill ${ok ? "ok" : "bad"}`}>{ok ? "● Live link" : conn === "reconnecting" ? "○ Reconnecting" : "○ Offline"}</span>
        <span className={`m-pill ${status?.mode === "simulated" ? "sim" : ""}`}>{status?.mode === "simulated" ? "Simulated RF" : "Live RF"}</span>
      </div>
      {!ok && <div className="m-conn">Connection to the UNO Q lost. Reconnecting automatically; missed alerts are replayed when it returns.</div>}
      {!armed && <button className="m-arm" onClick={onArm}>🔔 Tap to arm alerts (sound + vibration)</button>}
    </>
  );
}

function AlertScreen({ a, onAck, onSilence, onEvidence }: { a: Active; onAck: () => void; onSilence: () => void; onEvidence: () => void }) {
  const conf = a.verdict === "CONFIRMED_EVIL_TWIN";
  return (
    <div className={`m-screen ${conf ? "m-red" : "m-blue"} ${a.acked ? "acked" : "pulse"}`}>
      {a.mode === "simulated" && <div className="m-simtag">Simulated RF environment</div>}
      {a.test && <div className="m-simtag">Alert test</div>}
      <div className="m-icon">{conf ? "✕" : "!"}</div>
      <div className="m-head">{conf ? "Confirmed evil twin" : "Suspicious access point"}</div>
      <div className="m-ssid">{a.ssid}</div>
      <div className="m-bssid mono">{a.bssid}</div>
      <div className="m-facts">
        <div><span>Channel</span><b>{a.channel ?? "-"}</b></div>
        <div><span>Signal</span><b>{a.rssi != null ? `${a.rssi.toFixed(0)} dBm` : "-"}</b></div>
        <div><span>Detected</span><b>{fmt.time(a.t)}</b></div>
      </div>
      <div className="m-why">
        <div className="m-label">{conf ? "Evidence for confirmation" : "Why it is suspicious"}</div>
        {a.evidence.filter((e) => ["medium", "high", "critical"].includes(e.severity)).slice(0, 4).map((e) => <div key={e.code} className="m-reason">• {e.title}</div>)}
        <div className="m-verify">{conf ? `Canary: ${canaryText(a.verification)}` : a.verification === "running" ? "Verification running on the UNO Q canary…" :
          a.verification ? `Canary: ${canaryText(a.verification)}` : "Verification pending"}</div>
        {a.sensor && <div className="m-verify">Seen by: {a.sensor.split(",").map(sensorName).join(", ")}</div>}
      </div>
      <div className="m-actions">
        {!a.acked ? <button className="m-ack" onClick={onAck}>Acknowledge</button> : <div className="m-acked">Acknowledged. The alarm is silenced everywhere.</div>}
        <div className="row" style={{ gap: 8, justifyContent: "center" }}>
          <button className="m-btn" onClick={onEvidence}>Evidence</button>
          {!a.acked && <button className="m-btn" onClick={onSilence}>Silence this phone</button>}
        </div>
      </div>
    </div>
  );
}

function Home({ go, resolved, onDismiss }: { go: (p: string) => void; resolved: { inc: string; reason: string; t: number; verdict: string } | null; onDismiss: () => void }) {
  const { status } = useTP();
  return (
    <div className="m-screen m-green">
      <div className="m-icon">✓</div>
      {resolved ? <>
        <div className="m-head">RESOLVED</div>
        <div className="m-sub">{fmt.verdict(resolved.verdict)} incident closed at {fmt.time(resolved.t)}</div>
        <div className="m-sub" style={{ opacity: 0.9 }}>{resolved.reason}</div>
        <div className="row" style={{ gap: 8, justifyContent: "center", marginTop: 18 }}>
          <button className="m-btn" onClick={() => go(`incident/${resolved.inc}`)}>View incident</button>
          <button className="m-btn" onClick={onDismiss}>OK</button>
        </div>
      </> : <>
        <div className="m-head">NORMAL</div>
        <div className="m-sub">TwinProof is monitoring {status?.protected.join(", ") || "…"}</div>
        <div className="m-facts">
          <div><span>Trusted APs</span><b>{status?.trusted_aps ?? "-"}</b></div>
          <div><span>Receivers</span><b>{status ? `${status.sensors_active}/${status.sensors_total}` : "-"}</b></div>
          <div><span>Threats</span><b>0</b></div>
        </div>
        <div className="m-sub" style={{ marginTop: 6 }}>No active threats</div>
      </>}
    </div>
  );
}

function Sub({ title, back, children }: { title: string; back: () => void; children: React.ReactNode }) {
  return (
    <div className="m-page">
      <div className="m-pagehead"><button className="m-back" onClick={back}>‹</button><b>{title}</b></div>
      <div className="m-pagebody">{children}</div>
    </div>
  );
}

function HistoryList({ go }: { go: (p: string) => void }) {
  const [list, setList] = useState<Incident[]>([]);
  useEffect(() => { api.incidents().then(setList).catch(() => {}); }, []);
  return (
    <div className="stack">
      {list.map((i) => (
        <button key={i.id} className={`m-card v-${i.max_verdict}`} onClick={() => go(`incident/${i.id}`)}>
          <div className="row"><b>{fmt.verdict(i.max_verdict)}</b><span className="spacer" /><span className="xs mono">{fmt.time(i.opened)}</span></div>
          <div className="mono xs">{i.bssid}, {i.ssid}{i.mode === "simulated" ? ", SIM" : ""}</div>
          <div className="xs">{i.resolved ? `resolved, ${i.resolved.reason}` : i.ack ? `acknowledged via ${i.ack.via}` : "open"}</div>
        </button>
      ))}
      {!list.length && <div className="mute small">No alerts yet.</div>}
    </div>
  );
}

function IncidentView({ id, go }: { id: string; go: (p: string) => void }) {
  const [i, setI] = useState<Incident | null>(null);
  const { onEvent } = useTP();
  useEffect(() => { api.incident(id).then(setI).catch(() => {}); return onEvent((e) => { if (e.incident_id === id) api.incident(id).then(setI).catch(() => {}); }); }, [id, onEvent]);
  if (!i) return <div className="mute">Loading…</div>;
  return (
    <div className="stack">
      <div className={`m-card v-${i.max_verdict}`}>
        <b>{fmt.verdict(i.max_verdict)}</b>, {CLASS_LABEL[i.classification] ?? i.classification}
        <div className="mono xs">{i.bssid}, ch {i.channel}</div><div className="xs">{i.strength}</div>
      </div>
      {!i.resolved && !i.ack && <button className="m-ack" onClick={() => api.ack(i.id, "phone").then(setI)}>Acknowledge</button>}
      <div className="m-label">Detection evidence</div>
      <EvidenceList items={i.evidence} />
      {i.verification && <><div className="m-label">Canary verification</div>
        <div className="small">{i.verification.result ? canaryText(i.verification.result) : i.verification.status}. {i.verification.summary}</div>
        {i.verification.observed?.sha256 && <div className="xs mono" style={{ wordBreak: "break-all", marginTop: 4 }}>observed SHA-256 {i.verification.observed.sha256}<br />pinned {i.verification.expected?.sha256}</div>}</>}
      <div className="m-label">Timeline</div>
      <Timeline items={i.timeline} />
      <button className="m-btn dark" onClick={() => go(`ap/${i.bssid}`)}>Access point details</button>
    </div>
  );
}

function APView({ bssid }: { bssid: string }) {
  const [d, setD] = useState<APDetail | null>(null);
  useEffect(() => { api.ap(bssid).then(setD).catch(() => setD(null)); }, [bssid]);
  if (!d) return <div className="mute small">This AP is not being observed right now.</div>;
  const id = d.ap.identity;
  return (
    <div className="stack">
      <div className="m-card"><b className="mono">{d.ap.bssid}</b><div className="xs">{d.ap.ssid}, ch {d.ap.channel}, {d.assessment?.approved ? "approved" : "not in baseline"}</div></div>
      <dl className="kv">
        <dt>security</dt><dd>{id.security}</dd><dt>beacon interval</dt><dd>{id.beacon_interval} TU</dd><dt>vendor elements</dt><dd>{id.vendor || "-"}</dd>
        <dt>PHY</dt><dd>{id.phy}</dd><dt>element hash</dt><dd>{id.ie_sig}</dd>
        {Object.entries(d.ap.rssi).map(([s, r]) => [<dt key={s + "t"}>{sensorName(s)}</dt>, <dd key={s + "d"}>{r} dBm</dd>])}
      </dl>
      {d.rf_score && <div className="small">RF model: d = {d.rf_score.d.toFixed(1)}, p = {d.rf_score.p.toExponential(1)}</div>}
    </div>
  );
}

function Sensors() {
  const { sensors } = useTP();
  return (
    <div className="stack">
      {sensors.map((s) => (
        <div key={s.id} className={`m-card ${s.status === "connected" ? "v-NORMAL" : "v-SUSPICIOUS"}`}>
          <b>{s.label}</b><div className="xs">{s.kind}, {s.status}{s.mode === "simulated" ? ", simulated" : ""}</div>
          <div className="xs mono">ch {s.channel ?? "-"}, heartbeat {s.heartbeat_age_s ?? "-"} s, frames {s.frames ?? "-"}</div>
        </div>
      ))}
    </div>
  );
}

function Settings({ armed, onArm }: { armed: boolean; onArm: () => void }) {
  const [perm, setPerm] = useState(typeof Notification !== "undefined" ? Notification.permission : "unsupported");
  const [awake, setAwake] = useState(false);
  return (
    <div className="stack">
      <div className="m-card"><b>Alert sound + vibration</b><div className="xs">{armed ? "Armed for this session" : "Not armed: browsers need one tap after each load"}</div>
        {!armed && <button className="m-btn dark" onClick={onArm}>Arm alerts</button>}</div>
      <div className="m-card"><b>System notifications</b><div className="xs">Permission: {perm}. Used when this page is in the background.</div>
        {perm !== "granted" && perm !== "unsupported" && <button className="m-btn" onClick={() => Notification.requestPermission().then(setPerm)}>Allow notifications</button>}</div>
      <div className="m-card"><b>Background alerts</b><div className="xs">For alerts with the app closed, install the ntfy app and subscribe to topic
        <span className="mono"> twinproof</span> on server <span className="mono">{location.protocol}//{location.hostname}:2586</span> (self-hosted on the UNO Q, no cloud).</div></div>
      <div className="m-card"><b>Keep screen on</b><div className="xs">For the demo (requires https or the Chrome secure-origin flag).</div>
        <button className="m-btn" onClick={() => { keepAwake(!awake); setAwake(!awake); }}>{awake ? "Allow screen to sleep" : "Keep awake"}</button></div>
      <div className="m-card"><b>Test the alert system</b><div className="xs">Sends a test event through the UNO Q: dashboard, MCU-independent.</div>
        <div className="row" style={{ gap: 8, marginTop: 8 }}>
          <button className="m-btn" onClick={() => api.alertTest("SUSPICIOUS", "phone")}>Test suspicious</button>
          <button className="m-btn" onClick={() => api.alertTest("CONFIRMED_EVIL_TWIN", "phone")}>Test confirmed</button></div></div>
      <div className="m-card"><b>Connection</b><div className="xs mono">{location.origin}, event stream with automatic resume</div></div>
    </div>
  );
}

export default function Mobile({ sub }: { sub: string[] }) {
  const { onEvent, status } = useTP();
  const [active, setActive] = useState<Active | null>(null);
  const [resolved, setResolved] = useState<{ inc: string; reason: string; t: number; verdict: string } | null>(null);
  const [armed, setArmed] = useState(alarm.armed);
  const handled = useRef(loadHandled());
  const activeRef = useRef<Active | null>(null);
  activeRef.current = active;
  const go = (p: string) => { window.location.hash = p ? `#/m/${p}` : "#/m"; };

  useEffect(() => {
    document.title = "TwinProof, Phone";
    navigator.serviceWorker?.register("/sw.js").catch(() => {});
  }, []);

  const raise = (a: Active) => {
    setResolved(null);
    setActive(a);
    if (!a.acked && !handled.current.has(a.alarm_id)) {
      if (alarm.armed) alarm.start(a.verdict === "CONFIRMED_EVIL_TWIN" ? "CONFIRMED_EVIL_TWIN" : "SUSPICIOUS");
      if (document.hidden) notify(a.verdict === "CONFIRMED_EVIL_TWIN" ? "Confirmed evil twin" : "Suspicious access point",
        `${a.ssid}, ${a.bssid}`, a.alarm_id, a.verdict === "CONFIRMED_EVIL_TWIN");
    }
  };

  // catch up on open incidents at load / reconnect
  useEffect(() => {
    api.incidents().then((list) => {
      const open = list.filter((i) => !i.resolved && i.verdict !== "NORMAL");
      const top = open.find((i) => i.verdict === "CONFIRMED_EVIL_TWIN") ?? open[0];
      if (top) { const a = fromIncident(top); if (a) raise(a); }
    }).catch(() => {});
  }, []); // eslint-disable-line

  useEffect(() => onEvent((e) => {
    const cur = activeRef.current;
    if (e.event_type === "alarm" && e.alarm_id) {
      if (cur && cur.verdict === "CONFIRMED_EVIL_TWIN" && e.verdict === "SUSPICIOUS" && cur.incident_id !== e.incident_id && !cur.acked) return;
      raise(fromEvent(e));
    } else if (e.event_type === "incident_acknowledged" && cur && e.incident_id === cur.incident_id) {
      handled.current.add(cur.alarm_id); saveHandled(handled.current);
      alarm.stop();
      setActive({ ...cur, acked: true });
    } else if (e.event_type === "incident_resolved" && cur && e.incident_id === cur.incident_id) {
      alarm.stop();
      handled.current.add(cur.alarm_id); saveHandled(handled.current);
      setActive(null);
      setResolved({ inc: cur.incident_id, reason: e.message ?? "", t: e.t, verdict: e.data?.previous_verdict ?? cur.verdict });
    } else if ((e.event_type === "verification_started" || e.event_type === "verification_result") && cur && e.bssid === cur.bssid) {
      setActive({ ...cur, verification: e.event_type === "verification_started" ? "running" : e.verification_status });
    } else if (e.event_type === "alert_test") {
      const v = (e.verdict as Verdict) ?? "SUSPICIOUS";
      if (alarm.armed) { alarm.start(v === "CONFIRMED_EVIL_TWIN" ? "CONFIRMED_EVIL_TWIN" : "SUSPICIOUS", 4); }
      if (!cur) {
        setActive({ alarm_id: e.event_id, incident_id: "", verdict: v, ssid: "Alert test", bssid: "00:00:00:00:00:00", channel: null, rssi: null, t: e.t,
          evidence: [{ code: "TEST", title: e.message ?? "Test", severity: "medium" }], mode: e.mode, sensor: null, acked: false, verification: null, test: true });
        window.setTimeout(() => setActive((x) => (x?.test ? null : x)), 5000);
      }
    }
  }), [onEvent]); // eslint-disable-line

  const arm = async () => {
    const ok = await alarm.arm();
    setArmed(ok);
    if ("Notification" in window && Notification.permission === "default") Notification.requestPermission().catch(() => {});
    const cur = activeRef.current;
    if (ok && cur && !cur.acked && !handled.current.has(cur.alarm_id)) alarm.start(cur.verdict === "CONFIRMED_EVIL_TWIN" ? "CONFIRMED_EVIL_TWIN" : "SUSPICIOUS");
  };
  const ack = async () => {
    const cur = activeRef.current;
    alarm.stop();
    if (!cur) return;
    handled.current.add(cur.alarm_id); saveHandled(handled.current);
    if (cur.test) { setActive(null); return; }
    setActive({ ...cur, acked: true });
    try { await api.ack(cur.incident_id, "phone"); } catch { /* retried by the next ack; the server is the source of truth */ }
  };
  const silence = () => {
    const cur = activeRef.current;
    alarm.stop();
    if (cur) { handled.current.add(cur.alarm_id); saveHandled(handled.current); }
  };

  const page = sub[0] ?? "";
  let body: React.ReactNode;
  if (page === "history") body = <Sub title="Alert history" back={() => go("")}><HistoryList go={go} /></Sub>;
  else if (page === "incident" && sub[1]) body = <Sub title="Detection evidence" back={() => go("history")}><IncidentView id={sub[1]} go={go} /></Sub>;
  else if (page === "ap" && sub[1]) body = <Sub title="Access point" back={() => window.history.back()}><APView bssid={sub[1]} /></Sub>;
  else if (page === "sensors") body = <Sub title="Connected sensors" back={() => go("")}><Sensors /></Sub>;
  else if (page === "settings") body = <Sub title="Notifications & sound" back={() => go("")}><Settings armed={armed} onArm={arm} /></Sub>;
  else body = active ? <AlertScreen a={active} onAck={ack} onSilence={silence} onEvidence={() => active.incident_id && go(`incident/${active.incident_id}`)} />
    : <Home go={go} resolved={resolved} onDismiss={() => setResolved(null)} />;

  const level = active ? active.verdict : "NORMAL";
  useEffect(() => {
    const m = document.querySelector('meta[name="theme-color"]');
    m?.setAttribute("content", level === "CONFIRMED_EVIL_TWIN" ? "#c81e1e" : level === "SUSPICIOUS" ? "#1554d1" : "#0c8a45");
  }, [level]);

  return (
    <div className="m-root">
      <TopStrip armed={armed} onArm={arm} />
      {body}
      <nav className="m-nav">
        <button className={!page ? "on" : ""} onClick={() => go("")}>Status</button>
        <button className={page === "history" || page === "incident" ? "on" : ""} onClick={() => go("history")}>History</button>
        <button className={page === "sensors" ? "on" : ""} onClick={() => go("sensors")}>Sensors</button>
        <button className={page === "settings" ? "on" : ""} onClick={() => go("settings")}>Settings</button>
      </nav>
      <div className="m-foot xs">{status ? `seq ${status.seq}, ${status.open_incidents} open` : ""}</div>
    </div>
  );
}
