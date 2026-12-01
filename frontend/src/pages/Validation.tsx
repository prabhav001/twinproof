import { useEffect, useState } from "react";
import { api, fmt, type Mode, type ModeMetrics, type Run, type Stat } from "../lib/api";

function StatCell({ s, unit = "s" }: { s: Stat | null; unit?: string }) {
  if (!s) return <span className="mute">no runs</span>;
  return <span className="mono">{s.median}{unit} <span className="mute xs">median, {s.min}–{s.max}, n={s.n}</span></span>;
}

function Dots({ s, color }: { s: Stat | null; color: string }) {
  if (!s || !s.values.length) return null;
  const mx = Math.max(...s.values, 1);
  return (
    <svg viewBox="0 0 300 34" style={{ width: "100%", height: 34 }}>
      <line x1={0} x2={300} y1={17} y2={17} stroke="var(--line-2)" />
      {s.values.map((v, i) => <circle key={i} cx={4 + (v / mx) * 290} cy={17} r={4} fill={color} opacity={0.55} />)}
      <text x={298} y={32} textAnchor="end" style={{ font: "500 9px var(--mono)", fill: "var(--ink-4)" }}>{mx.toFixed(1)} s</text>
    </svg>
  );
}

function ModeCard({ mode, m }: { mode: Mode; m: ModeMetrics }) {
  const live = mode === "live";
  return (
    <div className="panel" style={{ borderColor: live ? "rgba(10,143,191,.4)" : "rgba(212,136,6,.4)" }}>
      <div className="panel-head"><span className={`stamp ${live ? "live" : "replay"}`}>{live ? "Measured on live RF" : "Measured in simulated RF"}</span>
        <span className="spacer" /><span className="xs mono mute">{m.runs} scenario runs</span></div>
      <div className="panel-body">
        {m.runs === 0 ? <div className="mute small">No runs yet. Run scenarios on the Live demo page; every run is recorded here.</div> : (
          <div className="stack">
            <div className="grid g3">
              <div className="metric"><span className="k">Detection rate</span><span className="v" style={{ fontSize: 34 }}>{m.detection_rate == null ? "–" : fmt.pct(m.detection_rate)}</span>
                <span className="xs mute">{m.detected}/{m.attack_runs} impostor runs (B, C, D, F)</span></div>
              <div className="metric"><span className="k">False alarms</span><span className="v" style={{ fontSize: 34 }}>{m.false_alarms}</span>
                <span className="xs mute">alarms on trusted APs in {m.benign_runs} benign runs (A, E)</span></div>
              <div className="metric"><span className="k">Confirmed by canary</span><span className="v" style={{ fontSize: 34 }}>{m.confirmations}/{m.confirm_runs}</span>
                <span className="xs mute">scenario D runs</span></div>
            </div>
            <dl className="kv">
              <dt>detection latency</dt><dd><StatCell s={m.detect_latency_s} /></dd>
              <dt>from AP switch-on</dt><dd><StatCell s={m.detect_from_switch_on_s} /></dd>
              <dt>canary duration</dt><dd><StatCell s={m.verify_duration_s} /></dd>
              <dt>suspicious → confirmed</dt><dd><StatCell s={m.confirm_after_suspicious_s} /></dd>
            </dl>
            <Dots s={m.detect_latency_s} color="var(--warn)" />
            <div className="row wrap" style={{ gap: 6 }}>
              {Object.entries(m.by_scenario).sort().map(([k, v]) => <span key={k} className={`chip mono ${v.passed === v.runs ? "clean" : "adv"}`}>{k}: {v.passed}/{v.runs} pass</span>)}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export default function Validation() {
  const [m, setM] = useState<any>(null);
  const [runs, setRuns] = useState<Run[]>([]);
  const load = () => { api.metrics().then(setM).catch(() => {}); api.runs().then(setRuns).catch(() => {}); };
  useEffect(() => { load(); const id = setInterval(load, 8000); return () => clearInterval(id); }, []);
  return (
    <>
      <section className="pad" style={{ paddingBottom: 28 }}>
        <h1 className="h1">Validation</h1>
        <p className="lede" style={{ fontSize: 16 }}>Every number on this page is computed from recorded scenario runs: the scenario controller knows which AP it switched
          on (ground truth) and scores TwinProof's verdicts against it. Detection latency is measured from the first beacon of the impostor that
          TwinProof received to the SUSPICIOUS alarm. Proposal targets (≥ 95 % detection, &lt; 10 s to flag, &lt; 60 s to confirm) are only compared here, never shown as results.</p>
      </section>
      <section className="band pad">
        {m ? <div className="grid g2"><ModeCard mode="live" m={m.live} /><ModeCard mode="simulated" m={m.simulated} /></div> : <div className="mute">Loading…</div>}
        {m?.model && <div className="panel" style={{ marginTop: 16 }}><div className="panel-head"><h3 className="h3">Edge inference</h3></div>
          <div className="panel-body small">{m.model.kind}, {m.model.profiles} profile(s), last inference <b className="mono">{m.model.last_inference_us ?? "-"} µs</b> on {m.model.runs_on}, pipeline {m.pipeline.observations} observations, {m.pipeline.dropped} dropped</div></div>}
      </section>
      <section className="band pad">
        <div className="panel">
          <div className="panel-head"><h3 className="h3">Scenario runs</h3><span className="spacer" />
            <button className="btn sm ghost" onClick={() => { if (confirm("Delete all SIMULATED runs?")) api.clearRuns("simulated").then(load); }}>Clear simulated runs</button></div>
          <div className="tbl-wrap">
            <table className="tbl">
              <thead><tr><th>Time</th><th>Scenario</th><th>Source</th><th>Result</th><th>Outcome</th><th>Detect</th><th>Canary</th><th>Trusted alarms</th></tr></thead>
              <tbody>
                {runs.map((r) => (
                  <tr key={r.id}>
                    <td className="xs mono">{fmt.dateTime(r.started)}</td>
                    <td className="small"><b>{r.scenario}</b>, {r.title}</td>
                    <td><span className={`chip mono ${r.mode === "live" ? "live" : "replay"}`}>{r.mode}</span></td>
                    <td><span className={`chip mono ${r.pass ? "clean" : "adv"}`}>{r.pass ? "Pass" : "Fail"}</span></td>
                    <td className="xs mono">{Object.entries(r.outcome).map(([b, v]) => `${b.slice(-5)} ${fmt.verdict(v)}`).join(", ")}</td>
                    <td className="xs mono">{r.latency.detect_from_first_beacon_s ?? "-"}</td>
                    <td className="xs mono">{r.latency.verify_duration_s ?? "-"}</td>
                    <td className="xs mono">{r.alarms_on_trusted}</td>
                  </tr>
                ))}
                {!runs.length && <tr><td colSpan={8} className="mute">No runs recorded.</td></tr>}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </>
  );
}
