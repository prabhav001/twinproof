import { useEffect, useState } from "react";
import { api, fmt, sensorName, type APDetail } from "../lib/api";
import { useTP } from "../lib/store";
import { CLASS_LABEL, ErrorBanner, EvidenceList, Eyebrow, ModeStamp, VerdictBadge } from "../components/common";
import LineChart, { Legend } from "../components/LineChart";
import { TsfTracks } from "../components/Explainers";

const SENSOR_COLORS: Record<string, string> = { "unoq-alfa": "var(--ink)", "esp32-a": "var(--hw)", "esp32-b": "var(--violet)" };

export function VerificationCard({ v }: { v: APDetail["verification"] }) {
  if (!v) return <div className="mute small">No canary verification has run for this BSSID.</div>;
  const bad = v.result === "cert_mismatch" || v.result === "ca_untrusted" || v.result === "psk_handshake_failed";
  return (
    <div className="stack">
      <div className="row wrap">
        <span className={`chip mono ${v.status !== "done" ? "live" : bad ? "adv" : v.result?.includes("ok") ? "clean" : ""}`}>
          {v.status !== "done" ? "RUNNING" : v.result}</span>
        {v.mode === "simulated" && <span className="stamp replay">Simulated canary</span>}
        <span className="xs mono mute">{v.security}, {v.duration_s != null ? `${v.duration_s} s` : ""} {v.trigger ? `, ${v.trigger}` : ""}</span>
      </div>
      <div className="small">{v.summary}</div>
      {(v.expected || v.observed) && (
        <div className="grid g2" style={{ gap: 10 }}>
          <div className="panel inset" style={{ padding: 12 }}><div className="eyebrow">Expected (pinned)</div>
            <dl className="kv" style={{ marginTop: 6 }}>{Object.entries(v.expected ?? {}).map(([k, x]) => [<dt key={k + "t"}>{k}</dt>, <dd key={k + "d"}>{String(x ?? "-")}</dd>])}</dl></div>
          <div className="panel inset" style={{ padding: 12, borderColor: bad ? "rgba(226,59,62,.4)" : undefined }}><div className="eyebrow">Observed</div>
            <dl className="kv" style={{ marginTop: 6 }}>{Object.entries(v.observed ?? {}).map(([k, x]) => [<dt key={k + "t"}>{k}</dt>, <dd key={k + "d"}>{String(x ?? "-")}</dd>])}</dl></div>
        </div>
      )}
      {v.phases?.length ? <div className="xs mute">Phases: {v.phases.map((p) => `${p.name} (${p.detail})`).join(" → ")}</div> : null}
      {v.log?.length ? <details className="disclose"><summary>wpa_supplicant events ({v.log.length})</summary><pre className="log">{v.log.join("\n")}</pre></details> : null}
    </div>
  );
}

export default function APDetailPage({ bssid }: { bssid: string }) {
  const { onEvent } = useTP();
  const [d, setD] = useState<APDetail | null>(null);
  const [err, setErr] = useState<{ message: string; hint?: string } | null>(null);
  const load = () => api.ap(bssid).then((x) => { setD(x); setErr(null); }).catch((e) => setErr({ message: e.message }));
  useEffect(() => { load(); const id = setInterval(load, 2000); return () => clearInterval(id); }, [bssid]); // eslint-disable-line
  useEffect(() => onEvent((e) => { if (e.bssid === bssid) load(); }), [bssid, onEvent]); // eslint-disable-line

  if (!d) return <section className="pad"><ErrorBanner err={err} />{!err && <div className="mute">Loading…</div>}</section>;
  const a = d.assessment;
  const id = d.ap.identity;
  const exp = d.expected;
  const rows: [string, any, any][] = [
    ["Security", exp?.security, id.security], ["RSN hash", exp?.rsn_hash, id.rsn_hash], ["Element layout hash", exp?.ie_sig, id.ie_sig],
    ["Beacon interval (TU)", exp?.beacon_interval, id.beacon_interval], ["Rates (Mb/s)", exp?.rates, id.rates], ["Vendor elements", exp?.vendor, id.vendor],
    ["PHY", exp?.phy, id.phy], ["Country", exp?.country, id.country], ["Channel(s)", exp?.channels?.join(", "), id.channels.join(", ")],
  ];
  // RSSI history aligned on a common 1 s grid
  const hist = d.rssi_history;
  const t0 = Math.min(...Object.values(hist).flatMap((h) => h.map((p) => p[0])), Infinity);
  const t1 = Math.max(...Object.values(hist).flatMap((h) => h.map((p) => p[0])), -Infinity);
  const n = isFinite(t0) ? Math.min(600, Math.floor(t1 - t0) + 1) : 0;
  const series = Object.entries(hist).filter(([, h]) => h.length > 1).map(([sid, h]) => {
    const vals: number[] = new Array(n).fill(NaN);
    for (const [t, v] of h) { const i = Math.floor(t - t0); if (i >= 0 && i < n) vals[i] = v; }
    let last = vals.find((v) => !isNaN(v)) ?? -80;
    for (let i = 0; i < n; i++) { if (isNaN(vals[i])) vals[i] = last; else last = vals[i]; }
    return { name: sensorName(sid), values: vals, color: SENSOR_COLORS[sid] ?? "var(--ink-3)" };
  });
  const tracks = Object.values(d.ap.sensors).flatMap((s) => s.tracks);
  const busy = d.verification?.status === "running" || d.verification?.status === "queued";

  return (
    <>
      <section className="pad" style={{ paddingBottom: 20 }}>
        <a className="btn sm ghost" href="#/ops">Back to Operations</a>
        <div className="row wrap" style={{ marginTop: 12, gap: 12, alignItems: "center" }}>
          <Eyebrow idx="AP">{d.ap.ssid}</Eyebrow><ModeStamp mode={d.ap.mode} />
        </div>
        <div className="row wrap" style={{ gap: 14, marginTop: 6 }}>
          <h1 className="h1 mono" style={{ margin: 0, fontSize: 34 }}>{d.ap.bssid}</h1>
          {a && <VerdictBadge v={a.verdict} big />}
        </div>
        <p className="lede" style={{ fontSize: 15, marginTop: 8 }}>{a ? `${CLASS_LABEL[a.classification] ?? a.classification}, ${a.strength}` : ""}, channel {d.ap.channel},
          {" "}{d.ap.beacons} beacons since {fmt.time(d.ap.first_seen)}, {a?.approved ? "approved in baseline" : "not in baseline"}</p>
        <div className="row wrap" style={{ gap: 8, marginTop: 14 }}>
          <button className="btn dark" disabled={busy} onClick={() => api.verify(d.ap.bssid).then(load).catch((e) => setErr({ message: e.message, hint: e.hint }))}>
            {busy ? "Canary running…" : "Run canary verification"}</button>
          {!a?.approved && <button className="btn" onClick={() => api.approve(d.ap.bssid).then(load)}>Approve into baseline</button>}
          {a?.approved && <button className="btn ghost" onClick={() => api.unapprove(d.ap.bssid).then(load)}>Remove from baseline</button>}
          {d.incident_id && <a className="btn" href={`#/incident/${d.incident_id}`}>Incident</a>}
        </div>
        <div style={{ marginTop: 12 }}><ErrorBanner err={err} onClose={() => setErr(null)} /></div>
      </section>

      <section className="band pad">
        <div className="grid g2">
          <div className="panel">
            <div className="panel-head"><h3 className="h3">Network fingerprint</h3><span className="spacer" />
              <span className="xs mono mute">{d.expected_is_self ? "vs this AP's baseline" : exp ? "vs approved AP of this SSID" : "no baseline"}</span></div>
            <div className="tbl-wrap">
              <table className="tbl">
                <thead><tr><th>Field</th><th>Expected</th><th>Observed</th></tr></thead>
                <tbody>
                  {rows.map(([k, e, o]) => {
                    const diff = e != null && o != null && String(e) !== String(o);
                    return <tr key={k} className={diff ? "diffrow" : ""}><td className="small">{k}</td><td className="mono xs">{e ?? "-"}</td>
                      <td className="mono xs">{o ?? "-"}{diff && <span className="sev" style={{ marginLeft: 6, color: "var(--adv)", borderColor: "var(--adv)" }}>diff</span>}</td></tr>;
                  })}
                </tbody>
              </table>
            </div>
            {id.sec_detail?.rsn && <div className="panel-body xs mono mute">RSN: group {id.sec_detail.rsn.group}, pairwise {id.sec_detail.rsn.pairwise.join(",")}, AKM {id.sec_detail.rsn.akms.join(",")}, PMF {id.sec_detail.rsn.mfp_required ? "required" : id.sec_detail.rsn.mfp_capable ? "capable" : "off"}</div>}
          </div>
          <div className="panel">
            <div className="panel-head"><h3 className="h3">Evidence</h3></div>
            <div className="panel-body"><EvidenceList items={a?.evidence ?? []} /></div>
          </div>
        </div>

        <div className="grid g2" style={{ marginTop: 16 }}>
          <div className="panel">
            <div className="panel-head"><h3 className="h3">RSSI by receiver</h3><span className="spacer" /><span className="xs mono mute">1 s means</span></div>
            <div className="panel-body">
              {series.length ? <><LineChart height={220} series={series} xLabel="seconds" yLabel="dBm" format={(v) => v.toFixed(0)} />
                <Legend items={series.map((s) => ({ name: s.name, color: s.color }))} /></> : <div className="mute small">Collecting…</div>}
              <div className="row wrap" style={{ marginTop: 10, gap: 6 }}>
                {Object.entries(d.ap.rssi).map(([s, r]) => <span key={s} className="chip mono">{sensorName(s)} {r} dBm</span>)}
              </div>
              {d.rf_score && <div className={`banner ${d.rf_score.p < 0.001 ? "err" : "ok"}`} style={{ marginTop: 10 }}>
                <div><b>RF-signature model:</b> {d.expected_is_self ? "own profile" : `closest approved AP ${d.rf_score.bssid}`}, Mahalanobis d = {d.rf_score.d.toFixed(2)},
                  p = {d.rf_score.p.toExponential(1)} ({d.rf_score.dof} receivers), Δ {Object.entries(d.rf_score.delta_db).map(([k, v]) => `${sensorName(k)} ${v > 0 ? "+" : ""}${v} dB`).join(", ")}
                  <div className="xs" style={{ marginTop: 3 }}>Inference on the QRB2210 CPU: {d.model?.last_inference_us ?? "-"} µs.</div></div></div>}
            </div>
          </div>
          <div className="panel">
            <div className="panel-head"><h3 className="h3">Physical layer: clocks and counters</h3></div>
            <div className="panel-body">
              <div className="tbl-wrap">
                <table className="tbl">
                  <thead><tr><th>Receiver</th><th>TSF tracks</th><th>Seq counters</th><th>Beacons/s</th><th>Clock skew</th></tr></thead>
                  <tbody>
                    {Object.entries(d.ap.sensors).map(([sid, s]) => {
                      const sk = d.ap.skew[sid];
                      return <tr key={sid}><td className="small">{sensorName(sid)}</td>
                        <td className="mono xs">{s.tracks.length} {s.tracks.length > 1 && <span className="sev" style={{ color: "var(--adv)", borderColor: "var(--adv)" }}>clone</span>}</td>
                        <td className="mono xs">{s.seq_counters}</td>
                        <td className="mono xs">{s.rate_per_s ?? "-"}</td>
                        <td className="mono xs">{sk ? Object.entries(sk).map(([t, e]) => `#${t} ${e.ppm >= 0 ? "+" : ""}${e.ppm.toFixed(2)}±${e.se_ppm.toFixed(2)} ppm`).join(", ") : "collecting (≥15 s)"}</td></tr>;
                    })}
                  </tbody>
                </table>
              </div>
              <div style={{ marginTop: 10 }}><TsfTracks tracks={tracks} /></div>
            </div>
          </div>
        </div>

        <div className="panel" style={{ marginTop: 16 }}>
          <div className="panel-head"><h3 className="h3">Identity verification (canary on wlan0)</h3></div>
          <div className="panel-body"><VerificationCard v={d.verification} /></div>
        </div>
      </section>
    </>
  );
}
