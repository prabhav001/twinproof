import { useEffect, useState } from "react";
import { api, fmt, sensorName, type Incident } from "../lib/api";
import { useTP } from "../lib/store";
import { CAT_LABEL, CLASS_LABEL, ErrorBanner, EvidenceList, Eyebrow, ModeStamp, Timeline, VerdictStamp } from "../components/common";
import { VerificationCard } from "./APDetail";

export default function IncidentPage({ id }: { id: string }) {
  const { onEvent } = useTP();
  const [inc, setInc] = useState<Incident | null>(null);
  const [err, setErr] = useState<{ message: string } | null>(null);
  const load = () => api.incident(id).then(setInc).catch((e) => setErr({ message: e.message }));
  useEffect(() => { load(); }, [id]); // eslint-disable-line
  useEffect(() => onEvent((e) => { if (e.incident_id === id) load(); }), [id, onEvent]); // eslint-disable-line
  if (!inc) return <section className="pad"><ErrorBanner err={err} />{!err && <div className="mute">Loading…</div>}</section>;
  const L = inc.latency || {};
  const cats = ["identity", "configuration", "physical", "active"];
  return (
    <>
      <section className="pad" style={{ paddingBottom: 20 }}>
        <a className="btn sm ghost" href="#/history">Back to Incidents</a>
        <div className="row wrap" style={{ marginTop: 12, gap: 10 }}><Eyebrow idx="INCIDENT">{inc.id}</Eyebrow><ModeStamp mode={inc.mode} /></div>
        <div className="row wrap" style={{ gap: 14, marginTop: 6 }}>
          <h1 className="h1" style={{ margin: 0 }}>{CLASS_LABEL[inc.classification] ?? inc.classification}</h1>
          <span style={{ marginLeft: 12 }}><VerdictStamp v={inc.resolved ? inc.max_verdict : inc.verdict} note={inc.resolved ? "resolved" : undefined} /></span>
          
        </div>
        <p className="lede" style={{ fontSize: 15 }}><span className="mono">{inc.bssid}</span> on '{inc.ssid}', channel {inc.channel ?? "-"}, opened {fmt.dateTime(inc.opened)}, {inc.strength}</p>
        <div className="row wrap" style={{ gap: 8, marginTop: 12 }}>
          {!inc.resolved && !inc.ack && <button className="btn dark" onClick={() => api.ack(inc.id).then(load)}>Acknowledge</button>}
          {!inc.resolved && <button className="btn" onClick={() => api.resolve(inc.id).then(load)}>Resolve</button>}
          <button className="btn" onClick={() => api.verify(inc.bssid).then(load).catch((e) => setErr(e))} disabled={!!inc.resolved}>Re-run canary</button>
          {inc.evidence_pcap ? <a className="btn" href={`/api/incidents/${inc.id}/evidence.pcap`}>⬇ Evidence .pcap ({inc.evidence_pcap} frames)</a> : null}
          <a className="btn ghost" href={`#/ap/${inc.bssid}`}>Fingerprint</a>
        </div>
        {inc.ack && <div className="xs mono mute" style={{ marginTop: 8 }}>acknowledged {fmt.time(inc.ack.t)} via {inc.ack.via}</div>}
        {inc.resolved && <div className="xs mono mute">resolved {fmt.time(inc.resolved.t)}: {inc.resolved.reason}</div>}
      </section>
      <section className="band pad">
        <div className="grid" style={{ gridTemplateColumns: "minmax(0,1.4fr) minmax(0,1fr)", gap: 16 }} id="inc-grid">
          <div className="stack">
            <div className="panel">
              <div className="panel-head"><h3 className="h3">Why TwinProof decided this</h3></div>
              <div className="panel-body">
                <div className="grid g4" style={{ gap: 8, marginBottom: 14 }}>
                  {cats.map((c) => {
                    const items = inc.evidence.filter((e) => e.category === c && ["medium", "high", "critical"].includes(e.severity));
                    return <div key={c} className={`catbox ${items.length ? "on" : ""}`}><div className="xs mono">{CAT_LABEL[c]}</div>
                      <div className="small" style={{ fontWeight: 600 }}>{items.length ? `${items.length} finding${items.length > 1 ? "s" : ""}` : "—"}</div></div>;
                  })}
                </div>
                <EvidenceList items={inc.evidence} />
                <div className="xs mute" style={{ marginTop: 10 }}>CONFIRMED needs a failed cryptographic verification on top of a passive anomaly, or two
                  independent clocks on one BSSID for {15} s. Nothing else confirms.</div>
              </div>
            </div>
            <div className="panel">
              <div className="panel-head"><h3 className="h3">Canary verification</h3></div>
              <div className="panel-body"><VerificationCard v={inc.verification} /></div>
            </div>
          </div>
          <div className="stack">
            <div className="panel">
              <div className="panel-head"><h3 className="h3">Timeline</h3></div>
              <div className="panel-body"><Timeline items={inc.timeline} /></div>
            </div>
            <div className="panel">
              <div className="panel-head"><h3 className="h3">Measured timings</h3></div>
              <div className="panel-body">
                <dl className="kv">
                  <dt>first beacon</dt><dd>{L.first_observed ? fmt.time(L.first_observed) : "-"}</dd>
                  <dt>suspicious</dt><dd>{L.SUSPICIOUS ? `${fmt.time(L.SUSPICIOUS)} (+${(L.SUSPICIOUS - L.first_observed).toFixed(2)} s)` : "-"}</dd>
                  <dt>canary</dt><dd>{L.verify_start ? `${fmt.time(L.verify_start)} → ${L.verify_end ? `${(L.verify_end - L.verify_start).toFixed(2)} s` : "running"}` : "-"}</dd>
                  <dt>confirmed</dt><dd>{L.CONFIRMED_EVIL_TWIN ? `${fmt.time(L.CONFIRMED_EVIL_TWIN)} (+${(L.CONFIRMED_EVIL_TWIN - L.first_observed).toFixed(2)} s)` : "-"}</dd>
                </dl>
              </div>
            </div>
            <div className="panel">
              <div className="panel-head"><h3 className="h3">Receivers</h3></div>
              <div className="panel-body">
                {Object.entries(inc.rssi ?? {}).map(([s, r]) => <div key={s} className="row small"><span>{sensorName(s)}</span><span className="spacer" /><span className="mono">{r.toFixed(0)} dBm</span></div>)}
              </div>
            </div>
            {inc.snapshot && <div className="panel"><div className="panel-head"><h3 className="h3">Bench at confirmation</h3></div>
              <img src={`/api/incidents/${inc.id}/snapshot.jpg`} alt="Camera still at confirmation" style={{ width: "100%", display: "block" }} /></div>}
          </div>
        </div>
      </section>
    </>
  );
}
