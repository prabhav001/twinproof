import { useEffect, useState } from "react";
import { CanaryFlow, IdentityAnatomy, SecurityLadder, TsfTracks, TwinScene, BenchMap } from "../components/Explainers";
import { EvidenceList, VerdictBadge } from "../components/common";
import { useTP } from "../lib/store";
import { useIncidents } from "./Ops";

/** Guided story for the judges (arrow keys), filled with live data where it exists. */
export default function Tour() {
  const { status, aps, sensors } = useTP();
  const incidents = useIncidents();
  const [i, setI] = useState(0);
  const inc = incidents.find((x) => x.max_verdict === "CONFIRMED_EVIL_TWIN") ?? incidents[0];

  const steps: { k: string; title: string; body: React.ReactNode; fig: React.ReactNode }[] = [
    { k: "PROBLEM", title: "A trusted name can be borrowed", body: <>Anyone can broadcast our campus SSID from a cheap AP. Devices that remember the name join the strongest one,
      and on WPA2-Enterprise without certificate checks they hand over credentials. Real networks share one SSID across many APs, so the name alone proves nothing.</>,
      fig: <TwinScene /> },
    { k: "LEARN", title: "TwinProof learns the real network", body: <>For a short learning window the UNO Q records every approved BSSID: security, RSN element, element layout,
      channel, TSF clock skew, and the RSSI vector across its three receivers. The RF signature model is fitted on the board.
      {status && <> Right now: <b>{status.approved_total}</b> approved BSSID(s).</>}</>,
      fig: <IdentityAnatomy /> },
    { k: "WATCH", title: "Three receivers watch the air", body: <>The ALFA AWUS1900 on the UNO Q captures beacons in monitor mode while two ESP32-S3 nodes report from the left and right of the bench.
      Only beacons of the protected SSID are kept; everything else is counted and discarded.</>,
      fig: <BenchMap sensors={sensors} aps={aps.filter((a) => !a.stale)} /> },
    { k: "DETECT", title: "A second AP appears with our name", body: <>Its BSSID is not in the baseline, its element layout differs (different chipset), and its RSSI vector puts it
      where no trusted AP stands. That is SUSPICIOUS, with three independent evidence classes, not yet a verdict.</>,
      fig: <SecurityLadder observed={aps.find((a) => a.verdict !== "NORMAL")?.security} /> },
    { k: "VERIFY", title: "The canary makes it prove itself", body: <>The UNO Q's own Wi-Fi probes the suspect: it fetches the RADIUS certificate and compares its SHA-256 with our pinned
      certificate. The impostor copied every name, not the key. No credentials are ever sent to it.</>,
      fig: <CanaryFlow /> },
    { k: "CLONE", title: "Even a cloned BSSID has its own clock", body: <>If the impostor copies the BSSID too, TwinProof sees two TSF timelines, two sequence counters and a doubled beacon rate
      behind one address. One radio cannot do that: CONFIRMED by physics.</>,
      fig: <TsfTracks /> },
    { k: "RESPOND", title: "Everything reacts to the same event", body: <>The MCU switches the LED matrix and lamps and sounds the buzzer, the speaker names the SSID and the reason,
      the dashboard and the phone turn red. Acknowledge on the phone or the bench button and all of them follow.</>,
      fig: <div className="panel" style={{ padding: 22, textAlign: "center" }}>
        <div className="metric" style={{ alignItems: "center" }}><span className="k">System status</span>
          <span style={{ marginTop: 10 }}><VerdictBadge v={status?.level} big /></span></div>
        <div className="small mute" style={{ marginTop: 12 }}>{status?.open_incidents ?? 0} open incident(s), {status?.silenced ? "acknowledged" : "alarm active"}</div></div> },
    { k: "EVIDENCE", title: "Every verdict carries its reasons", body: <>The incident record lists each finding with expected and observed values, the canary transcript, measured timings, a camera
      still and a Wireshark-ready capture of the suspect's beacons.</>,
      fig: inc ? <div><div className="row" style={{ marginBottom: 8 }}><span className="mono small">{inc.bssid}</span><span className="spacer" /><VerdictBadge v={inc.max_verdict} /></div>
        <EvidenceList items={inc.evidence.slice(0, 5)} compact /></div> : <div className="mute">Run scenario B or D on the Live demo page to fill this step with a real incident.</div> },
  ];

  useEffect(() => {
    const on = (e: KeyboardEvent) => {
      if (e.key === "ArrowRight" || e.key === " ") { e.preventDefault(); setI((x) => Math.min(steps.length - 1, x + 1)); }
      if (e.key === "ArrowLeft") setI((x) => Math.max(0, x - 1));
    };
    window.addEventListener("keydown", on);
    return () => window.removeEventListener("keydown", on);
  }, [steps.length]);

  const s = steps[i];
  return (
    <section className="tour pad">
      <div>
        <div className="tour-progress">{steps.map((_, k) => <span key={k} className={k <= i ? "on" : ""} onClick={() => setI(k)} title={steps[k].title} />)}</div>
        <div className="row" style={{ marginTop: 12 }}>
          <span className="eyebrow">Step {i + 1} of {steps.length}</span>
          <span className="spacer" /><span className="xs mute">Use <span className="kbd">←</span> <span className="kbd">→</span> to navigate</span>
        </div>
      </div>
      <div className="tour-stage fade-in" key={i} style={{ marginTop: 24 }}>
        <div>
          <h1 className="h-hero" style={{ fontSize: "clamp(32px, 4.2vw, 52px)", maxWidth: "14ch" }}>{s.title}</h1>
          <p className="lede">{s.body}</p>
        </div>
        <div className="panel" style={{ padding: 20 }}>{s.fig}</div>
      </div>
      <div className="row" style={{ marginTop: 28 }}>
        <button className="btn" onClick={() => setI(Math.max(0, i - 1))} disabled={i === 0}>Back to Back</button>
        <span className="spacer" />
        {i < steps.length - 1 ? <button className="btn dark" onClick={() => setI(i + 1)}>Next: {steps[i + 1].title}</button>
          : <a className="btn dark" href="#/demo">Open the live demo</a>}
      </div>
    </section>
  );
}
