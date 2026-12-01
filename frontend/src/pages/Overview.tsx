import { useEffect, useState } from "react";
import { api, type Check } from "../lib/api";
import { useTP } from "../lib/store";
import { Eyebrow, Lamp, type LampColor } from "../components/common";
import { CanaryFlow, Guilloche, IdentityAnatomy, SecurityLadder, TsfTracks, TwinScene } from "../components/Explainers";

function StatusStrip() {
  const { status, backendDown, sensors } = useTP();
  const items: { k: string; v: string; c: LampColor }[] = [
    { k: "UNO Q backend", v: backendDown ? "offline" : status ? `up ${Math.round(status.uptime_s / 60)} min, ${status.observations} observations` : "-", c: backendDown ? "red" : "green" },
    { k: "Receivers", v: `${sensors.filter((s) => s.status === "connected").length}/${sensors.length} reporting`, c: sensors.every((s) => s.status === "connected") && sensors.length ? "green" : "yellow" },
    { k: "Baseline", v: status ? `${status.approved_total} approved BSSID(s)` : "-", c: status?.approved_total ? "green" : "yellow" },
    { k: "Source", v: status?.mode === "simulated" ? "simulated RF (labelled)" : "live RF capture", c: status?.mode === "simulated" ? "yellow" : "blue" },
  ];
  return (
    <div className="band">
      <div className="grid g4" style={{ gap: 0 }}>
        {items.map((it, i) => (
          <div key={it.k} style={{ borderRight: i < 3 ? "1px solid var(--line)" : 0, padding: "18px 24px" }}>
            <div className="eyebrow">{it.k}</div>
            <div className="row" style={{ marginTop: 6, gap: 8 }}><Lamp color={it.c} pulse={it.c === "green"} />
              <span className="small" style={{ fontWeight: 540, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{it.v}</span></div>
          </div>
        ))}
      </div>
    </div>
  );
}

const CONCEPTS = ["What an attacker can copy", "Security downgrade", "Two clocks, one BSSID", "RF signature (edge ML)", "The canary", "What we do not claim"] as const;

function ConceptExplorer() {
  const { aps } = useTP();
  const [tab, setTab] = useState<(typeof CONCEPTS)[number]>(CONCEPTS[0]);
  const worst = aps.find((a) => a.verdict !== "NORMAL");
  return (
    <div className="panel">
      <div className="panel-head" style={{ flexWrap: "wrap", gap: 8 }}>
        <div className="ctabs" role="tablist">
          {CONCEPTS.map((c) => <button key={c} role="tab" aria-selected={tab === c} className={`ctab ${tab === c ? "on" : ""}`} onClick={() => setTab(c)}>{c}</button>)}
        </div>
      </div>
      <div className="panel-body fade-in" key={tab} style={{ minHeight: 320 }}>
        {tab === CONCEPTS[0] && (
          <div className="grid" style={{ gridTemplateColumns: "minmax(0,1fr) minmax(0,1.6fr)", gap: 24, alignItems: "start" }}>
            <div><h3 className="h2">A name is not an identity</h3>
              <p className="mute">An evil twin copies the network name (SSID), often the security settings, and sometimes even the BSSID. Clients that
                remember a network join whichever AP answers with that name and the strongest signal. Many real networks also run dozens of APs under
                one name, so "two APs with the same SSID" alone is normal.</p>
              <p className="mute small">TwinProof therefore checks the things that are hard or impossible to copy, and only confirms with proof.</p></div>
            <IdentityAnatomy />
          </div>
        )}
        {tab === CONCEPTS[1] && (
          <div className="grid g2" style={{ alignItems: "center" }}>
            <div><h3 className="h2">Weaker protection, same name</h3>
              <p className="mute">The beacon's RSN element tells clients how to authenticate: ciphers, key management (802.1X or PSK or SAE), and whether
                management frames are protected. TwinProof parses it from every beacon and compares it with the trusted baseline.</p>
              {worst && <p className="small">Live: <span className="mono">{worst.bssid}</span> advertises <b className="mono">{worst.security}</b>.</p>}</div>
            <SecurityLadder observed={worst?.security} />
          </div>
        )}
        {tab === CONCEPTS[2] && (
          <div className="grid g2" style={{ alignItems: "center" }}>
            <div><h3 className="h2">Physics the attacker cannot fake cheaply</h3>
              <p className="mute">If the impostor also copies the BSSID, every identity field is identical. TwinProof then relies on the radio itself: the
                Timing Synchronization Function (TSF) counter in each beacon, the 802.11 sequence counter, the beacon rate on a fixed channel, and the
                crystal's clock skew (Jana &amp; Kasera, IEEE TMC 2010). Two transmitters cannot share one clock.</p></div>
            <TsfTracks />
          </div>
        )}
        {tab === CONCEPTS[3] && (
          <div className="grid" style={{ gridTemplateColumns: "minmax(0,1fr) minmax(0,1.4fr)", gap: 24, alignItems: "center" }}>
            <div><h3 className="h2">Learned on the board, from trusted APs only</h3>
              <p className="mute">During LEARN the UNO Q fits, for each approved AP, a Gaussian model of its RSSI vector across the three receivers (shrinkage
                covariance, 3 dB fading floor). A new BSSID is tested against every approved AP; the χ² tail probability says how unusual its position is.</p>
              <p className="mute small">Unsupervised on purpose: we never have labelled attack data at a new site. It runs in microseconds on the A53 cores; the GPU is not needed.</p></div>
            <TwinScene />
          </div>
        )}
        {tab === CONCEPTS[4] && (
          <div className="grid" style={{ gridTemplateColumns: "minmax(0,1fr) minmax(0,1.4fr)", gap: 24, alignItems: "center" }}>
            <div><h3 className="h2">Ask the suspect to prove it</h3>
              <p className="mute">Passive tools stop at "suspicious". TwinProof's onboard Wi-Fi acts as a canary client: for WPA2/3-Enterprise it fetches the
                RADIUS server certificate and compares its SHA-256 with the pinned lab certificate. A twin can copy the certificate's names, not its key.</p>
              <p className="mute small">Personal (PSK) networks: a completed handshake only shows the AP knows the key, so it is weaker evidence and opt-in.
                Open networks cannot be verified at all.</p></div>
            <CanaryFlow />
          </div>
        )}
        {tab === CONCEPTS[5] && (
          <div className="grid g2">
            {[
              ["No verdict from one rule", "A duplicate SSID, a new BSSID or an RSSI outlier alone gives at most SUSPICIOUS."],
              ["No unique hardware fingerprint claim", "Clock skew and element layout support evidence; they are not presented as proof of identity."],
              ["No attack on anyone", "No deauthentication is ever transmitted; the twin is our own lab AP; only beacons of our protected SSID are stored."],
              ["No invented numbers", "Detection rate and latency come from recorded scenario runs; simulated runs are counted separately."],
            ].map(([t, s]) => (
              <div key={t} className="panel" style={{ padding: 16, borderColor: "rgba(226,59,62,.3)" }}>
                <div className="row" style={{ gap: 8 }}><span style={{ color: "var(--adv)", fontWeight: 700 }}>✕</span><h3 className="h3">{t}</h3></div>
                <p className="small mute">{s}</p>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

const CAPS: { k: string; t: string; d: string; checks: string[] }[] = [
  { k: "Wi-Fi", t: "Two radios, two jobs", d: "AWUS1900 in monitor mode watches; onboard wlan0 is the canary client.", checks: ["alfa", "canary"] },
  { k: "CPU", t: "QRB2210, 4× A53", d: "802.11 parser, fingerprints, rules, RF model, API and dashboard, all on the board.", checks: ["mpu", "ml"] },
  { k: "MCU", t: "STM32U585", d: "LED matrix: tick, ! or X, blinking with the alert level (App Lab relay).", checks: ["mcu"] },
  { k: "Memory", t: "eMMC evidence store", d: "Baseline, RF profiles, incidents, evidence .pcap, measured runs.", checks: ["storage"] },
  { k: "Video", t: "Bench camera", d: "Live view of the Pi bench; a still is saved with every confirmed incident.", checks: ["camera"] },
  { k: "Audio", t: "Siren and voice", d: "The dashboard sounds a siren and speaks the SSID and reason on every alarm.", checks: ["audio"] },
  { k: "Sensors", t: "2 × ESP32", d: "Fixed on channels 1 and 6 at two positions: RSSI, beacon rate, one BSSID on two channels.", checks: ["sensor-esp32-a", "sensor-esp32-b"] },
  { k: "Mobile", t: "Alarm phone", d: "Android app on the same event stream: full-screen red alarm, siren, vibration, torch, ACK.", checks: ["phone-app"] },
];

function CapabilityMap() {
  const [checks, setChecks] = useState<Check[]>([]);
  useEffect(() => { api.hardware().then((r) => setChecks(r.checks)).catch(() => {}); }, []);
  const col = (ids: string[]): LampColor => {
    const cs = checks.filter((c) => ids.includes(c.id));
    if (!cs.length) return "grey";
    if (cs.every((c) => c.status === "ok")) return "green";
    if (cs.some((c) => c.status === "fail")) return "red";
    if (cs.some((c) => c.status === "sim")) return "blue";
    return "yellow";
  };
  return (
    <div className="bento" style={{ border: "1px solid var(--line-2)", background: "var(--surface)", overflow: "hidden" }}>
      {CAPS.map((c) => (
        <div key={c.k} className="cell span-3">
          <div className="row"><Eyebrow>{c.k}</Eyebrow><span className="spacer" /><Lamp color={col(c.checks)} pulse={col(c.checks) === "green"} /></div>
          <h3 className="h3" style={{ marginTop: 8 }}>{c.t}</h3>
          <p className="small mute">{c.d}</p>
        </div>
      ))}
    </div>
  );
}

export default function Overview() {
  return (
    <>
      <section className="hero">
        <Guilloche />
        <div className="pad" style={{ position: "relative", paddingTop: 60, paddingBottom: 52 }}>
          <div className="grid" style={{ gridTemplateColumns: "minmax(0, 1fr) minmax(0, 1.05fr)", gap: 44, alignItems: "center" }}>
            <div>
              <h1 className="h-hero">Catch the evil twin before anyone connects to it.</h1>
              <p className="lede">One Arduino UNO Q learns your real Wi-Fi, watches the air with three receivers, makes a suspect access point prove
                its identity, and explains every alert. All of it runs on the board, without the cloud.</p>
              <div className="row wrap" style={{ marginTop: 26, gap: 10 }}>
                <a className="btn dark" href="#/ops" style={{ height: 42, padding: "0 18px" }}>Open operations</a>
                <a className="btn" href="#/demo" style={{ height: 42 }}>Run the demo</a>
                <a className="btn ghost" href="#/tour" style={{ height: 42 }}>Walk through it</a>
              </div>
            </div>
            <div className="panel" style={{ padding: 14 }}>
              <TwinScene compact />
            </div>
          </div>
        </div>
      </section>
      <StatusStrip />
      <section className="band pad">
        <div className="bento" style={{ border: "1px solid var(--line-2)", background: "var(--surface)", overflow: "hidden" }}>
          <div className="cell span-4"><h3 className="h2" style={{ marginTop: 0 }}>Same name, stronger signal</h3>
            <p className="small mute">An impostor AP broadcasts the campus SSID. Devices that remember the network roam to it; with WPA2-Enterprise and no
              certificate validation, users hand over their login. Forged deauthentication frames can push them off the real AP first.</p></div>
          <div className="cell span-4"><h3 className="h2" style={{ marginTop: 0 }}>Duplicate SSIDs are normal</h3>
            <p className="small mute">Every large network runs many APs under one name. Name-based rules alert all day and get ignored; enterprise WIPS needs
              vendor controllers and licences; open passive tools (Kismet, nzyme) flag but never verify.</p></div>
          <div className="cell span-4"><h3 className="h2" style={{ marginTop: 0 }}>Suspicion, then proof</h3>
            <p className="small mute">Four independent evidence classes (identity, configuration, physical layer, active verification). CONFIRMED requires
              cryptographic proof from the canary or two clocks on one BSSID. Every verdict lists its evidence.</p></div>
        </div>
      </section>
      <section className="band pad">
        <h2 className="h1" style={{ marginBottom: 18 }}>How a verdict is reached</h2>
        <ConceptExplorer />
      </section>
      <section className="band pad">
        <h2 className="h1" style={{ marginBottom: 6 }}>What each part of the UNO Q does</h2>
        <p className="mute" style={{ marginBottom: 18 }}>Each lamp is the live result of a hardware check on the board.</p>
        <CapabilityMap />
      </section>
      <section className="band pad">
        <div className="grid g2" style={{ alignItems: "center" }}>
          <div><h2 className="h2">From campus Wi-Fi to private 5G</h2>
            <p className="mute">An attacker who jams or impersonates Wi-Fi can also block alerts sent over Wi-Fi. TwinProof's alert sinks are modular (MCU,
              voice, dashboard, phone push); a USB 5G modem adds an out-of-band uplink for alerts and telemetry. The same learn-watch-verify method applies to
              rogue small cells in private 5G, using the cell's broadcast identity and the network's certificate-based authentication.</p>
            <p className="small mute">Not demonstrated today: our inventory's GSM modem and programmable SIM do not provide 5G, so this is a stated roadmap, not a claim.</p></div>
          <div className="panel" style={{ padding: 18 }}>
            {[["Today", "Wi-Fi 5 dual-band UNO Q, AWUS1900, ESP32-S3, ntfy on the LAN", "green"], ["Phase 2", "USB 5G modem as an independent alert uplink (same event sinks)", "yellow"],
              ["Phase 3", "Rogue small-cell detection for private 5G with an SDR receiver", "grey"]].map(([k, v, c]) => (
              <div key={k} className="row" style={{ padding: "10px 0", borderBottom: "1px solid var(--line)" }}><Lamp color={c as LampColor} /><b style={{ width: 80 }} className="small">{k}</b><span className="small mute">{v}</span></div>
            ))}
          </div>
        </div>
      </section>
      <section className="band pad-sm footer">TwinProof, IIITB COMET Foundation × Qualcomm Hackathon 2026, all tests on our own isolated lab network with test credentials only.</section>
    </>
  );
}
