import { useEffect, useState } from "react";
import { api, type Check } from "../lib/api";
import { useTP } from "../lib/store";
import { Lamp, type LampColor } from "../components/common";

const COLOR: Record<Check["status"], LampColor> = { ok: "green", warn: "yellow", fail: "red", off: "grey", sim: "teal" };
const TEXT: Record<Check["status"], string> = { ok: "Working", warn: "Attention", fail: "Not working", off: "Not used", sim: "Simulated" };

function Wiring() {
  const box = (x: number, y: number, w: number, h: number, t: string, s: string, c = "var(--ink)") => (
    <g><rect x={x} y={y} width={w} height={h} rx={0} fill="#fff" stroke={c} strokeWidth={1.2} />
      <text x={x + w / 2} y={y + h / 2 - 3} textAnchor="middle" style={{ font: "600 10.5px var(--mono)", fill: "var(--ink)" }}>{t}</text>
      <text x={x + w / 2} y={y + h / 2 + 11} textAnchor="middle" style={{ font: "400 9.5px var(--sans)", fill: "var(--ink-3)" }}>{s}</text></g>
  );
  const wire = (x1: number, y1: number, x2: number, y2: number, label: string, c = "var(--ink-3)") => (
    <g><path d={`M${x1},${y1} C${(x1 + x2) / 2},${y1} ${(x1 + x2) / 2},${y2} ${x2},${y2}`} fill="none" stroke={c} strokeWidth={1.3} />
      <text x={(x1 + x2) / 2} y={(y1 + y2) / 2 - 4} textAnchor="middle" style={{ font: "500 9px var(--mono)", fill: "var(--ink-3)" }}>{label}</text></g>
  );
  return (
    <svg viewBox="0 0 900 400" role="img" aria-label="Physical wiring of TwinProof: UNO Q, hub, Ethernet switch, four Raspberry Pis, ESP32 nodes, webcam, laptop and phone">
      <rect x={300} y={130} width={240} height={130} rx={0} fill="var(--ink)" />
      <text x={420} y={158} textAnchor="middle" style={{ font: "600 15px var(--serif)", fill: "#fff" }}>Arduino UNO Q  .20</text>
      <rect x={315} y={170} width={100} height={76} rx={0} fill="#1b2436" />
      <text x={365} y={195} textAnchor="middle" style={{ font: "600 9.5px var(--mono)", fill: "#cfd5df" }}>QRB2210 MPU</text>
      <text x={365} y={210} textAnchor="middle" style={{ font: "400 9px var(--sans)", fill: "#9aa1ad" }}>detection, dashboard</text>
      <text x={365} y={224} textAnchor="middle" style={{ font: "400 9px var(--sans)", fill: "#9aa1ad" }}>wlan0 canary</text>
      <rect x={425} y={170} width={100} height={76} rx={0} fill="#1b2436" />
      <text x={475} y={195} textAnchor="middle" style={{ font: "600 9.5px var(--mono)", fill: "#cfd5df" }}>STM32U585</text>
      <text x={475} y={210} textAnchor="middle" style={{ font: "400 9px var(--sans)", fill: "#9aa1ad" }}>LED matrix</text>
      <text x={475} y={224} textAnchor="middle" style={{ font: "400 9px var(--sans)", fill: "#9aa1ad" }}>(App Lab relay)</text>
      {box(300, 20, 240, 50, "USB-C hub (powered)", "USB-C PD in, USB-A, Ethernet")}
      {wire(420, 70, 420, 130, "USB-C")}
      {box(20, 20, 200, 50, "ALFA AWUS1900", "monitor mode, channels 1 + 6", "var(--hw)")}
      {wire(220, 45, 300, 45, "USB")}
      {box(20, 300, 220, 50, "Onboard wlan0", "canary: probes the suspect AP", "var(--clean)")}
      {wire(240, 325, 340, 260, "")}
      {box(600, 20, 160, 50, "Ethernet switch", "unmanaged, 8 ports")}
      {wire(540, 45, 600, 45, "Ethernet")}
      {box(600, 95, 290, 40, "Pi 5 #1  .11  Trusted AP 1", "TwinProof_Lab_Ent, channel 1", "var(--clean)")}
      {box(600, 145, 290, 40, "Pi 5 #2  .12  Impostor", "all attack profiles", "var(--adv)")}
      {box(600, 195, 290, 40, "Pi 5 #3  .13  Trusted AP 2", "+ ESP32 node 2 (channel 6) on USB", "var(--clean)")}
      {box(600, 245, 290, 40, "Pi 4  .14  Spare impostor", "+ ESP32-S3 node 1 (ch 1) + webcam", "var(--ink-3)")}
      {box(600, 305, 290, 50, "Laptop  .5", "dashboard, siren + voice; phone on USB", "var(--ink-3)")}
      <line x1={770} y1={70} x2={770} y2={95} stroke="var(--ink-3)" strokeWidth={1.3} />
      <path d="M760,70 L580,70 L580,330 L600,330 M580,115 L600,115 M580,165 L600,165 M580,215 L600,215 M580,265 L600,265"
        fill="none" stroke="var(--ink-3)" strokeWidth={1.3} />
      <text x={572} y={380} textAnchor="end" style={{ font: "400 9.5px var(--sans)", fill: "var(--ink-3)" }}>
        lab Ethernet 192.168.50.0/24, fixed addresses, no router or internet needed</text>
    </svg>
  );
}

const TROUBLE = [
  ["AWUS1900 interface missing", "Check `lsusb` for 0bda:8813 and `lsmod | grep rtw88`. The four rtw88 modules match only kernel 7.0.0-g122c2c22d838; after a kernel update rebuild them. Power the hub: the adapter draws more than the board's USB-C port alone gives."],
  ["Capture running but no protected beacons", "Is Trusted AP 1 on? (Test lab row below.) `sudo iw dev wlx00c0cab6988c info` shows the channel; TwinProof hops 1/6 every 350 ms. Nothing else may use the ALFA: stop airodump-ng, capture_beacons.py or tcpdump."],
  ["Canary: no radio", "wlan0 must carry no default route and join no saved Wi-Fi: run `sudo bash deploy/unoq/lab-network.sh` over the Ethernet cable. If wlan0 still fails, the canary uses the Pi 4 or Pi 5 #3 radio by itself."],
  ["LED matrix not changing", "On the board: `systemctl status twinproof-udp-forward` and `arduino-app-cli app start ~/ArduinoApps/twinproof-alert` (the team relay). Test: `echo '{\"state\":\"SUSPICIOUS\"}' > /dev/udp/127.0.0.1/5006`."],
  ["ESP32 node shows searching", "On its Pi: `systemctl status twinproof-esp-forward`; `ls /dev/ttyACM* /dev/ttyUSB*`. A node on an empty channel prints nothing; it turns green when it hears an AP on its channel."],
  ["No camera frames", "On the Pi 4: `systemctl status twinproof-camera`, `ls /dev/v4l/by-id/`. Test in a browser: http://192.168.50.14:8781/bench.mjpg"],
  ["Lab agent unreachable", "Power and Ethernet of the Pi (.11/.12/.13/.14), `systemctl status twinproof-lab-agent`. If the impostor Pi 5 is down, the Pi 4 takes over automatically."],
  ["A profile will not start on a Pi", "On that Pi: `sudo python3 /opt/twinproof-lab/twinproof_lab_agent.py --selftest` shows hostapd's own error for each profile."],
] as const;

export default function Hardware() {
  const { status } = useTP();
  const [checks, setChecks] = useState<Check[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [t, setT] = useState<number | null>(null);
  const load = async () => {
    setBusy(true);
    try { const r = await api.hardware(); setChecks(r.checks); setT(r.t); } catch { setChecks(null); }
    setBusy(false);
  };
  useEffect(() => { load(); const id = setInterval(load, 10000); return () => clearInterval(id); }, [status?.mode]); // eslint-disable-line
  const groups = checks ? Array.from(new Set(checks.map((c) => c.group))) : [];
  const counts = checks ? { ok: checks.filter((c) => c.status === "ok").length, total: checks.length } : null;
  return (
    <>
      <section className="pad" style={{ paddingBottom: 28 }}>
        <h1 className="h1">Hardware</h1>
        <p className="lede" style={{ fontSize: 16 }}>Each lamp is a probe run on the board right now: interface type from <span className="mono">iw</span>, MCU round-trip over the
          Arduino Router Bridge, ESP32 firmware hello, camera and audio devices, display connector, lab agents. A configured device that does not answer is shown as not working.</p>
        <div className="row wrap" style={{ marginTop: 16, gap: 10 }}>
          <button className="btn" onClick={load} disabled={busy}>{busy ? "Checking…" : "↻ Re-run checks"}</button>
          {counts && <span className="chip mono">{counts.ok}/{counts.total} working</span>}
          {t && <span className="xs mono mute">checked {new Date(t * 1000).toLocaleTimeString()}</span>}
        </div>
      </section>
      <section className="band pad">
        <div className="panel" style={{ padding: 16 }}><Wiring /></div>
      </section>
      <section className="band pad">
        {groups.map((g) => (
          <div key={g} style={{ marginBottom: 22 }}>
            <div className="eyebrow" style={{ marginBottom: 10 }}>{g}</div>
            <div className="grid g2">
              {checks!.filter((c) => c.group === g).map((c) => (
                <div key={c.id} className="panel" style={{ borderColor: c.status === "ok" ? "rgba(12,154,75,.35)" : c.status === "fail" ? "rgba(226,59,62,.35)" : undefined }}>
                  <div className="panel-head">
                    <Lamp color={COLOR[c.status]} pulse={c.status === "ok"} />
                    <h3 className="h3">{c.label}</h3><span className="spacer" />
                    <span className={`chip ${c.status === "ok" ? "clean" : c.status === "fail" ? "adv" : c.status === "sim" ? "live" : "replay"}`}>{TEXT[c.status]}</span>
                  </div>
                  <div className="panel-body">
                    <div className="mono xs" style={{ wordBreak: "break-word" }}>{c.detail}</div>
                    {c.uses && <div className="small" style={{ marginTop: 8 }}><b style={{ fontWeight: 600 }}>Used for:</b> <span className="mute">{c.uses}</span></div>}
                    {c.hint && c.status !== "sim" && <div className="banner warn" style={{ marginTop: 10 }}>{c.hint}</div>}
                  </div>
                </div>
              ))}
            </div>
          </div>
        ))}
        {!checks && <div className="mute">Running checks…</div>}
        <div className="panel" style={{ marginTop: 10 }}>
          <div className="panel-head"><h3 className="h3">Troubleshooting</h3></div>
          <div className="panel-body" style={{ paddingTop: 0 }}>
            {TROUBLE.map(([t2, d]) => <details key={t2} className="disclose"><summary>{t2}</summary><p className="small mute" style={{ margin: "0 0 14px 26px" }}>{d}</p></details>)}
          </div>
        </div>
      </section>
    </>
  );
}
