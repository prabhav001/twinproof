import { useEffect, useMemo, useState } from "react";

/* Interactive figures for the Overview / Walkthrough.  Each caption says what is real and what is a
   model.  The RF figure uses the same log-distance model as the simulated environment. */

const SENSORS = [
  { id: "esp32-a", label: "Sensor A", x: 0.2, y: 1.8, c: "var(--hw)" },
  { id: "unoq-alfa", label: "UNO Q", x: 1.5, y: 1.0, c: "var(--ink)" },
  { id: "esp32-b", label: "Sensor B", x: 2.8, y: 1.8, c: "var(--hw)" },
];
const TRUSTED = { x: 0.4, y: 0.3 };
const rssiAt = (ap: { x: number; y: number }, s: { x: number; y: number }, tx: number) =>
  tx - (40 + 30 * Math.log10(Math.max(0.8, Math.hypot(ap.x - s.x, ap.y - s.y))));

/** The attack and TwinProof's three receivers on the bench; drag the slider to move the impostor. */
export function TwinScene({ compact = false }: { compact?: boolean }) {
  const [tx, setTx] = useState(2.6);
  const [t, setT] = useState(0);
  useEffect(() => {
    let raf = 0;
    const t0 = performance.now();
    const step = (now: number) => { setT(((now - t0) / 1000) % 2); raf = requestAnimationFrame(step); };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, []);
  const twin = { x: tx, y: 1.9 - (tx / 3) * 0.6 };
  const W = 600, H = compact ? 300 : 340, sx = (x: number) => 40 + x * 170, sy = (y: number) => 30 + y * 120;
  const rT = SENSORS.map((s) => rssiAt(TRUSTED, s, 15));
  const rE = SENSORS.map((s) => rssiAt(twin, s, 18));
  const d2 = rT.reduce((a, v, i) => a + ((rE[i] - v) ** 2) / (9 + 2), 0);
  const ring = (cx: number, cy: number, color: string, phase: number) =>
    [0, 1, 2].map((k) => {
      const p = ((t + phase + k * 0.66) % 2) / 2;
      return <circle key={k} cx={cx} cy={cy} r={8 + p * 70} fill="none" stroke={color} strokeOpacity={0.5 * (1 - p)} />;
    });
  return (
    <figure className="fig">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Trusted AP, impostor and three receivers on the bench">
        <rect x={20} y={14} width={W - 40} height={H - 28} rx={0} fill="var(--surface-2)" stroke="var(--line-2)" />
        {ring(sx(TRUSTED.x), sy(TRUSTED.y), "var(--clean)", 0)}
        {ring(sx(twin.x), sy(twin.y), "var(--adv)", 0.4)}
        {SENSORS.map((s, i) => (
          <g key={s.id}>
            <line x1={sx(s.x)} y1={sy(s.y)} x2={sx(TRUSTED.x)} y2={sy(TRUSTED.y)} stroke="var(--clean)" strokeDasharray="2 4" opacity={0.5} />
            <line x1={sx(s.x)} y1={sy(s.y)} x2={sx(twin.x)} y2={sy(twin.y)} stroke="var(--adv)" strokeDasharray="2 4" opacity={0.5} />
            <rect x={sx(s.x) - 9} y={sy(s.y) - 9} width={18} height={18} rx={0} fill={s.c} />
            <text x={sx(s.x)} y={sy(s.y) + 24} textAnchor="middle" style={{ font: "600 10px var(--mono)", fill: "var(--ink-2)" }}>{s.label}</text>
            {!compact && <text x={sx(s.x)} y={sy(s.y) + 37} textAnchor="middle" style={{ font: "500 9.5px var(--mono)", fill: "var(--ink-3)" }}>
              <tspan fill="var(--clean-ink)">{rT[i].toFixed(0)}</tspan> / <tspan fill="var(--adv-ink)">{rE[i].toFixed(0)}</tspan> dBm</text>}
          </g>
        ))}
        <g>
          <circle cx={sx(TRUSTED.x)} cy={sy(TRUSTED.y)} r={11} fill="var(--clean)" />
          <text x={sx(TRUSTED.x) + 18} y={sy(TRUSTED.y) - 2} style={{ font: "600 11px var(--mono)", fill: "var(--clean-ink)" }}>TwinProof_Lab_Ent</text>
          <text x={sx(TRUSTED.x) + 18} y={sy(TRUSTED.y) + 12} style={{ font: "400 10px var(--sans)", fill: "var(--ink-3)" }}>trusted AP, approved BSSID</text>
        </g>
        <g>
          <circle cx={sx(twin.x)} cy={sy(twin.y)} r={11} fill="var(--adv)" />
          <text x={sx(twin.x) - 16} y={sy(twin.y) - 18} textAnchor="end" style={{ font: "600 11px var(--mono)", fill: "var(--adv-ink)" }}>TwinProof_Lab_Ent</text>
          <text x={sx(twin.x) - 16} y={sy(twin.y) - 4} textAnchor="end" style={{ font: "400 10px var(--sans)", fill: "var(--ink-3)" }}>impostor, same name</text>
        </g>
      </svg>
      {!compact && (
        <div className="row" style={{ gap: 14, marginTop: 8 }}>
          <span className="xs mono mute" style={{ whiteSpace: "nowrap" }}>impostor position</span>
          <input type="range" className="slider" min={0.4} max={2.9} step={0.05} value={tx} onChange={(e) => setTx(+e.target.value)} />
          <span className={`chip mono ${d2 > 16.3 ? "adv" : "clean"}`} style={{ whiteSpace: "nowrap" }}>
            RF distance d² = {d2.toFixed(1)} {d2 > 16.3 ? "(anomalous)" : "(consistent)"}</span>
        </div>
      )}
      <figcaption><b>Model figure.</b> Every beacon field can be copied, but the impostor cannot stand where the trusted AP stands. Three receivers
        give each AP an RSSI vector (green trusted / red impostor, dBm); TwinProof learns the trusted vector's distribution and tests new ones
        against it (χ² threshold 16.3 for 3 receivers, p = 0.001). Move the impostor next to the trusted AP and the test can no longer separate them:
        that is why RF position is one evidence class, never the verdict.</figcaption>
    </figure>
  );
}

/** Which parts of an AP's identity an attacker can copy. */
export function IdentityAnatomy() {
  const rows: [string, string, boolean, string][] = [
    ["SSID", "network name", true, "copied in one line of hostapd.conf"],
    ["BSSID", "MAC address", true, "ip link set … address"],
    ["Security / RSN", "WPA2-Enterprise, ciphers, PMF", true, "copied, or downgraded to lure clients"],
    ["Element layout", "rates, HT caps, vendor elements", false, "partly copyable; differs by chipset and driver"],
    ["TSF clock", "64-bit µs timer in every beacon", false, "one radio = one clock; a clone adds a second timeline"],
    ["Clock skew", "crystal error, ppm", false, "hardware property; not copyable with commodity radios"],
    ["Position", "RSSI vector at 3 receivers", false, "the impostor is somewhere else"],
    ["RADIUS certificate key", "proved by the canary", false, "names can be copied; the private key cannot"],
  ];
  return (
    <div className="tbl-wrap">
      <table className="tbl">
        <thead><tr><th>Field</th><th>What it is</th><th>Copyable?</th><th>TwinProof check</th></tr></thead>
        <tbody>
          {rows.map(([f, w, c, n]) => (
            <tr key={f}><td><b style={{ fontWeight: 600 }}>{f}</b></td><td className="small mute">{w}</td>
              <td>{c ? <span className="chip replay">yes</span> : <span className="chip clean">no / hard</span>}</td><td className="small">{n}</td></tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Security ladder with the expected and observed configuration highlighted. */
export function SecurityLadder({ expected = "WPA2-ENT", observed }: { expected?: string; observed?: string | null }) {
  const steps = ["OPEN", "WEP", "WPA-PSK", "WPA2-PSK", "WPA3-SAE", "WPA2-ENT", "WPA3-ENT"];
  return (
    <div>
      <div className="ladder">
        {steps.map((s, i) => (
          <div key={s} className={`rung ${s === expected ? "exp" : ""} ${s === observed && observed !== expected ? "obs" : ""}`} style={{ height: 26 + i * 16 }}>
            <span className="mono">{s}</span>
            {s === expected && <em>expected</em>}
            {s === observed && observed !== expected && <em>observed</em>}
          </div>
        ))}
      </div>
      <figcaption>A twin that advertises a weaker configuration (or an open network) for a protected name is a downgrade: clients configured
        to "remember" the SSID may join without the protection they expect. Enterprise ↔ personal is a different trust model and is flagged too.</figcaption>
    </div>
  );
}

/** Two TSF timelines behind one BSSID (illustration, or real tracks when provided). */
export function TsfTracks({ tracks }: { tracks?: { id: number; tsf_s: number; beacons_30s: number }[] }) {
  const pts = useMemo(() => {
    const out: { x: number; y: number; k: number }[] = [];
    for (let i = 0; i < 40; i++) {
      out.push({ x: i, y: 20 + i * 1.0, k: 0 });
      if (i > 14 && i % 1 === 0) out.push({ x: i + 0.5, y: 4 + (i - 14) * 1.0, k: 1 });
    }
    return out;
  }, []);
  return (
    <figure className="fig">
      <svg viewBox="0 0 560 220" role="img" aria-label="Two TSF timelines">
        <rect x={0} y={0} width={560} height={220} fill="none" />
        <line x1={40} y1={190} x2={540} y2={190} stroke="var(--line-2)" />
        <line x1={40} y1={10} x2={40} y2={190} stroke="var(--line-2)" />
        <text x={540} y={208} textAnchor="end" style={{ font: "500 10px var(--mono)", fill: "var(--ink-3)" }}>receive time →</text>
        <text x={46} y={18} style={{ font: "500 10px var(--mono)", fill: "var(--ink-3)" }}>TSF in beacon</text>
        {pts.map((p, i) => <circle key={i} cx={40 + p.x * 12.5} cy={190 - p.y * 2.9} r={3} fill={p.k ? "var(--adv)" : "var(--clean)"} />)}
        <text x={300} y={52} style={{ font: "600 10.5px var(--mono)", fill: "var(--clean-ink)" }}>track 1, trusted AP (up 24 h)</text>
        <text x={330} y={150} style={{ font: "600 10.5px var(--mono)", fill: "var(--adv-ink)" }}>track 2, clone (up 40 min)</text>
        <line x1={40 + 14.5 * 12.5} y1={14} x2={40 + 14.5 * 12.5} y2={190} stroke="var(--adv)" strokeDasharray="3 3" />
        <text x={40 + 14.5 * 12.5 + 4} y={24} style={{ font: "500 9.5px var(--mono)", fill: "var(--adv-ink)" }}>clone switched on</text>
      </svg>
      <figcaption>{tracks && tracks.length ? <><b>Live:</b> {tracks.length} track(s) on this BSSID: {tracks.map((t) => `#${t.id} TSF ${t.tsf_s.toFixed(0)} s (${t.beacons_30s} beacons/30 s)`).join(", ")}.</>
        : <><b>Illustration.</b> Every beacon carries the AP's 64-bit microsecond timer. One radio produces one rising line; a clone with the same BSSID adds a second, offset line (its own boot time) and doubles the beacon rate.</>}
        {" "}An attacker would need to set the TSF of commodity hardware to match, which most drivers do not allow; TwinProof also compares clock skew.</figcaption>
    </figure>
  );
}

/** How the canary verifies without exposing credentials. */
export function CanaryFlow() {
  const msgs: [number, number, number, string, string][] = [
    [70, 300, 70, "probe request / association (wlan0)", "var(--hw)"],
    [300, 530, 98, "EAP-PEAP start, outer identity: anonymous@", "var(--hw)"],
    [530, 70, 126, "TLS ServerHello + RADIUS server certificate", "var(--ink)"],
    [70, 70, 150, "SHA-256(cert) = pinned lab cert ?", "var(--warn)"],
    [70, 300, 182, "mismatch → abort. Inner credentials never sent", "var(--adv)"],
    [70, 530, 208, "match → PEAP/MSCHAPv2 with dummy lab account", "var(--clean)"],
  ];
  return (
    <figure className="fig">
      <svg viewBox="0 0 600 240" role="img" aria-label="Canary verification flow">
        {[{ x: 70, t: "UNO Q, wlan0", s: "canary client" }, { x: 300, t: "SUSPECT AP", s: "same SSID" }, { x: 530, t: "RADIUS", s: "server behind the AP" }].map((n) => (
          <g key={n.t}><rect x={n.x - 64} y={10} width={128} height={40} rx={0} fill="#fff" stroke="var(--ink)" />
            <text x={n.x} y={28} textAnchor="middle" style={{ font: "600 10.5px var(--mono)", fill: "var(--ink)" }}>{n.t}</text>
            <text x={n.x} y={42} textAnchor="middle" style={{ font: "400 9.5px var(--sans)", fill: "var(--ink-3)" }}>{n.s}</text>
            <line x1={n.x} x2={n.x} y1={50} y2={232} stroke="var(--line-3)" strokeDasharray="3 4" /></g>
        ))}
        {msgs.map(([a, b, y, t, c], k) => a === b ? (
          <g key={k}><rect x={a + 6} y={y - 12} width={230} height={18} rx={0} fill="var(--warn-soft)" />
            <text x={a + 12} y={y + 1} style={{ font: "600 9.5px var(--mono)", fill: "var(--warn-ink)" }}>{t}</text></g>
        ) : (
          <g key={k}><line x1={a} x2={b + (b > a ? -6 : 6)} y1={y} y2={y} stroke={c} strokeWidth={1.4} />
            <path d={b > a ? `M${b - 8},${y - 4} L${b},${y} L${b - 8},${y + 4}` : `M${b + 8},${y - 4} L${b},${y} L${b + 8},${y + 4}`} fill={c} />
            <text x={(a + b) / 2} y={y - 5} textAnchor="middle" style={{ font: "500 9.5px var(--mono)", fill: "var(--ink-2)" }}>{t}</text></g>
        ))}
      </svg>
      <figcaption>wpa_supplicant runs a <b>probe</b> first (<span className="mono">ca_cert="probe://"</span>): it fetches the server certificate and stops.
        Only if the certificate's SHA-256 equals the pinned lab RADIUS certificate does the canary authenticate, with a dummy lab account and
        CA + domain validation. A twin can copy every name in the certificate; it cannot produce the private key of ours.</figcaption>
    </figure>
  );
}

/** The bench seen from above with live sensors and APs (positions from the configuration). */
export function BenchMap({ sensors, aps, height = 300 }: {
  sensors: { id: string; label: string; status: string; position?: number[] }[];
  aps: { bssid: string; verdict: string; approved: boolean; rssi: Record<string, number>; label: string | null }[];
  layout?: any; height?: number;
}) {
  const W = 600, H = height, sx = (x: number) => 40 + x * 170, sy = (y: number) => 34 + y * ((H - 80) / 2.1);
  const pos: Record<string, number[]> = {};
  for (const s of sensors) if (s.position) pos[s.id] = s.position;
  // place each AP at the RSSI-weighted centroid of the receivers (a display aid, not localisation)
  const apPos = aps.map((a) => {
    let wx = 0, wy = 0, w = 0;
    const mx = Math.max(...Object.values(a.rssi));
    for (const [sid, r] of Object.entries(a.rssi)) {
      const p = pos[sid];
      if (!p) continue;
      const k = Math.exp((r - mx) / 4);          // softmax over receivers, 4 dB temperature
      wx += p[0] * k; wy += p[1] * k; w += k;
    }
    return w ? { a, x: wx / w, y: Math.max(0.05, wy / w - 0.55) } : { a, x: 1.5, y: 0.2 };
  });
  return (
    <figure className="fig">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Bench map">
        <rect x={20} y={14} width={W - 40} height={H - 28} rx={0} fill="var(--surface-2)" stroke="var(--line-2)" />
        {apPos.map(({ a, x, y }) => Object.keys(a.rssi).filter((s) => pos[s]).map((sid) => (
          <line key={a.bssid + sid} x1={sx(pos[sid][0])} y1={sy(pos[sid][1])} x2={sx(x)} y2={sy(y)}
            stroke={a.verdict === "NORMAL" ? "var(--ok)" : a.verdict === "SUSPICIOUS" ? "var(--sus)" : "var(--bad)"} strokeDasharray="2 4" opacity={0.55} />
        )))}
        {sensors.map((s) => s.position && (
          <g key={s.id}>
            <rect x={sx(s.position[0]) - 10} y={sy(s.position[1]) - 10} width={20} height={20} rx={0}
              fill={s.status === "connected" ? (s.id === "unoq-alfa" ? "var(--ink)" : "var(--hw)") : "var(--ink-4)"} />
            <text x={sx(s.position[0])} y={sy(s.position[1]) + 26} textAnchor="middle" style={{ font: "600 10px var(--mono)", fill: "var(--ink-2)" }}>
              {s.id === "unoq-alfa" ? "UNO Q" : s.label.split(/[,·]/)[0].trim()}</text>
          </g>
        ))}
        {apPos.map(({ a, x, y }) => {
          const c = a.verdict === "NORMAL" ? "var(--ok)" : a.verdict === "SUSPICIOUS" ? "var(--sus)" : "var(--bad)";
          return (
            <g key={a.bssid}>
              {a.verdict !== "NORMAL" && <circle cx={sx(x)} cy={sy(y)} r={14} fill="none" stroke={c} className="halo" />}
              <circle cx={sx(x)} cy={sy(y)} r={9} fill={c} />
              <text x={sx(x) + 14} y={sy(y) + 4} style={{ font: "600 10px var(--mono)", fill: "var(--ink)" }}>{a.label ?? a.bssid.slice(-8)}</text>
            </g>
          );
        })}
      </svg>
      <figcaption>Receivers at their configured positions. APs are drawn at the RSSI-weighted centroid of the receivers that hear them:
        a display aid, not a localisation claim.</figcaption>
    </figure>
  );
}

/** Guilloche rosette, the anti-counterfeiting line work of banknotes and passports.  Drawn once, single ink, no fill. */
export function Guilloche() {
  const d = useMemo(() => {
    const paths: string[] = [];
    const R = 300, cx = 320, cy = 320;
    for (let ring = 0; ring < 3; ring++) {
      const base = R * (0.52 + ring * 0.17), amp = 18 + ring * 6, lobes = 18 + ring * 6;
      for (let k = 0; k < 14; k++) {
        const phase = (k / 14) * ((Math.PI * 2) / lobes);
        let p = "";
        for (let i = 0; i <= 720; i++) {
          const t = (i / 720) * Math.PI * 2;
          const r = base + amp * Math.sin(lobes * t + phase * lobes) + 6 * Math.sin(3 * t + ring);
          p += (i ? "L" : "M") + (cx + r * Math.cos(t)).toFixed(1) + "," + (cy + r * Math.sin(t)).toFixed(1);
        }
        paths.push(p);
      }
    }
    return paths;
  }, []);
  return (
    <svg className="guilloche" viewBox="0 0 640 640" aria-hidden>
      {d.map((p, i) => <path key={i} d={p} fill="none" stroke="var(--guilloche)" strokeWidth={0.6} />)}
    </svg>
  );
}
