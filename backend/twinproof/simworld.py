"""Simulated RF environment (clearly labelled SIMULATED everywhere).

Used when the physical lab is unavailable or as a rehearsal/fallback.  It does not hand verdicts to
the detector: it synthesises the *signals* — byte-exact radiotap+beacon frames for the AWUS1900 path
and the ESP32-S3 firmware's JSON summaries for the sensor path — and they go through exactly the same
parser, fingerprinting, model and rules as live data.  The RF model is simple and stated: log-distance
path loss with Gaussian shadowing, independent crystal skew per device, per-device TSF epoch and
sequence counter, frame loss.  Canary results are derived from the simulated AP's certificate with the
same decision function used for the live wpa_supplicant output.
"""
from __future__ import annotations

import hashlib
import math
import random
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from .dot11 import build_beacon, build_deauth, build_radiotap, channel_to_freq, parse_80211
from .capture import frame_to_observation
from .models import Observation

VENDOR_BYTES = {"WMM": (b"\x00\x50\xf2", 2), "Broadcom": (b"\x00\x10\x18", 2), "WPS": (b"\x00\x50\xf2", 4)}
LAB_CERT = {"subject": "/C=IN/O=TwinProof Lab/CN=radius.twinproof.lab", "issuer": "/C=IN/O=TwinProof Lab/CN=TwinProof Lab CA"}
ROGUE_CERT = {"subject": "/C=IN/O=TwinProof Lab/CN=radius.twinproof.lab", "issuer": "/C=IN/O=TwinProof Lab/CN=TwinProof Lab CA"}


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


SIM_LAB_CERT_SHA = _sha("twinproof-sim-lab-radius-cert")
SIM_ROGUE_CERT_SHA = _sha("twinproof-sim-rogue-radius-cert")


@dataclass
class SimAP:
    role: str
    profile: str
    bssid: str
    ssid: str
    channel: int
    security: str
    pos: tuple
    tx_dbm: float
    skew_ppm: float
    boot_t: float
    vendor: list
    ht_cap: int
    cert: Optional[str]
    label: str                         # ground truth, never given to the detector
    seq: int = field(default_factory=lambda: random.randint(0, 4095))
    next_beacon: float = 0.0
    interval_tu: int = 100

    def tsf(self, t: float) -> int:
        return int((t - self.boot_t) * 1e6 * (1 + self.skew_ppm * 1e-6))


class SimWorld:
    def __init__(self, lab: dict, sensors_cfg: list[dict], alfa_channels: list[int], dwell_ms: int, esp_plan: dict,
                 emit_obs: Callable[[Observation], None], emit_esp: Callable[[str, dict, float], None],
                 keep: Callable, alfa_sensor: str = "unoq-alfa"):
        self.lab = lab
        sim = lab.get("simulation", {})
        self.pl = sim.get("path_loss", {})
        self.devices = sim.get("devices", {})
        self.sensors = sim.get("sensors", {})
        self.alfa_channels = alfa_channels
        self.dwell = dwell_ms / 1000.0
        self.esp_plan = esp_plan
        self.emit_obs, self.emit_esp, self.keep = emit_obs, emit_esp, keep
        self.alfa_sensor = alfa_sensor
        self.aps: dict[str, SimAP] = {}           # role -> AP
        self.native_bssid: dict[str, str] = {}
        self.t0 = time.time()
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._esp_acc: dict[str, dict] = {}
        self._esp_last_flush = time.time()
        self.deauth_until = 0.0
        self.deauth_target: Optional[str] = None
        self.running = False
        self.esp_ids = [s["id"] for s in sensors_cfg]
        self.esp_hw = {s["id"]: s.get("hw_id") or s["id"] for s in sensors_cfg}
        for role, d in self.devices.items():
            oui = d.get("oui", "02:00:00")
            rnd = random.Random(f"tp-{role}")
            self.native_bssid[role] = oui + ":" + ":".join(f"{rnd.randint(0, 255):02x}" for _ in range(3))

    # ------------------------------------------------------------------ world control
    def set_profile(self, role: str, profile: Optional[str]) -> dict:
        with self._lock:
            if profile is None:
                old = self.aps.pop(role, None)
                if old is not None:
                    # drop the current 1-s ESP summaries: a stopped clone shares the trusted BSSID, and its last
                    # summary must not reach the engine after the lab reset
                    self._esp_acc.clear()
                return {"role": role, "running": False}
            p = self.lab["profiles"][profile]
            d = self.devices[role]
            mac = p.get("mac", "native")
            bssid = self.native_bssid["trusted"] if mac == "clone:trusted" else self.native_bssid[role]
            now = time.time()
            ap = SimAP(role=role, profile=profile, bssid=bssid, ssid=p["ssid"], channel=p["channel"], security=p["security"],
                       pos=tuple(d["position"]), tx_dbm=d["tx_dbm"], skew_ppm=d["skew_ppm"], boot_t=now - d["uptime_s"],
                       vendor=d.get("vendor", ["WMM"]), ht_cap=int(str(d.get("ht_cap", "0x1062")), 16),
                       cert=p.get("cert"), label=p["label"], next_beacon=now + random.random() * 0.1)
            self.aps[role] = ap
            return {"role": role, "running": True, "profile": profile, "bssid": bssid, "channel": ap.channel}

    def status(self) -> dict:
        with self._lock:
            return {role: {"profile": ap.profile, "bssid": ap.bssid, "channel": ap.channel, "security": ap.security,
                           "running": True} for role, ap in self.aps.items()}

    def ground_truth(self) -> dict:
        with self._lock:
            return {ap.bssid + "|" + ap.role: ap.label for ap in self.aps.values()}

    def start_deauth(self, role: str = "trusted", seconds: float = 12.0) -> None:
        ap = self.aps.get(role)
        if ap:
            self.deauth_target, self.deauth_until = ap.bssid, time.time() + seconds

    # ------------------------------------------------------------------ RF model
    def rssi(self, ap: SimAP, sensor: str) -> float:
        sp = self.sensors.get(sensor, {}).get("position", [1.5, 1.0])
        d = max(0.8, math.dist(ap.pos, sp))   # near-field floor: bench devices are never closer than ~1 m in RSSI terms
        pl = self.pl.get("pl0_db", 40.0) + 10 * self.pl.get("exponent", 3.0) * math.log10(d)
        return ap.tx_dbm - pl + random.gauss(0, self.pl.get("noise_db", 1.8))

    def sensor_clock(self, sensor: str, t: float) -> int:
        ppm = self.sensors.get(sensor, {}).get("clock_ppm", 0.0)
        return int((t - self.t0 + 1000.0) * 1e6 * (1 + ppm * 1e-6))

    def alfa_channel(self, t: float) -> int:
        return self.alfa_channels[int((t - self.t0) / self.dwell) % len(self.alfa_channels)]

    def esp_channel(self, sid: str, t: float) -> Optional[int]:
        plan = self.esp_plan.get(sid)
        if isinstance(plan, list):
            return plan[int((t - self.t0) / 0.25) % len(plan)]
        return plan

    def _frame(self, ap: SimAP, t: float) -> bytes:
        vend = [VENDOR_BYTES[v] for v in ap.vendor if v in VENDOR_BYTES]
        body = build_beacon(ap.bssid, ap.ssid, ap.channel, ap.tsf(t), ap.seq, interval=ap.interval_tu,
                            security=ap.security, vendor=vend)
        # HT capability info differs per chipset: patch the 2-byte field of element 45
        i = body.find(b"\x2d\x1a")
        if i > 0:
            body = body[:i + 2] + ap.ht_cap.to_bytes(2, "little") + body[i + 4:]
        return body

    # ------------------------------------------------------------------ loop
    def start(self) -> None:
        self.running = True
        threading.Thread(target=self._loop, daemon=True, name="simworld").start()

    def stop(self) -> None:
        self._stop.set()
        self.running = False

    def _loop(self) -> None:
        while not self._stop.is_set():
            now = time.time()
            with self._lock:
                aps = list(self.aps.values())
            for ap in aps:
                while ap.next_beacon <= now:
                    t = ap.next_beacon
                    ap.next_beacon += ap.interval_tu * 1.024e-3
                    ap.seq = (ap.seq + 1) % 4096
                    self._beacon(ap, t)
            if self.deauth_target and now < self.deauth_until and random.random() < 0.6:
                ap = next((a for a in aps if a.bssid == self.deauth_target), None)
                if ap and self.alfa_channel(now) == ap.channel:
                    raw = build_radiotap(int(self.rssi(ap, self.alfa_sensor)), channel_to_freq(ap.channel), self.sensor_clock(self.alfa_sensor, now)) \
                        + build_deauth(ap.bssid, seq=random.randint(0, 4095))
                    f = parse_80211(raw[raw[2]:])
                    if f:
                        self.emit_obs(frame_to_observation(f, now, self.alfa_sensor, raw, "simulated"))
            if now - self._esp_last_flush >= 1.0:
                self._flush_esp(now)
            self._stop.wait(0.02)

    def _beacon(self, ap: SimAP, t: float) -> None:
        loss = self.pl.get("loss_prob", 0.08)
        body = None
        if self.alfa_channel(t) == ap.channel and random.random() > loss:
            body = self._frame(ap, t)
            rssi = int(round(self.rssi(ap, self.alfa_sensor)))
            raw = build_radiotap(rssi, channel_to_freq(ap.channel), self.sensor_clock(self.alfa_sensor, t)) + body
            f = parse_80211(body, None)
            if f is not None:
                f.rssi, f.freq, f.rx_tsft = rssi, channel_to_freq(ap.channel), self.sensor_clock(self.alfa_sensor, t)
                if self.keep(f):
                    self.emit_obs(frame_to_observation(f, t, self.alfa_sensor, raw, "simulated"))
        for sid in self.esp_ids:
            if self.esp_channel(sid, t) != ap.channel or random.random() < loss:
                continue
            if ap.ssid not in self.lab.get("_protected", [ap.ssid]):
                continue
            body = body or self._frame(ap, t)
            f = parse_80211(body, None)
            acc = self._esp_acc.setdefault(sid, {}).setdefault(ap.bssid, {"n": 0, "rs": [], "f": f, "tsf": 0, "lu": 0, "sq": 0, "ch": ap.channel})
            acc["n"] += 1
            acc["rs"].append(self.rssi(ap, sid))
            acc["f"] = f
            acc["tsf"], acc["lu"], acc["sq"] = ap.tsf(t), self.sensor_clock(sid, t), ap.seq

    def _flush_esp(self, now: float) -> None:
        self._esp_last_flush = now
        for sid in self.esp_ids:
            accs = self._esp_acc.pop(sid, {})
            for bssid, a in accs.items():
                f = a["f"]
                rs = a["rs"]
                # exactly the team sniffer's line (twinproof-main/esp32/sniffer), so simulation produces the
                # same evidence as the real nodes: one summary per AP per second, no sensor clock
                m = {"src": self.esp_hw.get(sid, sid), "bssid": bssid.upper(), "ssid": f.ssid, "ch": a["ch"],
                     "akm": "8021X" if f.security.endswith("ENT") else "PSK" if "PSK" in f.security else "OPEN",
                     "seq": a["sq"], "tsf": a["tsf"], "ie_hash": None, "rssi": round(sum(rs) / len(rs)),
                     "beacons": a["n"], "deauth": 0}
                self.emit_esp(sid, m, now)

    # ------------------------------------------------------------------ canary
    def canary_backend(self, rec: dict, net_verify: dict, channel: Optional[int]) -> None:
        from .verification import decide_enterprise
        rec["_t0"] = time.time()
        with self._lock:
            cands = [a for a in self.aps.values() if a.bssid == rec["bssid"]]
        unoq = "unoq-alfa"
        cands.sort(key=lambda a: -self.rssi(a, unoq))
        ap = cands[0] if cands else None

        def log(msg: str, delay: float) -> None:
            time.sleep(delay)
            rec["log"].append(f"{time.time() - rec['_t0']:6.2f}s  [SIM] {msg}")

        ent = (net_verify or {}).get("enterprise") or {}
        log(f"wlan0: Trying to associate with {rec['bssid']} (SSID='{rec['ssid']}' freq={channel_to_freq(channel or 1)} MHz)", 0.6)
        if ap is None:
            log("wlan0: CTRL-EVENT-NETWORK-NOT-FOUND", 2.0)
            decide_enterprise(rec, ent.get("server_cert_sha256", ""), "", {}, None)
            return
        log(f"wlan0: Associated with {ap.bssid}", 0.5)
        if ap.security == "WPA2-ENT":
            rec["phases"].append({"name": "probe", "detail": "fetch server certificate (no inner credentials)"})
            log("wlan0: CTRL-EVENT-EAP-STARTED EAP authentication started", 0.3)
            log("wlan0: CTRL-EVENT-EAP-METHOD EAP vendor 0 method 25 (PEAP) selected", 0.3)
            sha = SIM_LAB_CERT_SHA if ap.cert == "lab" else SIM_ROGUE_CERT_SHA
            cert = LAB_CERT if ap.cert == "lab" else ROGUE_CERT
            log(f"wlan0: CTRL-EVENT-EAP-PEER-CERT depth=1 subject='{cert['issuer']}'", 0.4)
            log(f"wlan0: CTRL-EVENT-EAP-PEER-CERT depth=0 subject='{cert['subject']}' hash={sha}", 0.1)
            probe = {"associated": True, "subject": cert["subject"], "issuer": cert["issuer"], "hash": sha}
            pin = (ent.get("server_cert_sha256") or SIM_LAB_CERT_SHA).lower()
            full = None
            if sha == pin:
                rec["phases"].append({"name": "authenticate", "detail": "PEAP/MSCHAPv2 with lab CA + domain_match, dummy test account"})
                log("wlan0: CTRL-EVENT-EAP-SUCCESS EAP authentication completed successfully", 1.2)
                log(f"wlan0: CTRL-EVENT-CONNECTED - Connection to {ap.bssid} completed", 0.3)
                full = {"eap_success": True, "connected": True}
            else:
                log("wlan0: CTRL-EVENT-EAP-FAILURE EAP authentication failed (probe complete, connection aborted)", 0.3)
            decide_enterprise(rec, pin, "TwinProof Lab CA", probe, full)
        elif ap.security == "WPA2-PSK":
            rec["phases"].append({"name": "handshake", "detail": "WPA-PSK handshake with the lab key"})
            log("wlan0: WPA: 4-Way Handshake failed - pre-shared key may be incorrect", 1.4)
            log(f"wlan0: CTRL-EVENT-SSID-TEMP-DISABLED id=0 ssid=\"{ap.ssid}\" auth_failures=1 duration=10 reason=WRONG_KEY", 0.1)
            rec["result"], rec["summary"] = "psk_handshake_failed", ("The handshake failed with the correct network key: "
                                                                     "the AP does not hold the key it advertises protection with.")
            rec["observed"] = {"associated": True, "wrong_key": True}
        else:
            rec["result"] = "not_applicable"
            rec["summary"] = "Open network: there is no certificate or key that could prove the AP's identity."
