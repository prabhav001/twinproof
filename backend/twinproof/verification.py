"""Canary verification on the onboard wlan0 radio (wpa_supplicant), with a labelled simulated backend.

Enterprise (WPA2/3-Enterprise) — the strong case
  Phase 1  probe: ca_cert="probe://" makes wpa_supplicant fetch the RADIUS server certificate chain
           and stop the exchange.  Only the anonymous outer identity is sent; no inner credentials.
           The depth-0 certificate's SHA-256 is compared with the pinned lab RADIUS certificate.
  Phase 2  (only if Phase 1 matched) full PEAP/MSCHAPv2 with ca_cert + domain_match and a dummy
           lab test account, proving the AP is backed by *our* RADIUS server.  If the server were
           not ours, TLS validation fails first and the inner credentials are never sent.

Personal (WPA2-PSK) — a weaker check, stated as such
  A completed 4-way handshake shows the AP knows the network key; a failure with the correct key
  shows it does not.  This cannot separate a legitimate AP from an attacker who knows the key (common
  in cafes), and the handshake gives the attacker material for an offline dictionary attack on the
  key, so it is opt-in.  WPA3-SAE does not have that offline-attack weakness.

Open networks have no cryptographic identity: result "not_applicable".
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import threading
import time
from typing import Callable, Optional

from .dot11 import channel_to_freq
from .models import new_id

log = logging.getLogger("twinproof.canary")

RE_CERT = re.compile(r"CTRL-EVENT-EAP-PEER-CERT depth=(\d+) subject='([^']*)'(?: hash=([0-9a-f]+))?")
RE_CERT_ERR = re.compile(r"CTRL-EVENT-EAP-TLS-CERT-ERROR reason=(\d+) depth=(\d+) subject='([^']*)' err='([^']*)'")


def default_route_iface() -> Optional[str]:
    try:
        out = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=3).stdout
    except Exception:
        return None
    m = re.search(r"\bdev (\S+)", out)
    return m.group(1) if m else None


def _q(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


class Verification(dict):
    pass


def new_record(bssid: str, ssid: str, security: str, mode: str) -> dict:
    return {"id": new_id("ver"), "bssid": bssid, "ssid": ssid, "security": security, "mode": mode, "status": "queued",
            "result": None, "summary": "", "expected": None, "observed": None, "started": None, "finished": None,
            "duration_s": None, "log": [], "phases": []}


def decide_enterprise(rec: dict, pin: str, ca_subject_hint: str, probe: dict, full: Optional[dict]) -> None:
    obs = {"subject": probe.get("subject"), "issuer": probe.get("issuer"), "sha256": probe.get("hash"),
           "tls_error": probe.get("error")}
    rec["observed"] = obs
    rec["expected"] = {"sha256": pin or None, "issuer": ca_subject_hint or None}
    if not probe.get("hash") and not probe.get("error"):
        rec["result"] = "unreachable" if not probe.get("associated") else "inconclusive"
        rec["summary"] = ("The canary could not reach the suspect AP." if rec["result"] == "unreachable"
                          else "The AP associated but presented no RADIUS certificate.")
        return
    if pin and probe.get("hash") and probe["hash"].lower() != pin.lower():
        rec["result"] = "cert_mismatch"
        same_name = (probe.get("subject") or "").strip() != "" and ca_subject_hint and ca_subject_hint in (probe.get("issuer") or "")
        rec["summary"] = (f"The AP presented a RADIUS certificate '{probe.get('subject')}' with SHA-256 "
                          f"{probe['hash'][:16]}…, not the pinned lab certificate {pin[:16]}…."
                          + (" The names are copied from ours; the key is not." if same_name else "")
                          + " No inner credentials were sent.")
        return
    if full is not None:
        if full.get("cert_error"):
            rec["result"] = "ca_untrusted"
            rec["summary"] = (f"TLS validation against the lab CA failed ({full['cert_error']}). "
                              f"The certificate was not issued by our CA; inner credentials were not sent.")
            return
        if full.get("eap_success"):
            rec["result"] = "cert_pinned_ok"
            rec["summary"] = ("The AP relayed our test account to the lab RADIUS server, which presented the pinned "
                              "certificate and accepted the dummy credentials. The AP is backed by our infrastructure.")
            return
        rec["result"] = "inconclusive"
        rec["summary"] = "Certificate matched the pin, but full authentication did not complete."
        return
    rec["result"] = "cert_pinned_ok" if pin else "inconclusive"
    rec["summary"] = ("The RADIUS certificate matches the pinned lab certificate." if pin
                      else "No pinned certificate configured; certificate recorded for review.")


class LiveCanary:
    def __init__(self, iface: str, cfg: dict):
        self.iface = iface
        self.cfg = cfg
        self.run_dir = cfg.get("run_dir", "/run/twinproof")

    def preflight(self) -> tuple[bool, str]:
        if not shutil.which("wpa_supplicant"):
            return False, "wpa_supplicant is not installed"
        if not os.path.exists(f"/sys/class/net/{self.iface}"):
            return False, f"canary interface {self.iface} not found"
        dr = default_route_iface()
        if dr == self.iface and not self.cfg.get("allow_default_route", False):
            return False, (f"{self.iface} carries the default route (management/internet). Move management to Ethernet "
                           f"first, or the canary would cut the connection.")
        return True, "ok"

    def _supplicant(self, conf: str, rec: dict, until: Callable[[str, dict], bool], timeout: float) -> dict:
        os.makedirs(self.run_dir, exist_ok=True)
        path = os.path.join(self.run_dir, f"canary-{rec['id']}.conf")
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(conf)
        subprocess.run(["nmcli", "device", "set", self.iface, "managed", "no"], capture_output=True, timeout=5)
        subprocess.run(["ip", "link", "set", self.iface, "up"], capture_output=True, timeout=5)
        state: dict = {"lines": 0}
        proc = subprocess.Popen(["wpa_supplicant", "-i", self.iface, "-D", "nl80211", "-c", path],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        deadline = time.time() + timeout
        try:
            assert proc.stdout
            while time.time() < deadline:
                line = proc.stdout.readline()
                if not line:
                    if proc.poll() is not None:
                        break
                    continue
                line = line.rstrip()
                if any(k in line for k in ("CTRL-EVENT", "Associated", "WPA:", "Trying to associate", "EAP", "rejected")):
                    rec["log"].append(f"{time.time() - rec['_t0']:6.2f}s  {line[:220]}")
                if "Trying to associate" in line or "Associated with" in line:
                    state["associated"] = True
                m = RE_CERT.search(line)
                if m:
                    depth, subj, h = int(m.group(1)), m.group(2), m.group(3)
                    if depth == 0:
                        state["subject"], state["hash"] = subj, h
                    elif depth == 1:
                        state["issuer"] = subj
                m = RE_CERT_ERR.search(line)
                if m:
                    state["cert_error"] = m.group(4)
                    state["error"] = m.group(4)
                if "CTRL-EVENT-EAP-SUCCESS" in line:
                    state["eap_success"] = True
                if "CTRL-EVENT-EAP-FAILURE" in line:
                    state["eap_failure"] = True
                if "CTRL-EVENT-CONNECTED" in line:
                    state["connected"] = True
                if "WRONG_KEY" in line or "4-Way Handshake failed" in line:
                    state["wrong_key"] = True
                if "CTRL-EVENT-ASSOC-REJECT" in line:
                    state["assoc_reject"] = True
                if until(line, state):
                    break
        finally:
            proc.terminate()
            try:
                proc.wait(3)
            except subprocess.TimeoutExpired:
                proc.kill()
            try:
                os.remove(path)
            except OSError:
                pass
        return state

    def _network_common(self, rec: dict, channel: Optional[int]) -> str:
        freq = f"\n  freq_list={channel_to_freq(channel)}" if channel else ""
        return f"  ssid={_q(rec['ssid'])}\n  bssid={rec['bssid']}\n  scan_ssid=1{freq}\n"

    def run(self, rec: dict, net_verify: dict, channel: Optional[int]) -> None:
        rec["_t0"] = time.time()
        sec = rec["security"]
        ctrl = "ctrl_interface=DIR=" + os.path.join(self.run_dir, "wpa") + "\nap_scan=1\n"
        if sec in ("WPA2-ENT", "WPA3-ENT", "WPA-ENT"):
            ent = net_verify.get("enterprise") or {}
            pin = (ent.get("server_cert_sha256") or "").lower()
            anon = ent.get("anonymous_identity", "anonymous@twinproof.lab")
            conf1 = ctrl + "network={\n" + self._network_common(rec, channel) + (
                f"  key_mgmt=WPA-EAP\n  eap=PEAP\n  identity={_q(anon)}\n  anonymous_identity={_q(anon)}\n"
                f"  password={_q('probe-only-no-credential')}\n  ca_cert=\"probe://\"\n  phase2=\"auth=MSCHAPV2\"\n}}\n")
            rec["phases"].append({"name": "probe", "detail": "fetch server certificate (no inner credentials)"})
            probe = self._supplicant(conf1, rec, lambda line, st: bool(st.get("hash") and st.get("issuer")) or "CTRL-EVENT-EAP-FAILURE" in line,
                                     float(self.cfg.get("timeout_s", 25)))
            full = None
            if probe.get("hash") and pin and probe["hash"].lower() == pin and ent.get("identity"):
                rec["phases"].append({"name": "authenticate", "detail": "PEAP/MSCHAPv2 with lab CA + domain_match, dummy test account"})
                conf2 = ctrl + "network={\n" + self._network_common(rec, channel) + (
                    f"  key_mgmt=WPA-EAP\n  eap=PEAP\n  identity={_q(ent['identity'])}\n  anonymous_identity={_q(anon)}\n"
                    f"  password={_q(ent.get('password', ''))}\n  ca_cert={_q(ent.get('ca_cert', ''))}\n"
                    f"  domain_match={_q(ent.get('domain_match', ''))}\n  phase2=\"auth=MSCHAPV2\"\n}}\n")
                full = self._supplicant(conf2, rec, lambda line, st: bool(st.get("connected") or st.get("eap_failure") or st.get("cert_error")),
                                        float(self.cfg.get("timeout_s", 25)))
            decide_enterprise(rec, pin, ent.get("ca_subject", ""), probe, full)
        elif sec in ("WPA2-PSK", "WPA-PSK", "WPA2/WPA3-PSK", "WPA3-SAE"):
            psk_cfg = net_verify.get("psk") or {}
            if not psk_cfg.get("passphrase") or not psk_cfg.get("allow_handshake_test", False):
                rec["result"] = "not_applicable"
                rec["summary"] = ("PSK handshake test is disabled for this network (it would expose handshake material "
                                  "for an offline guess of the key). Enable it only with a lab-only key.")
                return
            km = "SAE" if sec == "WPA3-SAE" else "WPA-PSK"
            keyline = f"  sae_password={_q(psk_cfg['passphrase'])}\n  ieee80211w=2\n" if km == "SAE" else f"  psk={_q(psk_cfg['passphrase'])}\n"
            conf = ctrl + "network={\n" + self._network_common(rec, channel) + f"  key_mgmt={km}\n{keyline}}}\n"
            rec["phases"].append({"name": "handshake", "detail": f"{km} handshake with the lab key"})
            st = self._supplicant(conf, rec, lambda line, s: bool(s.get("connected") or s.get("wrong_key")),
                                  float(self.cfg.get("timeout_s", 25)))
            rec["observed"] = {k: st.get(k) for k in ("associated", "connected", "wrong_key", "assoc_reject")}
            if st.get("connected"):
                rec["result"], rec["summary"] = "psk_handshake_ok", ("The AP completed the handshake: it knows the network key. "
                                                                     "This does not prove it is ours if the key is widely known.")
            elif st.get("wrong_key"):
                rec["result"], rec["summary"] = "psk_handshake_failed", ("The handshake failed with the correct network key: "
                                                                         "the AP does not hold the key it advertises protection with.")
            else:
                rec["result"], rec["summary"] = ("unreachable" if not st.get("associated") else "inconclusive"), "No handshake outcome before timeout."
        else:
            rec["result"] = "not_applicable"
            rec["summary"] = "Open network: there is no certificate or key that could prove the AP's identity."


class CanaryService:
    """One verification at a time; results are kept per BSSID and fed back into detection."""

    def __init__(self, live: Optional[LiveCanary], sim_backend: Optional[Callable[[dict, dict, Optional[int]], None]],
                 on_update: Callable[[dict], None]):
        self.live = live
        self.sim = sim_backend
        self.on_update = on_update
        self.latest: dict[str, dict] = {}
        self.history: list[dict] = []
        self._lock = threading.Lock()
        self.busy = False

    def request(self, bssid: str, ssid: str, security: str, net_verify: dict, channel: Optional[int], mode: str) -> dict:
        with self._lock:
            if self.busy:
                cur = next((r for r in self.history if r["status"] in ("queued", "running")), None)
                if cur:
                    return cur
            self.busy = True
        rec = new_record(bssid, ssid, security, mode)
        self.history.insert(0, rec)
        self.history = self.history[:100]
        self.latest[bssid] = rec
        threading.Thread(target=self._run, args=(rec, net_verify, channel), daemon=True, name="canary").start()
        return rec

    def _run(self, rec: dict, net_verify: dict, channel: Optional[int]) -> None:
        rec["status"], rec["started"] = "running", time.time()
        self.on_update(rec)
        try:
            if rec["security"] == "OPEN":
                rec["result"] = "not_applicable"
                rec["summary"] = "Open network: there is no certificate or key that could prove the AP's identity."
            elif rec["mode"] == "simulated":
                if not self.sim:
                    raise RuntimeError("no simulated RF environment")
                self.sim(rec, net_verify, channel)
            else:
                if not self.live:
                    raise RuntimeError("canary not configured")
                ok, why = self.live.preflight()
                if not ok:
                    rec["result"], rec["summary"] = "unavailable", why
                else:
                    self.live.run(rec, net_verify, channel)
        except Exception as exc:
            log.exception("canary")
            rec["result"], rec["summary"] = "error", f"{type(exc).__name__}: {exc}"
        rec.pop("_t0", None)
        rec["status"], rec["finished"] = "done", time.time()
        rec["duration_s"] = round(rec["finished"] - rec["started"], 2)
        self.busy = False
        self.on_update(rec)


# --------------------------------------------------------------------------- canary on a Raspberry Pi (fallback)
class RemoteCanary:
    """Runs the same LiveCanary code on a lab Pi's onboard Wi-Fi, through its lab agent (POST /canary).

    Used when the UNO Q's own wlan0 is not usable (preflight fails), or always when canary.backend is "pi".
    The Pi must not be broadcasting at that moment; its agent refuses otherwise.
    """

    def __init__(self, url: str, token: str, timeout_s: float):
        self.url = url.rstrip("/")
        self.token = token
        self.timeout = timeout_s

    def _call(self, method: str, path: str, body: Optional[dict] = None, timeout: float = 4.0) -> dict:
        import json
        import urllib.request
        req = urllib.request.Request(self.url + path, data=json.dumps(body).encode() if body is not None else None, method=method,
                                     headers={"Content-Type": "application/json", "X-Lab-Token": self.token})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read() or b"{}")

    def preflight(self) -> tuple[bool, str]:
        try:
            st = self._call("GET", "/status", timeout=1.5)
        except Exception as exc:                       # noqa: BLE001
            return False, f"lab agent {self.url} not reachable: {exc}"
        if st.get("running"):
            return False, f"{self.url} is broadcasting ({st.get('profile')}), its radio is busy"
        if not st.get("canary_capable", False):
            return False, f"{self.url} agent has no canary support (reinstall lab/pi-agent)"
        return True, "ok"

    def run(self, rec: dict, net_verify: dict, channel: Optional[int]) -> None:
        body = {"rec": {k: rec[k] for k in ("id", "bssid", "ssid", "security", "mode")}, "net_verify": net_verify, "channel": channel}
        out = self._call("POST", "/canary", body, timeout=2 * self.timeout + 15)
        r = out.get("rec") or {}
        for k in ("result", "summary", "observed", "expected"):
            if k in r:
                rec[k] = r[k]
        rec["phases"] = list(rec.get("phases") or []) + list(r.get("phases") or [])
        rec["log"] = [f"(run on the lab Pi at {self.url})"] + list(r.get("log") or [])
        if not rec.get("result"):
            rec["result"], rec["summary"] = "error", out.get("error") or "remote canary returned no result"


class CanaryRouter:
    """Chooses where the canary runs: the UNO Q's wlan0 first ("auto"), or a lab Pi."""

    def __init__(self, local: Optional[LiveCanary], remotes: list[RemoteCanary], backend: str = "auto"):
        self.local, self.remotes, self.backend = local, remotes, backend
        self._chosen = None
        self.last_choice = ""

    def _pick(self):
        reasons = []
        if self.backend in ("auto", "local") and self.local:
            ok, why = self.local.preflight()
            if ok:
                return self.local, "UNO Q wlan0"
            reasons.append(f"UNO Q wlan0: {why}")
            if self.backend == "local":
                return None, "; ".join(reasons)
        for r in self.remotes:
            ok, why = r.preflight()
            if ok:
                return r, f"lab Pi {r.url}"
            reasons.append(why)
        return None, "; ".join(reasons) or "no canary radio configured"

    def preflight(self) -> tuple[bool, str]:
        c, why = self._pick()
        self._chosen = c
        self.last_choice = why
        return (c is not None), (why if c is None else "ok")

    def run(self, rec: dict, net_verify: dict, channel: Optional[int]) -> None:
        c = self._chosen or self._pick()[0]
        self._chosen = None
        if c is None:
            raise RuntimeError("no canary radio available")
        rec.setdefault("phases", []).insert(0, {"name": "radio", "detail": self.last_choice or "UNO Q wlan0"})
        c.run(rec, net_verify, channel)
