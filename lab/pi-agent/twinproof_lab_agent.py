#!/usr/bin/env python3
"""TwinProof lab agent for a Raspberry Pi test access point (stdlib + PyYAML only).

The UNO Q's scenario controller calls this agent over the isolated lab Ethernet to switch the Pi's
hostapd between the allow-listed profiles in profiles.yaml.  It accepts nothing else: no shell
commands, no file paths, no free-form configuration.

    GET  /status                    -> {role, profile, running, bssid, channel, iface, ...}
    POST /profile {"profile": name, "mac": "aa:bb:.."(only for clone profiles)}
    POST /stop
    POST /canary  {"rec": {...}, "net_verify": {...}, "channel": n}
                  runs the TwinProof canary (backend/twinproof/verification.py, shipped next to this file) on
                  this Pi's Wi-Fi: the fallback when the UNO Q's own wlan0 is not usable.  Refused while
                  this Pi is broadcasting.

Every request needs the header  X-Lab-Token: <token from /etc/twinproof-lab/agent.yaml>.
Secrets (token, dummy RADIUS password, lab PSK) live only in agent.yaml on the Pi, never in git.

    sudo python3 twinproof_lab_agent.py --selftest     # start every profile of this role once, then restore
"""
from __future__ import annotations

import hmac
import json
import os
import re
import subprocess
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

CONF = Path(os.getenv("TP_AGENT_CONF", "/etc/twinproof-lab/agent.yaml"))
HERE = Path(__file__).resolve().parent
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def load():
    c = yaml.safe_load(CONF.read_text())
    c.setdefault("iface", "wlan0")
    c.setdefault("listen", "0.0.0.0")
    c.setdefault("port", 8780)
    c.setdefault("profiles", str(HERE / "profiles.yaml"))
    c.setdefault("certs", "/etc/twinproof-lab/certs")
    c.setdefault("run_dir", "/run/twinproof-lab")
    return c


CFG = load()
LAB = yaml.safe_load(Path(CFG["profiles"]).read_text())
# secrets from agent.yaml (written by install.sh from lab-secrets.env) override anything in profiles.yaml
LAB.setdefault("network", {})
for k in ("radius_identity", "radius_password", "psk"):
    if CFG.get(k):
        LAB["network"][k] = CFG[k]
sys.path.insert(0, str(HERE))
try:
    from twinproof.verification import LiveCanary     # copied by install.sh
    CANARY_OK = True
except Exception:                                    # noqa: BLE001
    LiveCanary = None
    CANARY_OK = False
CANARY_LOCK = threading.Lock()
STATE = {"profile": None, "proc": None, "started": None, "native_mac": None, "mac": None, "log": deque(maxlen=60), "error": None}
LOCK = threading.Lock()


def sh(*cmd, check=True):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(cmd)}: {p.stderr.strip() or p.stdout.strip()}")
    return p.stdout.strip()


def iface_mac() -> str:
    return Path(f"/sys/class/net/{CFG['iface']}/address").read_text().strip().lower()


def set_mac(mac: str) -> None:
    sh("ip", "link", "set", CFG["iface"], "down")
    sh("ip", "link", "set", CFG["iface"], "address", mac)
    sh("ip", "link", "set", CFG["iface"], "up")


def render(name: str) -> str:
    p = LAB["profiles"][name]
    net = LAB["network"]
    lines = [f"interface={CFG['iface']}", "driver=nl80211", f"ssid={p['ssid']}", "hw_mode=g", f"channel={p['channel']}",
             f"country_code={net.get('country', 'IN')}", "ieee80211d=1", "ieee80211n=1", "wmm_enabled=1", "beacon_int=100",
             "auth_algs=1", f"ctrl_interface={CFG['run_dir']}/hostapd", "ignore_broadcast_ssid=0"]
    sec = p["security"]
    if sec == "WPA2-ENT":
        if not net.get("radius_password"):
            raise ValueError("radius_password missing: reinstall this Pi with lab-secrets.env (lab/make_lab_bundle.sh)")
        prefix = "lab" if p.get("cert") == "lab" else "rogue"
        for f in (f"{prefix}-ca.pem", f"{prefix}-radius.pem", f"{prefix}-radius.key"):
            if not (Path(CFG["certs"]) / f).exists():
                raise ValueError(f"certificate file {f} missing in {CFG['certs']}: reinstall with the lab bundle")
        users = Path(CFG["run_dir"]) / "eap_users"
        users.write_text("* PEAP\n" f"\"{net['radius_identity']}\" MSCHAPV2 \"{net['radius_password']}\" [2]\n")
        os.chmod(users, 0o600)
        lines += ["ieee8021x=1", "eap_server=1", f"eap_user_file={users}",
                  f"ca_cert={CFG['certs']}/{prefix}-ca.pem", f"server_cert={CFG['certs']}/{prefix}-radius.pem",
                  f"private_key={CFG['certs']}/{prefix}-radius.key", "wpa=2", "wpa_key_mgmt=WPA-EAP", "rsn_pairwise=CCMP"]
    elif sec == "WPA2-PSK":
        lines += ["wpa=2", "wpa_key_mgmt=WPA-PSK", f"wpa_passphrase={p.get('passphrase') or net['psk']}", "rsn_pairwise=CCMP"]
    elif sec != "OPEN":
        raise ValueError(f"unsupported security {sec}")
    return "\n".join(lines) + "\n"


def stop() -> None:
    proc = STATE["proc"]
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
    STATE["proc"] = None
    STATE["profile"] = None
    if STATE["native_mac"] and iface_mac() != STATE["native_mac"]:
        try:
            set_mac(STATE["native_mac"])
        except RuntimeError as exc:
            STATE["error"] = str(exc)


def _reader(proc) -> None:
    for line in proc.stdout:
        STATE["log"].append(f"{time.strftime('%H:%M:%S')} {line.rstrip()[:200]}")


def start(name: str, mac: str | None) -> None:
    if name not in LAB["profiles"]:
        raise ValueError("unknown profile")
    p = LAB["profiles"][name]
    if p.get("role") != CFG["role"]:
        raise ValueError(f"profile {name} belongs to role {p.get('role')}, this agent is {CFG['role']}")
    stop()
    STATE["native_mac"] = STATE["native_mac"] or iface_mac()
    want = STATE["native_mac"]
    if str(p.get("mac", "native")).startswith("clone:"):
        if not mac or not MAC_RE.match(mac.lower()):
            raise ValueError("clone profile needs the 'mac' of the AP to clone")
        want = mac.lower()
    if iface_mac() != want:
        set_mac(want)
    Path(CFG["run_dir"]).mkdir(parents=True, exist_ok=True)
    conf = Path(CFG["run_dir"]) / "hostapd.conf"
    conf.write_text(render(name))
    os.chmod(conf, 0o600)
    subprocess.run(["nmcli", "device", "set", CFG["iface"], "managed", "no"], capture_output=True)
    subprocess.run(["rfkill", "unblock", "wlan"], capture_output=True)
    proc = subprocess.Popen(["hostapd", str(conf)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    STATE.update(proc=proc, profile=name, started=time.time(), error=None, mac=want)
    threading.Thread(target=_reader, args=(proc,), daemon=True).start()
    deadline = time.time() + 12
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError("hostapd exited: " + " | ".join(list(STATE["log"])[-6:]))
        if any("AP-ENABLED" in l for l in STATE["log"]):
            return
        time.sleep(0.2)
    raise RuntimeError("hostapd did not report AP-ENABLED within 12 s: " + " | ".join(list(STATE["log"])[-6:]))


def _esp_status() -> str:
    p = subprocess.run(["systemctl", "is-active", "twinproof-esp-forward"], capture_output=True, text=True)
    return p.stdout.strip() or "not installed"


def canary(body: dict) -> dict:
    if not CANARY_OK:
        raise RuntimeError("canary code not installed on this Pi")
    proc = STATE["proc"]
    if proc and proc.poll() is None:
        raise RuntimeError(f"this Pi is broadcasting {STATE['profile']}; its radio is busy")
    if not CANARY_LOCK.acquire(blocking=False):
        raise RuntimeError("a canary run is already in progress")
    try:
        r = dict(body.get("rec") or {})
        rec = {"id": str(r.get("id", "remote"))[:40], "bssid": str(r.get("bssid", "")).lower(), "ssid": str(r.get("ssid", ""))[:32],
               "security": str(r.get("security", "")), "mode": "live", "status": "running", "result": None, "summary": "",
               "expected": None, "observed": None, "log": [], "phases": []}
        if not MAC_RE.match(rec["bssid"]):
            raise ValueError("bad bssid")
        ch = body.get("channel")
        c = LiveCanary(CFG["iface"], {"timeout_s": 25, "run_dir": CFG["run_dir"] + "/canary", "allow_default_route": True})
        ok, why = c.preflight()
        if not ok:
            rec["result"], rec["summary"] = "unavailable", why
        else:
            subprocess.run(["rfkill", "unblock", "wlan"], capture_output=True)
            c.run(rec, body.get("net_verify") or {}, int(ch) if ch else None)
        rec.pop("_t0", None)
        return rec
    finally:
        CANARY_LOCK.release()


def status() -> dict:
    proc = STATE["proc"]
    running = bool(proc and proc.poll() is None)
    p = LAB["profiles"].get(STATE["profile"] or "", {})
    return {"role": CFG["role"], "profile": STATE["profile"] if running else None, "running": running,
            "bssid": iface_mac() if running else None, "native_mac": STATE["native_mac"] or iface_mac(),
            "channel": p.get("channel") if running else None, "security": p.get("security") if running else None,
            "iface": CFG["iface"], "uptime_s": round(time.time() - STATE["started"], 1) if running and STATE["started"] else None,
            "error": STATE["error"], "log_tail": list(STATE["log"])[-12:], "canary_capable": CANARY_OK,
            "canary_busy": CANARY_LOCK.locked(), "esp_forward": _esp_status(),
            "profiles": [k for k, v in LAB["profiles"].items() if v.get("role") == CFG["role"]]}


class H(BaseHTTPRequestHandler):
    server_version = "twinproof-lab-agent/1.0"

    def _auth(self) -> bool:
        tok = self.headers.get("X-Lab-Token", "")
        if not hmac.compare_digest(tok, str(CFG["token"])):
            self._send(401, {"error": "bad token"})
            return False
        return True

    def _send(self, code: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self._auth():
            return
        if self.path == "/status":
            return self._send(200, status())
        self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._auth():
            return
        n = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(min(n, 16384)) or b"{}")
        except json.JSONDecodeError:
            return self._send(400, {"error": "bad json"})
        if self.path == "/canary":                    # long-running; does not take the profile lock
            try:
                return self._send(200, {"rec": canary(body)})
            except (ValueError, RuntimeError) as exc:
                return self._send(409, {"error": str(exc)})
        with LOCK:
            try:
                if self.path == "/profile":
                    start(str(body.get("profile", "")), body.get("mac"))
                elif self.path == "/stop":
                    stop()
                else:
                    return self._send(404, {"error": "not found"})
            except (ValueError, RuntimeError) as exc:
                STATE["error"] = str(exc)
                return self._send(409, {"error": str(exc), **status()})
        self._send(200, status())

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))


def selftest() -> int:
    """Start every profile of this role through the running agent, check AP-ENABLED, then restore."""
    import urllib.request
    base = f"http://127.0.0.1:{CFG['port']}"

    def call(method, path, body=None):
        req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None, method=method,
                                     headers={"X-Lab-Token": str(CFG["token"]), "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")
    import urllib.error
    code, st = call("GET", "/status")
    print(f"agent: role {st.get('role')}, iface {st.get('iface')}, native MAC {st.get('native_mac')}, "
          f"canary {'yes' if st.get('canary_capable') else 'NO'}, ESP forwarder {st.get('esp_forward')}")
    before = st.get("profile")
    bad = 0
    for name in st.get("profiles", []):
        mac = "02:54:50:00:00:01" if str(LAB["profiles"][name].get("mac", "")).startswith("clone:") else None
        code, r = call("POST", "/profile", {"profile": name, "mac": mac} if mac else {"profile": name})
        ok = code == 200 and r.get("running")
        bad += 0 if ok else 1
        print(f"  {'PASS' if ok else 'FAIL'}  {name:14s} {r.get('bssid') or '-':17s} ch {r.get('channel') or '-'}  "
              f"{'' if ok else r.get('error', '')[:160]}")
        time.sleep(1)
    call("POST", "/stop", {})
    if before:
        call("POST", "/profile", {"profile": before})
    elif CFG.get("default_profile"):
        call("POST", "/profile", {"profile": CFG["default_profile"]})
    print("SELFTEST " + ("PASSED" if bad == 0 else f"FAILED ({bad})"))
    return 1 if bad else 0


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    if os.geteuid() != 0:
        sys.exit("run as root (hostapd, MAC changes)")
    if CFG.get("default_profile"):
        try:
            start(CFG["default_profile"], None)
        except Exception as exc:
            STATE["error"] = f"default profile: {exc}"
    print(f"twinproof-lab-agent role={CFG['role']} iface={CFG['iface']} on {CFG['listen']}:{CFG['port']}")
    ThreadingHTTPServer((CFG["listen"], int(CFG["port"])), H).serve_forever()
