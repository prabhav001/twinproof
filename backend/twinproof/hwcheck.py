"""Hardware checks shown on the Hardware page.  Every lamp is the result of a real probe on the board;
nothing is assumed from the configuration.  A check that cannot run on this host says so."""
from __future__ import annotations

import glob
import os
import platform
import re
import shutil
import socket
import subprocess
import time

from .capture import interface_info, iw_bin
from .verification import default_route_iface


def _run(cmd: list[str], timeout: float = 4.0) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except FileNotFoundError:
        return 127, f"{cmd[0]} not installed"
    except subprocess.TimeoutExpired:
        return 124, "timed out"


def _read(path: str) -> str:
    try:
        return open(path).read().strip().strip("\x00")
    except OSError:
        return ""


def check(cid: str, group: str, label: str, status: str, detail: str, hint: str = "", data: dict | None = None,
          uses: str = "") -> dict:
    return {"id": cid, "group": group, "label": label, "status": status, "detail": detail, "hint": hint, "data": data or {},
            "uses": uses}


def driver_of(iface: str) -> str:
    p = f"/sys/class/net/{iface}/device/driver"
    return os.path.basename(os.path.realpath(p)) if os.path.exists(p) else ""


def ipv4_of(iface: str) -> str:
    rc, out = _run(["ip", "-4", "-o", "addr", "show", iface])
    m = re.search(r"inet (\S+)", out)
    return m.group(1) if m else ""


def run_checks(engine) -> list[dict]:
    cfg = engine.cfg
    out: list[dict] = []
    now = time.time()

    # ------------------------------------------------------------ QRB2210 / Linux
    model = _read("/proc/device-tree/model") or platform.machine()
    mem = 0
    for line in _read("/proc/meminfo").splitlines():
        if line.startswith("MemTotal"):
            mem = int(line.split()[1]) // 1024
    du = shutil.disk_usage(engine.store.dir)
    is_unoq = "uno q" in model.lower() or "qrb2210" in model.lower() or "arduino" in model.lower()
    out.append(check("mpu", "UNO Q", "Qualcomm QRB2210, Debian Linux", "ok" if is_unoq else "warn",
                     f"{model}, {os.cpu_count()} cores, {mem} MB RAM, kernel {platform.release()}",
                     "" if is_unoq else "Not running on an Arduino UNO Q (development host).",
                     {"hostname": socket.gethostname(), "model": model}, "capture parsing, fingerprints, rules, RF model, canary, API, dashboard"))
    out.append(check("storage", "UNO Q", "eMMC storage, evidence database", "ok",
                     f"{engine.store.path}, {engine.store.size_bytes() / 1e6:.1f} MB used by TwinProof, {du.free / 1e9:.1f} GB free",
                     uses="baseline, RF model, incidents, evidence .pcap, measured scenario runs"))
    ms = engine.model.status()
    out.append(check("ml", "UNO Q", "Edge ML, RF-signature model", "ok" if ms["profiles"] else "warn",
                     f"{ms['profiles']} AP profile(s), last inference {ms['last_inference_us']} µs, {ms['inferences']} inferences",
                     "" if ms["profiles"] else "Learn the baseline to fit the per-AP RF signatures.", ms, "anomaly score for RF position"))

    # ------------------------------------------------------------ AWUS1900
    iface = cfg["capture"]["interface"]
    if engine.mode == "simulated":
        out.append(check("alfa", "Wi-Fi", f"ALFA AWUS1900 monitor radio ({iface})", "sim",
                         "Source is SIMULATED: synthetic frames replace this radio's capture.", uses="continuous passive capture"))
    else:
        info = interface_info(iface)
        cap = engine.capture.status() if engine.capture else {}
        if not info["exists"]:
            out.append(check("alfa", "Wi-Fi", f"ALFA AWUS1900 monitor radio ({iface})", "fail", "Interface not found.",
                             "Plug the AWUS1900 into the powered hub; check `lsusb` shows 0bda:8813 and the rtw88 modules load "
                             "(`lsmod | grep rtw88`). Rebuild them if the kernel changed.", uses="continuous passive capture"))
        else:
            ok = info.get("type") == "monitor" and cap.get("running") and not cap.get("error")
            fps = None
            if cap.get("started"):
                fps = cap["frames"] / max(1, now - cap["started"])
            out.append(check("alfa", "Wi-Fi", f"ALFA AWUS1900 monitor radio ({iface})", "ok" if ok else "warn" if info.get("type") == "monitor" else "fail",
                             f"driver {driver_of(iface) or '?'}, type {info.get('type')}, channel {cap.get('channel') or info.get('channel')}, "
                             f"hopping {cap.get('channels')}, {cap.get('frames', 0)} mgmt frames ({fps or 0:.1f}/s), {cap.get('kept', 0)} on protected SSIDs, "
                             f"{cap.get('other_aps_seen', 0)} other APs counted (not stored)",
                             cap.get("error") or ("" if ok else "Capture not running: see the server log."), {"iw": info, "capture": cap},
                             "continuous passive capture of beacons, deauth, disassoc"))
        rc, phy = _run([iw_bin(), "list"])
        has5 = "5180 MHz" in phy
        out.append(check("band5", "Wi-Fi", "5 GHz capability (AWUS1900)", "warn" if has5 else "off",
                         ("The radio lists 5 GHz channels. 5 GHz monitor capture is not yet validated on this board; the "
                          "committed demo uses 2.4 GHz channels 1 and 6.") if has5 else "No 5 GHz channels listed by iw.",
                         uses="future: 5 GHz channel plan"))

    # ------------------------------------------------------------ canary / management
    cif = cfg["canary"]["interface"]
    dr = default_route_iface()
    exists = os.path.exists(f"/sys/class/net/{cif}")
    has_wpa = bool(shutil.which("wpa_supplicant"))
    st = "ok" if exists and has_wpa and dr != cif else "warn" if exists else "fail"
    router = getattr(engine.canary, "live", None)
    fallback = ""
    if engine.mode != "simulated" and router is not None and hasattr(router, "preflight"):
        ok_r, why_r = router.preflight()
        router._chosen = None
        fallback = f", canary will run on: {router.last_choice if ok_r else 'NO RADIO (' + why_r[:120] + ')'}"
        if st != "ok" and ok_r:
            st = "ok"                                   # a lab Pi's radio stands in
        elif not ok_r:
            st = "fail"
    if engine.mode == "simulated":
        st = "sim" if st != "fail" else st
    out.append(check("canary", "Wi-Fi", f"Onboard Wi-Fi ({cif}), canary client", st,
                     f"{'present' if exists else 'missing'}, driver {driver_of(cif) or '?'}, wpa_supplicant {'installed' if has_wpa else 'MISSING'}, "
                     f"default route via {dr or 'none'}{fallback}",
                     ("wlan0 carries management traffic: move SSH/internet to the USB Ethernet (see DEMO_RUNBOOK) so the canary can use it."
                      if dr == cif else "") + (" Simulated source: canary results are simulated." if engine.mode == "simulated" else ""),
                     uses="active verification: RADIUS certificate probe / handshake"))
    eths = [os.path.basename(p) for p in glob.glob("/sys/class/net/*") if os.path.basename(p).startswith(("enx", "eth", "end"))]
    eth_up = [(e, ipv4_of(e)) for e in eths if ipv4_of(e)]
    out.append(check("ethernet", "Network", "USB Ethernet, management + lab control", "ok" if eth_up else "warn",
                     ", ".join(f"{e} {ip}" for e, ip in eth_up) or (f"{', '.join(eths)} present, no IPv4" if eths else "no Ethernet interface"),
                     "" if eth_up else "Connect the hub's Ethernet to the lab switch (Pi agents, ntfy, dashboard clients).",
                     uses="SSH, dashboard, Pi lab agents — keeps wlan0 free"))

    # ------------------------------------------------------------ MCU
    m = engine.mcu.status
    if m.get("driver") == "udp-relay":
        mst = "ok" if m["mcu"] == "responding" else "warn"
        if not engine.mcu.enabled:
            mst = "off"
        out.append(check("mcu", "UNO Q", "STM32U585 MCU, LED matrix (team App Lab relay, UDP 5006)", mst,
                         f"forwarder service {m['forwarder']}, relay app {m['relay_app']}, matrix state "
                         f"{(m['state_sent'] or {}).get('state', '-')}",
                         "" if mst == "ok" else ("Start them on the board: sudo systemctl start twinproof-udp-forward; "
                                                 "arduino-app-cli app start ~/ArduinoApps/twinproof-alert"),
                         m, "LED matrix: tick, ! or X, blinking with the alert level"))
    else:
        if not engine.mcu.enabled:
            mst = "off"
        else:
            mst = "ok" if m["mcu"] == "responding" else "fail" if m["router"] in ("unavailable", "disconnected") else "warn"
        out.append(check("mcu", "UNO Q", "STM32U585 MCU, Arduino Router Bridge", mst,
                         f"router {m['router']}, MCU {m['mcu']}, RTT {m['rtt_ms']} ms, MCU uptime {m['mcu_uptime_ms']} ms, "
                         f"ACK button presses {m['button_presses']}, state sent {m['state_sent']}",
                         m["error"] or "", m, "LED matrix + RGB status, buzzer, ACK button, 3 s heartbeat failsafe"))

    # ------------------------------------------------------------ ESP32 nodes
    for s in engine.sensors()[1:]:
        st = {"connected": "ok", "stale": "warn", "simulated": "sim"}.get(s["status"], "fail")
        if s.get("mode") == "simulated":
            st = "sim"
        out.append(check(f"sensor-{s['id']}", "Sensors", f"{s['label']}, ESP32", st,
                         f"{s['status']}, port {s['port'] or '-'}, fw {s['fw'] or '-'}, channel {s['channel']}, heartbeat "
                         f"{s['heartbeat_age_s']} s ago, {s['protected_frames']} protected beacons",
                         s.get("error") or ("" if st in ("ok", "sim") else
                                            "Check its USB cable on the Pi (twinproof-esp-forward service) or on the UNO Q hub. "
                                            "A node on an empty channel stays quiet; it turns green when it hears an AP."),
                         s, "independent RSSI / TSF / beacon-rate observations from a second position"))

    # ------------------------------------------------------------ video / audio / display
    cam = engine.camera.status()
    if cam.get("networked") and cam["enabled"] and engine.mode != "simulated":
        frame = engine.camera.snapshot(timeout=4.0)
        cam = engine.camera.status()
        out.append(check("camera", "Video", "Bench webcam on a lab Pi (MJPEG over Ethernet)", "ok" if frame else "warn",
                         f"{cam['device']}: {'receiving frames' if frame else 'no frames'}",
                         "" if frame else (cam.get("error") or "") + " Check the webcam on the Pi 4 and twinproof-camera.service there.",
                         {k: v for k, v in cam.items() if k != "devices"}, "live view of the test bench; still frame attached to confirmed incidents"))
    elif not cam["enabled"]:
        out.append(check("camera", "Video", "Bench camera", "off", "disabled in the configuration",
                         uses="live view of the test bench; still frame attached to confirmed incidents"))
    else:
        out.append(check("camera", "Video", "USB camera, live bench view", "ok" if cam["device"] and cam["ffmpeg"] else "warn" if cam["device"] else "fail",
                     f"{cam['device'] or 'no camera'} ({', '.join(d['name'] for d in cam['devices'][:3]) or '-'}), ffmpeg {'yes' if cam['ffmpeg'] else 'NO'}, "
                     f"{'streaming to ' + str(cam['viewers']) + ' viewer(s)' if cam['running'] else 'idle'}",
                     cam["error"] or "", {k: v for k, v in cam.items() if k != "devices"}, "live view of the test bench; still frame attached to confirmed incidents"))
    drm = []
    for p in glob.glob("/sys/class/drm/card*-*/status"):
        if _read(p) == "connected":
            drm.append(p.split("/")[-2])
    out.append(check("display", "Video", "Monitor on the UNO Q (optional)", "ok" if drm else "off",
                     f"connected outputs: {', '.join(drm)}" if drm else "none: the laptop's browser is the dashboard display",
                     "",
                     uses="security operations dashboard on a monitor"))
    rc, cards = _run(["aplay", "-l"])
    card_lines = [l for l in cards.splitlines() if l.startswith("card")]
    vs = engine.voice.status()
    if not cfg.get("voice", {}).get("enabled", True):
        out.append(check("audio", "Audio", "Spoken alerts", "off", "board voice off: the laptop's dashboard speaks (Voice on)",
                         uses="spoken SSID + reason on every alarm"))
    else:
        out.append(check("audio", "Audio", "Audio output, spoken alerts", "ok" if card_lines and vs["available"] else "warn",
                     ("; ".join(card_lines[:3]) or "no ALSA playback device") + f", espeak-ng {'yes' if vs['engine'] else 'NO'}",
                     vs.get("error") or ("" if card_lines else "No speaker on the board: the dashboard browser speaks the alerts instead."),
                     vs, "spoken SSID + reason on every alarm"))

    # ------------------------------------------------------------ phone push
    phones = list(getattr(engine, "phones", {}).values())
    beacon = getattr(engine, "beacon", None)
    where = (", ".join(beacon.urls()) if beacon and beacon.urls() else "")
    out.append(check("phone-app", "Mobile", "Phone alarm app (Android)", "ok" if phones else "warn",
                     (", ".join(f"{p['name']} at {p['ip']}" for p in phones) + " connected") if phones else "no phone connected",
                     "" if phones else ("Install android/TwinProof-Alarm.apk; on the same Wi-Fi it finds this server by itself"
                                       + (f" (or enter {where})" if where else "") + "."),
                     uses="full-screen red alarm, siren, vibration and torch on a confirmed evil twin"))
    if not cfg.get("ntfy", {}).get("enabled", True):
        ok, msg = False, "off: the TwinProof Alarm app replaces push"
    else:
        ok, msg = engine.ntfy.health()
    if not cfg.get("ntfy", {}).get("enabled", True):
        out.append(check("ntfy", "Mobile", "Push server (self-hosted ntfy)", "off", msg, uses="background alerts without cloud services"))
    else:
        out.append(check("ntfy", "Mobile", "Push server (self-hosted ntfy)", "ok" if ok else "warn", msg + f", {engine.ntfy.sent} sent",
                     "" if ok else "Install ntfy on the board (DEMO_RUNBOOK) for background notifications; the PWA works without it in the foreground.",
                     uses="background alerts on the phone without cloud services"))

    # ------------------------------------------------------------ lab
    try:
        labst = engine.labctl.status()
    except Exception as exc:
        labst = {"error": {"reachable": False, "error": str(exc)}}
    for role, s in labst.items():
        st = "sim" if engine.mode == "simulated" else ("ok" if s.get("reachable") else "fail")
        pis = s.get("pis") or []
        spare = "; " + ", ".join(f"{'spare ' if i else ''}{p['agent'].split('//')[-1].split(':')[0]} {'up' if p['reachable'] else 'DOWN'}"
                                 for i, p in enumerate(pis)) if len(pis) > 1 else ""
        if engine.mode != "simulated" and len(pis) > 1 and s.get("reachable") and not all(p["reachable"] for p in pis):
            st = "warn"
        out.append(check(f"lab-{role}", "Test lab", f"{s.get('title', role)}, {s.get('hardware', '')}", st,
                         (f"agent {s.get('agent', '')}, " if engine.mode != "simulated" else "simulated, ") +
                         (f"{s.get('profile') or 'off'}, BSSID {s.get('bssid') or '-'}, ch {s.get('channel') or '-'}" if s.get("reachable") else s.get("error", ""))
                         + spare,
                         "" if s.get("reachable") else "Power the Pi, connect it to the lab switch and start twinproof-lab-agent.",
                         s, "controlled AP for the scenarios"))
    return out
