"""Alert sinks that run on the UNO Q itself: spoken alerts and phone push notifications.

* Voice: espeak-ng renders the sentence, aplay plays it on the configured ALSA device (USB speaker /
  USB-C audio).  If the board has no audio output, the dashboard speaks instead (browser speech
  synthesis on the monitor) — the event carries the sentence either way.
* Push: the event is published to a self-hosted ntfy server on the board.  The ntfy Android app keeps
  its own connection to it (instant delivery), so notifications arrive with the app in the background
  and without any cloud service or internet connection.
"""
from __future__ import annotations

import json
import logging
import shutil
import subprocess
import threading
import time
import urllib.request
from typing import Optional

log = logging.getLogger("twinproof.alerts")


def sentence(ev: dict) -> Optional[str]:
    et = ev["event_type"]
    ssid = (ev.get("ssid") or "").replace("-", " ")
    if et == "alarm":
        reasons = ev.get("data", {}).get("reason_short") or ""
        sim = "Simulated. " if ev.get("mode") == "simulated" else ""
        if ev.get("verdict") == "CONFIRMED_EVIL_TWIN":
            return f"{sim}Alert. Confirmed evil twin on network {ssid}. {reasons}"
        if ev.get("verdict") == "SUSPICIOUS":
            return f"{sim}Warning. Suspicious access point detected on network {ssid}. {reasons}"
    if et == "incident_resolved":
        return f"Incident resolved on network {ssid}."
    if et == "alert_test":
        return "TwinProof alert test. Audio output is working."
    return None


class Voice:
    def __init__(self, cfg: dict):
        self.enabled = cfg.get("enabled", True)
        self.device = cfg.get("alsa_device") or None
        self.voice = cfg.get("voice", "en-us+f3")
        self.speed = int(cfg.get("speed", 150))
        self.engine = shutil.which("espeak-ng") or shutil.which("espeak")
        self.player = shutil.which("aplay")
        self.last: Optional[dict] = None
        self.error: Optional[str] = None
        self._lock = threading.Lock()

    def available(self) -> bool:
        return bool(self.enabled and self.engine and self.player)

    def status(self) -> dict:
        return {"enabled": self.enabled, "engine": self.engine, "player": self.player, "device": self.device or "default",
                "available": self.available(), "last": self.last, "error": self.error}

    def say(self, text: str) -> None:
        if not self.available():
            return
        threading.Thread(target=self._say, args=(text,), daemon=True).start()

    def _say(self, text: str) -> None:
        with self._lock:                       # one sentence at a time
            try:
                wav = subprocess.run([self.engine, "-v", self.voice, "-s", str(self.speed), "--stdout", text],
                                     capture_output=True, timeout=15).stdout
                cmd = [self.player, "-q"] + (["-D", self.device] if self.device else []) + ["-"]
                p = subprocess.run(cmd, input=wav, capture_output=True, timeout=30)
                self.error = p.stderr.decode(errors="replace")[-200:] if p.returncode else None
                self.last = {"t": time.time(), "text": text, "ok": p.returncode == 0}
            except Exception as exc:
                self.error = str(exc)

    def sink(self, ev: dict) -> None:
        s = sentence(ev)
        if s:
            self.say(s)


class Ntfy:
    def __init__(self, cfg: dict, public_url: str):
        self.enabled = cfg.get("enabled", False)
        self.url = cfg.get("url", "http://127.0.0.1:2586").rstrip("/")
        self.topic = cfg.get("topic", "twinproof")
        self.public_url = public_url.rstrip("/")
        self.last: Optional[dict] = None
        self.error: Optional[str] = None
        self.sent = 0

    def health(self) -> tuple[bool, str]:
        if not self.enabled:
            return False, "disabled in config"
        try:
            with urllib.request.urlopen(self.url + "/v1/health", timeout=2) as r:
                body = json.loads(r.read() or b"{}")
                return bool(body.get("healthy", True)), "ntfy server healthy"
        except Exception as exc:
            return False, f"ntfy server not reachable at {self.url}: {exc}"

    def publish(self, title: str, message: str, priority: int, tags: list[str], click: str) -> None:
        if not self.enabled:
            return
        body = json.dumps({"topic": self.topic, "title": title, "message": message, "priority": priority,
                           "tags": tags, "click": click}).encode()
        req = urllib.request.Request(self.url, data=body, method="POST", headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=3) as r:
                r.read()
            self.sent += 1
            self.last = {"t": time.time(), "title": title}
            self.error = None
        except Exception as exc:
            self.error = str(exc)

    def sink(self, ev: dict) -> None:
        et = ev["event_type"]
        sim = "[SIMULATED] " if ev.get("mode") == "simulated" else ""
        inc = ev.get("incident_id") or ""
        click = f"{self.public_url}/#/m/incident/{inc}" if inc else f"{self.public_url}/#/m"
        if et == "alarm":
            reasons = (ev.get("data") or {}).get("reason_short") or ""
            if ev.get("verdict") == "CONFIRMED_EVIL_TWIN":
                threading.Thread(target=self.publish, args=(f"{sim}CONFIRMED EVIL TWIN, {ev.get('ssid')}",
                                 f"{ev.get('bssid')}, ch {ev.get('channel')}, {reasons}", 5, ["rotating_light", "skull"], click),
                                 daemon=True).start()
            else:
                threading.Thread(target=self.publish, args=(f"{sim}Suspicious AP, {ev.get('ssid')}",
                                 f"{ev.get('bssid')}, ch {ev.get('channel')}, {reasons}", 4, ["warning"], click),
                                 daemon=True).start()
        elif et == "incident_resolved":
            threading.Thread(target=self.publish, args=(f"{sim}Resolved, {ev.get('ssid')}", ev.get("message") or "", 3,
                                                        ["white_check_mark"], click), daemon=True).start()
        elif et == "alert_test":
            threading.Thread(target=self.publish, args=("TwinProof alert test", "Push notifications are working.", 4,
                                                        ["bell"], click), daemon=True).start()


def linux_leds() -> list[str]:
    """User LEDs the Linux side owns (UNO Q LED1/LED2), for the hardware page."""
    import glob
    import os
    return sorted(os.path.basename(p) for p in glob.glob("/sys/class/leds/*") if "mmc" not in p and "wlan" not in p)
