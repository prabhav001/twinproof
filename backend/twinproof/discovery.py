"""LAN discovery beacon for the TwinProof Alarm phone app.

Once a second the backend sends a small UDP broadcast on every IPv4 interface:

    {"twinproof": 1, "port": 8080, "name": "<host>", "mode": "simulated", "level": "NORMAL"}

The app listens on UDP 38080 and connects to http://<sender address>:<port>, so nobody has to type
the laptop's IP. The packet carries no secrets and nothing about the observed networks.
"""
from __future__ import annotations

import json
import logging
import socket
import subprocess
import sys
import threading
import time

log = logging.getLogger("twinproof.discovery")
DISCOVERY_PORT = 38080


def local_ipv4() -> list[str]:
    """Non-loopback IPv4 addresses of this machine (Windows, Linux, macOS; no extra packages)."""
    found: set[str] = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            found.add(info[4][0])
    except OSError:
        pass
    if sys.platform.startswith("linux"):
        try:
            out = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, timeout=2).stdout
            for line in out.splitlines():
                parts = line.split()
                if "inet" in parts:
                    found.add(parts[parts.index("inet") + 1].split("/")[0])
        except (OSError, subprocess.SubprocessError):
            pass
    for probe in ("10.255.255.255", "192.168.255.255", "172.31.255.255"):
        try:                                    # no packet is sent; just asks the OS which source it would use
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((probe, 1))
            found.add(s.getsockname()[0])
            s.close()
        except OSError:
            pass
    return sorted(ip for ip in found if not ip.startswith(("127.", "169.254.", "0.")))


class Beacon:
    def __init__(self, engine, port: int, interval_s: float = 1.0):
        self.engine = engine
        self.port = port
        self.interval = interval_s
        self.addresses: list[str] = []
        self.sent = 0
        self.error: str | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True, name="discovery")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def urls(self) -> list[str]:
        return [f"http://{ip}:{self.port}" for ip in self.addresses]

    def _payload(self) -> bytes:
        try:
            st = self.engine.status()
            mode, level = st.get("mode"), st.get("level")
        except Exception:                          # noqa: BLE001 - never let the beacon die
            mode, level = self.engine.mode, None
        return json.dumps({"twinproof": 1, "port": self.port, "name": socket.gethostname()[:40],
                           "mode": mode, "level": level}, separators=(",", ":")).encode()

    def _run(self) -> None:
        last_scan = 0.0
        while not self._stop.is_set():
            now = time.time()
            if now - last_scan > 15:
                self.addresses = local_ipv4()
                last_scan = now
            data = self._payload()
            ok = False
            for ip in self.addresses:
                # bound to each interface so Windows sends the broadcast out of every network,
                # plus the subnet broadcast assuming the common /24
                for dest in ("255.255.255.255", ip.rsplit(".", 1)[0] + ".255"):
                    try:
                        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                        s.bind((ip, 0))
                        s.sendto(data, (dest, DISCOVERY_PORT))
                        s.close()
                        ok = True
                    except OSError as exc:
                        self.error = str(exc)
            if ok:
                self.sent += 1
                self.error = None
            self._stop.wait(self.interval)
