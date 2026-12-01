"""AWUS1900 monitor-mode capture: tcpdump (kernel BPF filter) -> pcap pipe -> parser.

* The kernel filter keeps only beacons, deauthentication and disassociation frames: probe requests
  and data frames from people's devices never reach user space (data-handling rule).
* Only frames of protected SSIDs (and deauth/disassoc naming a tracked BSSID) are passed on and kept;
  every other AP is counted, not stored.
* A hopper owns the channel of the monitor interface (the boot-time twinproof-monitor.service only sets
  channel 1 and exits; it must not run while TwinProof is running).
"""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
import threading
import time
from typing import Callable, Optional

from .dot11 import Frame, parse_radiotap_frame
from .models import Observation
from .pcap import read_pcap

log = logging.getLogger("twinproof.capture")

BPF = "type mgt and (subtype beacon or subtype deauth or subtype disassoc)"


def frame_to_observation(f: Frame, t: float, sensor: str, raw: bytes, mode: str) -> Observation:
    return Observation(
        t=t, sensor=sensor, kind=f.kind, bssid=f.bssid, ssid=f.ssid, channel=f.channel, rssi=f.rssi,
        security=f.security, sec_detail=f.security_detail() if f.kind == "beacon" else None,
        beacon_interval=f.beacon_interval, ie_sig=f.ie_sig, rsn_hash=f.rsn_hash if f.kind == "beacon" else "",
        rates=f.rates, vendor=f.vendor, ht=f.ht if f.kind == "beacon" else None, vht=f.vht, he=f.he,
        country=f.country, tsf=f.tsf, seq=f.seq, clock_us=f.rx_tsft, src=f.src, dst=f.dst, reason=f.reason,
        raw=raw, mode=mode)


def _run(cmd: list[str], timeout: float = 5.0) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except FileNotFoundError:
        return 127, f"{cmd[0]} not found"
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def iw_bin() -> str:
    return shutil.which("iw") or ("/usr/sbin/iw" if os.path.exists("/usr/sbin/iw") else "iw")


def interface_info(iface: str) -> dict:
    rc, out = _run([iw_bin(), "dev", iface, "info"])
    info = {"exists": rc == 0, "raw": out}
    if rc == 0:
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("type "):
                info["type"] = line.split()[1]
            elif line.startswith("channel "):
                try:
                    info["channel"] = int(line.split()[1])
                except ValueError:
                    pass
            elif line.startswith("addr "):
                info["addr"] = line.split()[1]
            elif line.startswith("wiphy "):
                info["wiphy"] = line.split()[1]
    return info


def ensure_monitor(iface: str) -> tuple[bool, str]:
    info = interface_info(iface)
    if not info["exists"]:
        return False, f"interface {iface} not found ({info['raw']})"
    if info.get("type") == "monitor":
        return True, "already in monitor mode"
    steps = [["nmcli", "device", "set", iface, "managed", "no"], ["ip", "link", "set", iface, "down"],
             [iw_bin(), "dev", iface, "set", "type", "monitor"], ["ip", "link", "set", iface, "up"]]
    for cmd in steps:
        rc, out = _run(cmd)
        if rc != 0 and cmd[0] != "nmcli":
            return False, f"{' '.join(cmd)} failed: {out}"
    return interface_info(iface).get("type") == "monitor", "monitor mode set"


def set_channel(iface: str, ch: int) -> bool:
    rc, _ = _run([iw_bin(), "dev", iface, "set", "channel", str(ch)], timeout=2.0)
    return rc == 0


class ChannelHopper(threading.Thread):
    def __init__(self, iface: str, channels: list[int], dwell_ms: int):
        super().__init__(daemon=True, name="hopper")
        self.iface, self.channels, self.dwell = iface, list(channels), dwell_ms / 1000.0
        self.current: Optional[int] = None
        self.focus: Optional[int] = None
        self._stop = threading.Event()
        self.errors = 0
        self.switches = 0

    def run(self) -> None:
        i = 0
        while not self._stop.is_set():
            ch = self.focus or self.channels[i % len(self.channels)]
            i += 1
            if ch != self.current or len(self.channels) > 1:
                if set_channel(self.iface, ch):
                    self.current = ch
                    self.switches += 1
                else:
                    self.errors += 1
            if len(self.channels) == 1 and not self.focus:
                self._stop.wait(5.0)
            else:
                self._stop.wait(self.dwell)

    def stop(self) -> None:
        self._stop.set()


class MonitorCapture:
    """Owns tcpdump and the hopper.  Calls `sink(observation)` for frames that pass the privacy filter."""

    def __init__(self, iface: str, channels: list[int], dwell_ms: int, sink: Callable[[Observation], None],
                 keep: Callable[[Frame], bool], sensor_id: str = "unoq-alfa"):
        self.iface, self.channels, self.dwell_ms = iface, channels, dwell_ms
        self.sink, self.keep, self.sensor_id = sink, keep, sensor_id
        self.proc: Optional[subprocess.Popen] = None
        self.hopper: Optional[ChannelHopper] = None
        self.thread: Optional[threading.Thread] = None
        self.stats = {"frames": 0, "kept": 0, "dropped_other": 0, "parse_errors": 0, "started": None,
                      "last_frame": None, "error": None, "other_bssids": set()}
        self._stop = threading.Event()

    def start(self) -> None:
        ok, msg = ensure_monitor(self.iface)
        if not ok:
            self.stats["error"] = msg
            raise RuntimeError(msg)
        tcpdump = shutil.which("tcpdump") or "/usr/bin/tcpdump"
        cmd = [tcpdump, "-i", self.iface, "-U", "-w", "-", "-s", "2048", "--immediate-mode", BPF]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        self.hopper = ChannelHopper(self.iface, self.channels, self.dwell_ms)
        self.hopper.start()
        self.thread = threading.Thread(target=self._reader, daemon=True, name="capture")
        self.thread.start()
        self.stats["started"] = time.time()

    def _reader(self) -> None:
        assert self.proc and self.proc.stdout
        try:
            for ts, pkt in read_pcap(self.proc.stdout):
                if self._stop.is_set():
                    break
                self.stats["frames"] += 1
                self.stats["last_frame"] = ts
                try:
                    f = parse_radiotap_frame(pkt)
                except (ValueError, IndexError):
                    self.stats["parse_errors"] += 1
                    continue
                if f is None:
                    continue
                if not self.keep(f):
                    self.stats["dropped_other"] += 1
                    if len(self.stats["other_bssids"]) < 5000:
                        self.stats["other_bssids"].add(hash(f.bssid))    # count only; the MAC itself is not kept
                    continue
                self.stats["kept"] += 1
                self.sink(frame_to_observation(f, ts, self.sensor_id, pkt, "live"))
        except Exception as exc:  # pipe closed or corrupt stream
            self.stats["error"] = f"capture stopped: {exc}"
            log.exception("capture reader")
        if self.proc and self.proc.poll() is not None and not self._stop.is_set():
            err = (self.proc.stderr.read() or b"").decode(errors="replace")[-400:] if self.proc.stderr else ""
            self.stats["error"] = f"tcpdump exited ({self.proc.returncode}): {err}"

    def stop(self) -> None:
        self._stop.set()
        if self.hopper:
            self.hopper.stop()
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(3)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def status(self) -> dict:
        s = dict(self.stats)
        s["other_aps_seen"] = len(s.pop("other_bssids"))
        s["running"] = bool(self.proc and self.proc.poll() is None)
        s["channel"] = self.hopper.current if self.hopper else None
        s["channels"] = self.channels
        s["hop_errors"] = self.hopper.errors if self.hopper else 0
        s["focus"] = self.hopper.focus if self.hopper else None
        return s

    def set_focus(self, ch: Optional[int]) -> None:
        if self.hopper:
            self.hopper.focus = ch


def replay_pcap(path: str, sink: Callable[[Observation], None], keep: Callable[[Frame], bool], sensor_id: str = "replay-alfa",
                realtime: bool = True, stop: Optional[threading.Event] = None) -> int:
    """Feed a recorded capture through the same parser (marked as replay)."""
    n = 0
    t_first = None
    wall0 = time.time()
    with open(path, "rb") as fh:
        for ts, pkt in read_pcap(fh):
            if stop and stop.is_set():
                break
            if t_first is None:
                t_first = ts
            if realtime:
                delay = (ts - t_first) - (time.time() - wall0)
                if delay > 0:
                    time.sleep(min(delay, 2.0))
            try:
                f = parse_radiotap_frame(pkt)
            except (ValueError, IndexError):
                continue
            if f is None or not keep(f):
                continue
            n += 1
            sink(frame_to_observation(f, wall0 + (ts - t_first), sensor_id, pkt, "replay"))
    return n
