"""ESP32 sensor nodes: USB serial on the UNO Q, or JSON lines forwarded over UDP 5005.

Two firmware formats are accepted:

* the team sniffer (twinproof-main/esp32/sniffer, flashed on both nodes): one line per AP per second,
  {"src":"esp1","bssid":..,"ssid":..,"ch":1,"akm":..,"seq":..,"tsf":..,"ie_hash":..,"rssi":-48,"beacons":10,"deauth":0}
  plus status lines starting with "#";
* firmware/esp32s3_sensor ("t":"hello"/"obs"/"hb"/"da").

Nodes can sit on the UNO Q's USB hub (serial, termios, no pyserial) or on a Raspberry Pi whose
lab/pi-agent/esp_forward.py sends the same lines to UDP 5005 on the board.  Pis have far more USB power
than the UNO Q's single USB-C port (node 2 browns out there).

A serial node is "connected" only after it has identified itself (hello line, "# TwinProof sniffer"
line, or a line with "src"), never just because a USB device exists.
"""
from __future__ import annotations

import glob
import json
import logging
import os
import select
import socket

try:                                   # Linux (the UNO Q); absent on Windows dev laptops
    import termios
except ImportError:                    # pragma: no cover
    termios = None  # type: ignore[assignment]
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from .models import Observation

log = logging.getLogger("twinproof.sensors")


def open_serial(path: str, baud: int = 115200) -> int:
    if termios is None:
        raise OSError("serial sensors need Linux (termios); use the simulated RF source on this machine")
    fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    attrs = termios.tcgetattr(fd)
    speed = getattr(termios, f"B{baud}", termios.B115200)
    attrs[0] = 0                                   # iflag
    attrs[1] = 0                                   # oflag
    attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
    attrs[3] = 0                                   # lflag: raw
    attrs[4] = speed
    attrs[5] = speed
    attrs[6][termios.VMIN] = 0
    attrs[6][termios.VTIME] = 0
    termios.tcsetattr(fd, termios.TCSANOW, attrs)
    termios.tcflush(fd, termios.TCIOFLUSH)
    return fd


def port_held_elsewhere(path: str) -> bool:
    """True when another process already has this serial port open.

    The team's board service (esp32/tools/twinproof-esp@ttyACM0.service) reads a node and forwards it to
    UDP 5005.  Two readers on one port split the bytes and both get garbage, so the engine leaves such a
    port alone and takes that node's lines from UDP instead.
    """
    try:
        real = os.path.realpath(path)
        me = str(os.getpid())
        for pid in os.listdir("/proc"):
            if not pid.isdigit() or pid == me:
                continue
            fd_dir = f"/proc/{pid}/fd"
            try:
                for fd in os.listdir(fd_dir):
                    try:
                        if os.readlink(f"{fd_dir}/{fd}") == real:
                            return True
                    except OSError:
                        continue
            except OSError:
                continue
    except OSError:
        return False
    return False


def parse_line(line: str, mode: str = "live") -> Optional[dict]:
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        return json.loads(line)
    except json.JSONDecodeError:
        return None


def team_line_to_observations(m: dict, t: float, sensor: str, mode: str) -> list[Observation]:
    """Team sniffer line -> beacon summary (+ deauth count).

    Only fields that mean the same thing as the ALFA parser's are used: BSSID, announced channel, mean
    RSSI and the beacon count for that second.  The line's ie_hash/akm use a different encoding and its
    single tsf/seq sample per second has no sensor clock, so they are left out: they must never compete
    with the AWUS1900's per-frame fingerprint, TSF and sequence tracking.
    """
    out: list[Observation] = []
    bssid = str(m.get("bssid", "")).lower()
    if len(bssid) != 17:
        return out
    n = int(m.get("beacons") or 0)
    if n > 0 and m.get("ssid") is not None:
        out.append(Observation(t=t, sensor=sensor, kind="beacon", bssid=bssid, ssid=m.get("ssid"), channel=m.get("ch"),
                               rssi=m.get("rssi"), count=n, duty=1.0, mode=mode))
    d = int(m.get("deauth") or 0)
    if d > 0:
        out.append(Observation(t=t, sensor=sensor, kind="deauth", bssid=bssid, count=d, channel=m.get("ch"), mode=mode))
    return out


def summary_to_observation(m: dict, t: float, sensor: str, mode: str) -> Optional[Observation]:
    kind = m.get("t")
    if kind == "obs":
        return Observation(t=t, sensor=sensor, kind="beacon", bssid=m["b"].lower(), ssid=m.get("s"), channel=m.get("c"),
                           rssi=m.get("r"), rssi_min=m.get("rmin"), rssi_max=m.get("rmax"), count=int(m.get("n", 1)),
                           security=m.get("sec", ""), beacon_interval=m.get("bi"), ie_sig=m.get("ih", ""),
                           rsn_hash=m.get("rh", ""), tsf=m.get("tsf"), seq=m.get("sq"), clock_us=m.get("lu"),
                           duty=m.get("dw", 1.0), mode=mode)
    if kind == "da":
        return Observation(t=t, sensor=sensor, kind="deauth", bssid=m["b"].lower(), count=int(m.get("n", 1)),
                           channel=m.get("c"), reason=m.get("rc"), mode=mode)
    return None


@dataclass
class SensorNode:
    id: str
    port: Optional[str] = None
    label: str = ""
    position: list = field(default_factory=list)
    status: str = "searching"          # searching | detected | connected | stale | disconnected | simulated
    fw: str = ""
    chip: str = ""
    mac: str = ""
    channel: Optional[int] = None
    last_heartbeat: Optional[float] = None
    last_obs: Optional[float] = None
    frames: int = 0
    protected_frames: int = 0
    uptime_s: Optional[float] = None
    error: Optional[str] = None
    mode: str = "live"
    hw_id: str = ""                     # "esp1" / "esp2" (team firmware) or the firmware's node id
    via: str = "usb"                    # usb | udp (forwarded by a Raspberry Pi)
    lines: int = 0

    def public(self, now: float) -> dict:
        age = (now - self.last_heartbeat) if self.last_heartbeat else None
        status = self.status
        # the team firmware prints only when it hears an AP, so an empty channel is quiet, not dead
        quiet_ok = 40 if self.fw.startswith("team") else 6
        if status == "connected" and age is not None and age > quiet_ok:
            status = "stale"
        return {"id": self.id, "port": self.port, "label": self.label, "position": self.position, "status": status,
                "fw": self.fw, "chip": self.chip, "mac": self.mac, "channel": self.channel,
                "heartbeat_age_s": round(age, 1) if age is not None else None,
                "last_obs_age_s": round(now - self.last_obs, 1) if self.last_obs else None,
                "frames": self.frames, "protected_frames": self.protected_frames, "uptime_s": self.uptime_s,
                "error": self.error, "mode": self.mode, "via": self.via, "hw_id": self.hw_id, "lines": self.lines,
                "kind": (self.chip or "ESP32") + (" via a Raspberry Pi (UDP 5005)" if self.via == "udp" else "")
                        + ", 2.4 GHz promiscuous"}


class ESP32Manager:
    """Discovers nodes, reads lines, forwards observations to the engine."""

    def __init__(self, configured: list[dict], protected_ssids: list[str], channel_plan: dict,
                 sink: Callable[[Observation], None], on_status: Callable[[SensorNode], None]):
        self.configured = configured
        self.protected = protected_ssids
        self.channel_plan = channel_plan
        self.sink, self.on_status = sink, on_status
        self.nodes: dict[str, SensorNode] = {}
        for i, c in enumerate(configured):
            port = c.get("port", "auto")
            self.nodes[c["id"]] = SensorNode(id=c["id"], label=c.get("label", c["id"]), position=c.get("position", []),
                                             port=None if port in ("auto", "udp") else port, hw_id=str(c.get("hw_id", "")),
                                             via="udp" if port == "udp" else "usb")
        self.udp_port = 5005
        self.udp_error: Optional[str] = None
        self._udp_sock: Optional[socket.socket] = None
        self._fds: dict[str, int] = {}
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, daemon=True, name="esp32")
        self._thread.start()
        threading.Thread(target=self._udp_loop, daemon=True, name="esp32-udp").start()

    # ------------------------------------------------------------------ UDP 5005 (lines forwarded by a Pi)
    def _udp_loop(self) -> None:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", self.udp_port))
            s.settimeout(1.0)
            self._udp_sock = s
        except OSError as exc:
            self.udp_error = f"UDP {self.udp_port}: {exc}"
            log.warning(self.udp_error)
            return
        while not self._stop.is_set():
            try:
                data, (ip, _p) = s.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            now = time.time()
            for raw in data.decode(errors="replace").splitlines():
                raw = raw.strip()
                if not raw:
                    continue
                m = parse_line(raw)
                src = (m or {}).get("src") or (m or {}).get("id") or _hash_src(raw)
                if not src:
                    continue
                node = self._node_for_hw(str(src), via="udp", where=ip)
                if m:
                    self.handle(node, m, now)
                else:
                    node.last_heartbeat = now

    def _node_for_hw(self, hw: str, via: str, where: str) -> SensorNode:
        node = next((n for n in self.nodes.values() if n.hw_id and n.hw_id == hw), None)
        if node is None:
            node = next((n for n in self.nodes.values() if not n.hw_id and n.status in ("searching", "disconnected")), None)
            if node is None:
                node = self.nodes.setdefault(f"esp32-{hw}", SensorNode(id=f"esp32-{hw}", label=f"ESP32 {hw}"))
            node.hw_id = hw
        if node.via != via or node.port != where or node.status != "connected":
            node.via, node.port = via, where
            node.fw = node.fw or "team sniffer"
            node.chip = node.chip or "ESP32"
            node.status, node.error, node.last_heartbeat = "connected", None, time.time()
            self.on_status(node)
        return node

    def stop(self) -> None:
        self._stop.set()
        if self._udp_sock:
            try:
                self._udp_sock.close()
            except OSError:
                pass
        for fd in self._fds.values():
            try:
                os.close(fd)
            except OSError:
                pass

    def _candidates(self) -> list[str]:
        in_use = set(self._fds)
        fixed = {n.port for n in self.nodes.values() if n.port}
        ports = sorted(set(glob.glob("/dev/ttyACM*") + glob.glob("/dev/ttyUSB*")) | fixed)
        return [p for p in ports if p not in in_use and os.path.exists(p) and not port_held_elsewhere(p)]

    def _configure(self, fd: int, node: SensorNode) -> None:
        cmds = [f"P {s}" for s in self.protected]
        ch = self.channel_plan.get(node.id)
        if isinstance(ch, list):
            cmds.append("H " + ",".join(str(c) for c in ch) + " 300")
        elif ch:
            cmds.append(f"C {ch}")
        for c in cmds:
            os.write(fd, (c + "\n").encode())
            time.sleep(0.05)

    def _assign(self, hello: dict, port: str) -> SensorNode:
        hw_id = hello.get("id", "")
        # explicit port mapping wins, then a configured hardware id, then the first free slot
        for n in self.nodes.values():
            if n.port == port:
                return n
        for n in self.nodes.values():
            if n.hw_id and n.hw_id == hw_id:
                return n
        for n in self.nodes.values():
            if n.status in ("searching", "disconnected") and (not n.mac or n.mac == hello.get("mac")):
                return n
        nid = f"esp32-{hw_id[-4:] or len(self.nodes)}"
        self.nodes[nid] = SensorNode(id=nid, label=nid)
        return self.nodes[nid]

    def _probe(self, port: str) -> None:
        try:
            fd = open_serial(port)
        except OSError as exc:
            log.debug("cannot open %s: %s", port, exc)
            return
        buf = b""
        deadline = time.time() + 6.0           # team firmware prints once a second, and only when it hears an AP
        try:
            os.write(fd, b"?\n")
        except OSError:
            pass
        hello = None
        first: list[dict] = []
        while time.time() < deadline and hello is None:
            r, _, _ = select.select([fd], [], [], 0.3)
            if r:
                try:
                    buf += os.read(fd, 4096)
                except OSError:
                    break
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    text = line.decode(errors="replace").strip()
                    m = parse_line(text)
                    if m and m.get("t") == "hello" and str(m.get("fw", "")).startswith("tp-s3"):
                        hello = m
                        break
                    if m and str(m.get("src", "")).startswith("esp"):
                        hello = {"fw": "team sniffer", "id": m["src"], "chip": "ESP32", "ch": None}
                        first.append(m)
                        break
                    src = _hash_src(text)
                    if src:
                        hello = {"fw": "team sniffer", "id": src, "chip": "ESP32", "ch": _hash_channel(text)}
                        break
        if hello is None:
            configured = next((n for n in self.nodes.values() if n.port == port), None)
            if configured is None:
                os.close(fd)
                return
            # A configured port that is silent: the team firmware prints nothing while its channel is empty.
            hello = {"fw": "team sniffer", "id": configured.hw_id, "chip": "ESP32", "ch": None}
        node = self._assign(hello, port)
        node.port, node.fw, node.chip, node.mac = port, hello.get("fw", ""), hello.get("chip", ""), hello.get("mac", "")
        node.channel = hello.get("ch") or node.channel
        node.via = "usb"
        if hello.get("id") and not node.hw_id:
            node.hw_id = str(hello["id"])
        node.status, node.error, node.last_heartbeat = "connected", None, time.time()
        self._fds[port] = fd
        if not node.fw.startswith("team"):
            self._configure(fd, node)           # the team firmware has a fixed channel and takes no commands
        self.on_status(node)
        for m in first:
            self.handle(node, m, time.time())
        threading.Thread(target=self._reader, args=(port, fd, node, buf), daemon=True, name=f"esp32-{node.id}").start()

    def _reader(self, port: str, fd: int, node: SensorNode, buf: bytes) -> None:
        while not self._stop.is_set():
            try:
                r, _, _ = select.select([fd], [], [], 1.0)
                if not r:
                    continue
                chunk = os.read(fd, 8192)
                if not chunk:
                    raise OSError("device closed")
            except OSError as exc:
                node.status, node.error = "disconnected", str(exc)
                self.on_status(node)
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                text = line.decode(errors="replace")
                m = parse_line(text)
                if not m:
                    if text.startswith("#"):
                        node.last_heartbeat = time.time()
                        ch = _hash_channel(text)
                        if ch:
                            node.channel = ch
                    continue
                self.handle(node, m, time.time())
            if len(buf) > 65536:
                buf = b""
        try:
            os.close(fd)
        except OSError:
            pass
        self._fds.pop(port, None)

    def handle(self, node: SensorNode, m: dict, t: float, mode: str = "live") -> None:
        node.lines += 1
        if "src" in m and "bssid" in m:                 # team sniffer line
            node.last_heartbeat = t
            if node.status != "connected":
                node.status = "connected"
                self.on_status(node)
            node.frames += int(m.get("beacons") or 0)
            obs = team_line_to_observations(m, t, node.id, mode)
            if obs:
                node.last_obs = t
                if m.get("ssid") in self.protected:
                    node.protected_frames += int(m.get("beacons") or 0)
                    if node.channel is None and m.get("ch"):
                        node.channel = m.get("ch")
            for ob in obs:
                self.sink(ob)
            return
        kind = m.get("t")
        if kind == "hb":
            node.last_heartbeat = t
            node.channel = m.get("ch", node.channel)
            node.frames = m.get("fr", node.frames)
            node.protected_frames = m.get("pr", node.protected_frames)
            node.uptime_s = m.get("up")
            if node.status != "connected":
                node.status = "connected"
                self.on_status(node)
            return
        if kind == "hello":
            node.fw, node.chip, node.mac = m.get("fw", ""), m.get("chip", ""), m.get("mac", "")
            return
        ob = summary_to_observation(m, t, node.id, mode)
        if ob:
            node.last_obs = t
            self.sink(ob)

    def _loop(self) -> None:
        while not self._stop.is_set():
            for port in self._candidates():
                self._probe(port)
            for n in self.nodes.values():
                if n.status == "connected" and n.last_heartbeat and time.time() - n.last_heartbeat > 10:
                    n.status = "stale"
                    self.on_status(n)
            self._stop.wait(3.0)

    def status(self, now: float) -> list[dict]:
        return [n.public(now) for n in self.nodes.values()]


def _hash_src(text: str) -> Optional[str]:
    """'# TwinProof sniffer esp2 listening on channel 6' -> 'esp2'."""
    if text.startswith("# TwinProof sniffer "):
        parts = text.split()
        if len(parts) >= 4 and parts[3].startswith("esp"):
            return parts[3]
    return None


def _hash_channel(text: str) -> Optional[int]:
    if text.startswith("# TwinProof sniffer ") and "channel" in text:
        try:
            return int(text.rsplit("channel", 1)[1].split()[0])
        except (ValueError, IndexError):
            return None
    return None
