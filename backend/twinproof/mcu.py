"""STM32U585 link through the UNO Q arduino-router (MessagePack-RPC over /var/run/arduino-router.sock).

Linux -> MCU   tp_state(level, silenced, simulated)   physical alert state (LED matrix, RGB LEDs, buzzer)
               tp_hb(seq)                             heartbeat; the MCU shows a fault pattern on its own if
                                                      heartbeats stop for 3 s (independent failsafe)
MCU -> Linux   tp_button()                            the hardware ACK button was pressed
               tp_boot(version)                       sketch started

Messages stay far below the router's 256-byte limit.  A small MessagePack codec is included so that
no extra Python package is needed on the board.
"""
from __future__ import annotations

import json
import logging
import os
import socket
import struct
import threading
import time
from typing import Any, Callable, Optional

log = logging.getLogger("twinproof.mcu")

LEVELS = {"NORMAL": 0, "SUSPICIOUS": 1, "CONFIRMED_EVIL_TWIN": 2, "FAULT": 3, "LEARNING": 4}


# --------------------------------------------------------------------------- msgpack (subset)
def mp_pack(o: Any) -> bytes:
    if o is None:
        return b"\xc0"
    if o is True:
        return b"\xc3"
    if o is False:
        return b"\xc2"
    if isinstance(o, int):
        if 0 <= o < 128:
            return bytes([o])
        if -32 <= o < 0:
            return struct.pack("b", o)
        if 0 <= o < 2 ** 32:
            return b"\xce" + struct.pack(">I", o)
        if -(2 ** 31) <= o < 0:
            return b"\xd2" + struct.pack(">i", o)
        return b"\xd3" + struct.pack(">q", o)
    if isinstance(o, float):
        return b"\xcb" + struct.pack(">d", o)
    if isinstance(o, str):
        b = o.encode()
        if len(b) < 32:
            return bytes([0xA0 | len(b)]) + b
        if len(b) < 256:
            return b"\xd9" + bytes([len(b)]) + b
        return b"\xda" + struct.pack(">H", len(b)) + b
    if isinstance(o, (bytes, bytearray)):
        return b"\xc4" + bytes([len(o)]) + bytes(o)
    if isinstance(o, (list, tuple)):
        h = bytes([0x90 | len(o)]) if len(o) < 16 else b"\xdc" + struct.pack(">H", len(o))
        return h + b"".join(mp_pack(x) for x in o)
    if isinstance(o, dict):
        h = bytes([0x80 | len(o)]) if len(o) < 16 else b"\xde" + struct.pack(">H", len(o))
        return h + b"".join(mp_pack(k) + mp_pack(v) for k, v in o.items())
    raise TypeError(type(o))


class Incomplete(Exception):
    pass


def mp_unpack(buf: bytes, p: int = 0) -> tuple[Any, int]:
    def need(n):
        if p + n > len(buf):
            raise Incomplete()
    need(1)
    b = buf[p]
    p += 1
    if b <= 0x7F:
        return b, p
    if b >= 0xE0:
        return b - 256, p
    if 0x80 <= b <= 0x8F or b in (0xDE, 0xDF):
        if b in (0xDE, 0xDF):
            n_len = 2 if b == 0xDE else 4
            need(n_len)
            n = int.from_bytes(buf[p:p + n_len], "big"); p += n_len
        else:
            n = b & 0x0F
        d = {}
        for _ in range(n):
            k, p = mp_unpack(buf, p)
            v, p = mp_unpack(buf, p)
            d[k] = v
        return d, p
    if 0x90 <= b <= 0x9F or b in (0xDC, 0xDD):
        if b in (0xDC, 0xDD):
            n_len = 2 if b == 0xDC else 4
            need(n_len)
            n = int.from_bytes(buf[p:p + n_len], "big"); p += n_len
        else:
            n = b & 0x0F
        out = []
        for _ in range(n):
            v, p = mp_unpack(buf, p)
            out.append(v)
        return out, p
    if 0xA0 <= b <= 0xBF or b in (0xD9, 0xDA, 0xDB):
        if b <= 0xBF:
            n = b & 0x1F
        else:
            n_len = {0xD9: 1, 0xDA: 2, 0xDB: 4}[b]
            need(n_len)
            n = int.from_bytes(buf[p:p + n_len], "big"); p += n_len
        need(n)
        return buf[p:p + n].decode(errors="replace"), p + n
    if b == 0xC0:
        return None, p
    if b == 0xC2:
        return False, p
    if b == 0xC3:
        return True, p
    if b in (0xC4, 0xC5, 0xC6):
        n_len = {0xC4: 1, 0xC5: 2, 0xC6: 4}[b]
        need(n_len)
        n = int.from_bytes(buf[p:p + n_len], "big"); p += n_len
        need(n)
        return bytes(buf[p:p + n]), p + n
    fixed = {0xCC: (">B", 1), 0xCD: (">H", 2), 0xCE: (">I", 4), 0xCF: (">Q", 8), 0xD0: (">b", 1), 0xD1: (">h", 2),
             0xD2: (">i", 4), 0xD3: (">q", 8), 0xCA: (">f", 4), 0xCB: (">d", 8)}
    if b in fixed:
        fmt, n = fixed[b]
        need(n)
        return struct.unpack(fmt, buf[p:p + n])[0], p + n
    raise ValueError(f"unsupported msgpack type 0x{b:02x}")


# --------------------------------------------------------------------------- router client
class RouterClient:
    def __init__(self, path: str = "/var/run/arduino-router.sock"):
        self.path = path
        self.sock: Optional[socket.socket] = None
        self._msgid = 0
        self._pending: dict[int, dict] = {}
        self._handlers: dict[str, Callable[..., Any]] = {}
        self._lock = threading.Lock()
        self._buf = b""
        self.connected = False
        self.error: Optional[str] = None

    def connect(self) -> None:
        if not os.path.exists(self.path):
            raise FileNotFoundError(f"{self.path} not found (is arduino-router running?)")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(self.path)
        self.sock = s
        self.connected = True
        threading.Thread(target=self._reader, daemon=True, name="router-rx").start()
        for name in self._handlers:
            self.call("$/register", [name], timeout=3)

    def provide(self, name: str, fn: Callable[..., Any]) -> None:
        self._handlers[name] = fn
        if self.connected:
            self.call("$/register", [name], timeout=3)

    def _send(self, msg: list) -> None:
        data = mp_pack(msg)
        with self._lock:
            assert self.sock
            self.sock.sendall(data)

    def call(self, method: str, params: list, timeout: float = 2.0) -> Any:
        if not self.connected:
            raise ConnectionError("router not connected")
        with self._lock:
            self._msgid = (self._msgid + 1) % 2 ** 31
            mid = self._msgid
            ev = threading.Event()
            self._pending[mid] = {"ev": ev}
        self._send([0, mid, method, params])
        if not ev.wait(timeout):
            self._pending.pop(mid, None)
            raise TimeoutError(f"{method}: no response in {timeout}s")
        r = self._pending.pop(mid)
        if r.get("error") is not None:
            raise RuntimeError(f"{method}: {r['error']}")
        return r.get("result")

    def notify(self, method: str, params: list) -> None:
        self._send([2, method, params])

    def _reader(self) -> None:
        try:
            while True:
                assert self.sock
                chunk = self.sock.recv(4096)
                if not chunk:
                    raise ConnectionError("router closed the connection")
                self._buf += chunk
                while self._buf:
                    try:
                        msg, n = mp_unpack(self._buf)
                    except Incomplete:
                        break
                    self._buf = self._buf[n:]
                    self._dispatch(msg)
        except Exception as exc:
            self.connected = False
            self.error = str(exc)
            for p in list(self._pending.values()):
                p["error"] = "disconnected"
                p["ev"].set()

    def _dispatch(self, msg: list) -> None:
        if not isinstance(msg, list) or not msg:
            return
        t = msg[0]
        if t == 1 and len(msg) == 4:
            p = self._pending.get(msg[1])
            if p:
                p["error"], p["result"] = msg[2], msg[3]
                p["ev"].set()
        elif t == 0 and len(msg) == 4:
            _, mid, method, params = msg
            fn = self._handlers.get(method)
            threading.Thread(target=self._serve, args=(mid, fn, method, params or []), daemon=True).start()
        elif t == 2 and len(msg) == 3:
            fn = self._handlers.get(msg[1])
            if fn:
                try:
                    fn(*(msg[2] or []))
                except Exception:
                    log.exception("notification handler")

    def _serve(self, mid, fn, method, params) -> None:
        try:
            if fn is None:
                self._send([1, mid, f"method {method} not provided", None])
                return
            self._send([1, mid, None, fn(*params)])
        except Exception as exc:
            try:
                self._send([1, mid, str(exc), None])
            except Exception:
                pass

    def close(self) -> None:
        self.connected = False
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass


class MCULink:
    """Keeps the MCU in step with the security state; reconnects on its own."""

    def __init__(self, path: str, on_button: Callable[[], None], enabled: bool = True):
        self.path, self.on_button, self.enabled = path, on_button, enabled
        self.client: Optional[RouterClient] = None
        self.state = {"level": 0, "silenced": False, "simulated": False}
        self.status = {"router": "not started", "mcu": "unknown", "rtt_ms": None, "mcu_uptime_ms": None,
                       "last_ok": None, "error": None, "button_presses": 0, "sketch": None, "state_sent": None}
        self._stop = threading.Event()
        self._dirty = threading.Event()
        self._hb = 0

    def start(self) -> None:
        if not self.enabled:
            self.status["router"] = "disabled in config"
            return
        threading.Thread(target=self._loop, daemon=True, name="mcu").start()

    def stop(self) -> None:
        self._stop.set()
        if self.client:
            self.client.close()

    def set_state(self, level: str, silenced: bool, simulated: bool) -> None:
        new = {"level": LEVELS.get(level, 0), "silenced": silenced, "simulated": simulated}
        if new != self.state:
            self.state = new
            self._dirty.set()

    def _button(self) -> bool:
        self.status["button_presses"] += 1
        try:
            self.on_button()
        except Exception:
            log.exception("button handler")
        return True

    def _boot(self, version: str = "") -> bool:
        self.status["sketch"] = version
        self._dirty.set()
        return True

    def _loop(self) -> None:
        while not self._stop.is_set():
            if not self.client or not self.client.connected:
                try:
                    self.client = RouterClient(self.path)
                    self.client.provide("tp_button", self._button)
                    self.client.provide("tp_boot", self._boot)
                    self.client.connect()
                    self.status["router"] = "connected"
                    self.status["error"] = None
                    self._dirty.set()
                except Exception as exc:
                    self.status["router"] = "unavailable"
                    self.status["mcu"] = "unknown"
                    self.status["error"] = str(exc)
                    self._stop.wait(5)
                    continue
            try:
                self._hb += 1
                t0 = time.perf_counter()
                up = self.client.call("tp_hb", [self._hb], timeout=1.5)
                self.status["rtt_ms"] = round((time.perf_counter() - t0) * 1000, 1)
                self.status["mcu_uptime_ms"] = up
                self.status["mcu"] = "responding"
                self.status["last_ok"] = time.time()
                if self._dirty.is_set():
                    self._dirty.clear()
                    s = self.state
                    self.client.call("tp_state", [s["level"], s["silenced"], s["simulated"]], timeout=1.5)
                    self.status["state_sent"] = dict(s, t=time.time())
            except Exception as exc:
                self.status["mcu"] = "not responding"
                self.status["error"] = str(exc)
                if self.client and not self.client.connected:
                    self.status["router"] = "disconnected"
            self._dirty.wait(1.0)


# --------------------------------------------------------------------------- team LED relay (UDP 5006)
class UdpRelayMCU:
    """LED matrix through the team's App Lab relay (twinproof-main/board/alert_test + board/forwarder).

    {"state": "NORMAL" | "SUSPICIOUS" | "CONFIRMED_IMPOSTOR"} to UDP 127.0.0.1:5006 on every change and
    every 2 s, so a restarted relay catches up quickly.  The relay passes it to the MCU with
    Bridge.call("set_state", 0|1|2): tick, "!" or "X" on the 8x13 matrix.  This is the path that was
    verified on the board (2026-11-25/26); it owns the MCU sketch, so the arduino-router client above is
    not used at the same time.
    """
    TEAM = {"NORMAL": "NORMAL", "LEARNING": "NORMAL", "SUSPICIOUS": "SUSPICIOUS", "CONFIRMED_EVIL_TWIN": "CONFIRMED_IMPOSTOR"}

    def __init__(self, target: str, enabled: bool = True, container: str = "twinproof-alert-main-1",
                 service: str = "twinproof-udp-forward.service"):
        host, _, port = target.partition(":")
        self.addr = (host or "127.0.0.1", int(port or 5006))
        self.enabled = enabled
        self.container, self.service = container, service
        self.level = "NORMAL"
        self.status = {"driver": "udp-relay", "router": "udp", "mcu": "unknown", "rtt_ms": None, "mcu_uptime_ms": None,
                       "last_ok": None, "error": None, "button_presses": 0, "sketch": "board/alert_test (App Lab)",
                       "state_sent": None, "forwarder": "unknown", "relay_app": "unknown", "target": f"{self.addr[0]}:{self.addr[1]}"}
        self._stop = threading.Event()
        self._dirty = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def start(self) -> None:
        if not self.enabled:
            self.status["router"] = "disabled in config"
            return
        threading.Thread(target=self._loop, daemon=True, name="mcu-udp").start()

    def stop(self) -> None:
        self._stop.set()

    def set_state(self, level: str, silenced: bool, simulated: bool) -> None:
        team = self.TEAM.get(level, "NORMAL")
        if team != self.level:
            self.level = team
            self._dirty.set()

    def flash(self, level: str, seconds: float = 4.0) -> None:
        """Show a level for a few seconds (alert test), then the real level again."""
        self._flash = (self.TEAM.get(level, "SUSPICIOUS"), time.time() + seconds)
        self._dirty.set()

    _flash: tuple = ("", 0.0)

    def _shown(self) -> str:
        lvl, until = self._flash
        return lvl if lvl and time.time() < until else self.level

    def _probe(self) -> None:
        import subprocess
        try:
            r = subprocess.run(["systemctl", "is-active", self.service], capture_output=True, text=True, timeout=3)
            self.status["forwarder"] = r.stdout.strip() or "unknown"
        except Exception:                              # noqa: BLE001 - not a systemd host (laptop)
            self.status["forwarder"] = "unknown"
        try:
            r = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", self.container],
                               capture_output=True, text=True, timeout=4)
            self.status["relay_app"] = "running" if r.stdout.strip() == "true" else "not running"
        except Exception:                              # noqa: BLE001
            self.status["relay_app"] = "unknown"
        ok = self.status["forwarder"] == "active" and self.status["relay_app"] == "running"
        self.status["mcu"] = "responding" if ok else "relay not running"

    def _loop(self) -> None:
        last_probe = 0.0
        while not self._stop.is_set():
            now = time.time()
            if now - last_probe > 10:
                self._probe()
                last_probe = now
            try:
                shown = self._shown()
                self._sock.sendto(json.dumps({"state": shown, "source": "twinproof"}).encode(), self.addr)
                self.status["state_sent"] = {"state": shown, "t": now}
                self.status["last_ok"] = now
                self.status["error"] = None if self.status["mcu"] == "responding" else (
                    f"forwarder {self.status['forwarder']}, relay app {self.status['relay_app']}")
            except OSError as exc:
                self.status["error"] = str(exc)
            self._dirty.clear()
            lvl, until = self._flash
            self._dirty.wait(min(2.0, max(0.05, until - time.time())) if lvl and until > time.time() else 2.0)
