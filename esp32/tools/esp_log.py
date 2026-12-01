#!/usr/bin/env python3
"""Read TwinProof ESP32 sniffer lines from a serial port; send them to the engine and/or a file.

Each valid JSON line from the ESP32 gets a "ts" (Unix time on arrival, because the
ESP32 has no clock) and becomes one Observation. Lines starting with "#" are status
messages and are counted, not passed on. Anything that is not a JSON object with a
"bssid" (boot noise, a half line) is dropped.

Outputs (at least one):
  --udp HOST:PORT   one UDP datagram per Observation (JSON, UTF-8). The engine listens
                    on 127.0.0.1:5005. Give --udp more than once to send to several places.
  --out FILE        one Observation per line (JSON Lines), as for the sample logs.

If the port is missing, unplugged or the ESP32 resets, it waits and reopens it, so it
can run as a boot service (see esp32/tools/twinproof-esp@.service).

Stdlib only, so it runs on the UNO Q without pyserial.

Usage (on the board):
    python3 esp_log.py --port /dev/ttyACM0 --udp 127.0.0.1:5005
    python3 esp_log.py --port /dev/ttyACM0 --out esp1_ch1.jsonl --duration 600
"""
import argparse
import errno
import json
import os
import select
import signal
import socket
import sys
import termios
import time
import tty

RETRY_S = 2.0       # wait between attempts to (re)open the port
QUIET_S = 10.0      # warn if an open port sends nothing for this long
STATS_S = 60.0      # how often to print a status line when running as a service


def on_sigterm(signum, frame):
    raise KeyboardInterrupt


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def open_serial(port):
    fd = os.open(port, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        tty.setraw(fd)
        attrs = termios.tcgetattr(fd)
        attrs[4] = attrs[5] = termios.B115200    # ignored by USB CDC, kept for a UART
        attrs[2] &= ~termios.HUPCL               # do not reset the ESP32 when we close
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
    except Exception:
        os.close(fd)
        raise
    return fd


def parse_target(text):
    host, sep, port = text.rpartition(":")
    if not sep or not host or not port.isdigit():
        raise argparse.ArgumentTypeError(f"expected HOST:PORT, got {text!r}")
    return host, int(port)


def to_observation(raw, now):
    """Return (obs, kind) where kind is 'ok', 'status', 'empty' or 'bad'."""
    s = raw.decode("utf-8", "replace").strip()
    if not s:
        return None, "empty"
    if s.startswith("#"):
        return None, "status"
    try:
        obs = json.loads(s)
    except ValueError:
        return None, "bad"
    if not isinstance(obs, dict) or "bssid" not in obs:
        return None, "bad"
    obs.pop("ts", None)
    return {"ts": now, **obs}, "ok"


class Stats:
    def __init__(self):
        self.sent = self.dropped = self.status = self.send_errors = 0
        self.bssids = set()
        self.srcs = set()

    def line(self):
        return (f"passed {self.sent} lines, {len(self.bssids)} BSSIDs, "
                f"src {','.join(sorted(self.srcs)) or '-'}, dropped {self.dropped}, "
                f"status lines {self.status}, send errors {self.send_errors}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", default="/dev/ttyACM0")
    ap.add_argument("--udp", type=parse_target, action="append", default=[],
                    metavar="HOST:PORT", help="send each Observation here (repeatable)")
    ap.add_argument("--out", help="also append Observations to this JSON Lines file")
    ap.add_argument("--duration", type=float, default=0,
                    help="stop after this many seconds (default 0 = run until stopped)")
    args = ap.parse_args()
    if not args.udp and not args.out:
        ap.error("give --udp HOST:PORT and/or --out FILE")
    # systemd stops services with SIGTERM: end like Ctrl+C so the final counts are logged
    signal.signal(signal.SIGTERM, on_sigterm)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM) if args.udp else None
    out = open(args.out, "a", encoding="utf-8") if args.out else None
    end = time.monotonic() + args.duration if args.duration > 0 else None
    st = Stats()
    fd = None
    buf = b""
    last_data = last_stats = time.monotonic()
    warned_quiet = False
    open_error = None
    targets = ", ".join(f"{h}:{p}" for h, p in args.udp) or "-"
    log(f"esp_log: {args.port} -> udp {targets}, file {args.out or '-'}")

    try:
        while end is None or time.monotonic() < end:
            now_m = time.monotonic()
            if end is None and now_m - last_stats >= STATS_S:
                log(st.line())
                last_stats = now_m

            if fd is None:
                try:
                    fd = open_serial(args.port)
                except OSError as e:
                    if str(e) != open_error:          # log each new reason once
                        log(f"cannot open {args.port}: {e}; retrying every {RETRY_S:.0f} s")
                        open_error = str(e)
                    time.sleep(RETRY_S)
                    continue
                log(f"opened {args.port}")
                open_error = None
                buf = b""
                last_data = time.monotonic()
                warned_quiet = False

            ready, _, _ = select.select([fd], [], [], 1.0)
            if not ready:
                if not warned_quiet and time.monotonic() - last_data > QUIET_S:
                    log(f"no data from {args.port} for {QUIET_S:.0f} s (node off or resetting?)")
                    warned_quiet = True
                continue
            try:
                chunk = os.read(fd, 4096)
            except OSError as e:
                if e.errno in (errno.EAGAIN, errno.EINTR):
                    continue
                chunk = b""
                log(f"read error on {args.port}: {e}")
            if not chunk:                              # unplugged or reset
                log(f"{args.port} closed; reopening")
                os.close(fd)
                fd = None
                time.sleep(RETRY_S)
                continue

            last_data = time.monotonic()
            if warned_quiet:
                log(f"data from {args.port} again")
                warned_quiet = False
            buf += chunk
            *lines, buf = buf.split(b"\n")
            if len(buf) > 4096:                        # no newline in a long time: junk
                buf = b""
            now = round(time.time(), 3)
            for raw in lines:
                obs, kind = to_observation(raw, now)
                if kind == "status":
                    st.status += 1
                elif kind == "bad":
                    st.dropped += 1
                if obs is None:
                    continue
                data = json.dumps(obs, ensure_ascii=False)
                for target in args.udp:
                    try:
                        sock.sendto(data.encode("utf-8"), target)
                    except OSError:
                        st.send_errors += 1
                if out:
                    out.write(data + "\n")
                    out.flush()
                st.sent += 1
                st.bssids.add(obs["bssid"])
                if "src" in obs:
                    st.srcs.add(str(obs["src"]))
    except KeyboardInterrupt:
        pass
    finally:
        if fd is not None:
            os.close(fd)
        if out:
            out.close()
        log(st.line())


if __name__ == "__main__":
    main()
