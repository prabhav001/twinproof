#!/usr/bin/env python3
"""Read TwinProof ESP32 sniffer lines from a serial port and save them as Observations.

Each valid JSON line from the ESP32 gets a "ts" (Unix time on arrival, because the
ESP32 has no clock) and is written as one JSON object per line. Lines starting
with "#" are status messages and are counted, not saved. Anything that is not a
JSON object with a "bssid" (boot noise, a half line) is dropped.

Stdlib only, so it runs on the UNO Q without pyserial. Member 2's reader can work
the same way.

Usage (on the board):
    python3 esp_log.py --port /dev/ttyACM0 --out esp1_ch1.jsonl --duration 600
"""
import argparse
import json
import os
import select
import sys
import termios
import time
import tty


def open_serial(port):
    fd = os.open(port, os.O_RDONLY | os.O_NOCTTY)
    tty.setraw(fd)
    attrs = termios.tcgetattr(fd)
    attrs[4] = attrs[5] = termios.B115200        # ignored by USB CDC, kept for a UART
    attrs[2] &= ~termios.HUPCL                   # do not reset the ESP32 when we close
    termios.tcsetattr(fd, termios.TCSANOW, attrs)
    return fd


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", default="/dev/ttyACM0")
    ap.add_argument("--out", required=True)
    ap.add_argument("--duration", type=float, default=600, help="seconds (default 600)")
    args = ap.parse_args()

    fd = open_serial(args.port)
    end = time.time() + args.duration
    buf = b""
    saved = dropped = status = 0
    bssids = set()
    with open(args.out, "w", encoding="utf-8") as out:
        while time.time() < end:
            ready, _, _ = select.select([fd], [], [], 1.0)
            if not ready:
                continue
            chunk = os.read(fd, 4096)
            if not chunk:
                continue
            buf += chunk
            *lines, buf = buf.split(b"\n")
            now = round(time.time(), 3)
            for raw in lines:
                s = raw.decode("utf-8", "replace").strip()
                if not s:
                    continue
                if s.startswith("#"):
                    status += 1
                    continue
                try:
                    obs = json.loads(s)
                except ValueError:
                    dropped += 1
                    continue
                if not isinstance(obs, dict) or "bssid" not in obs:
                    dropped += 1
                    continue
                out.write(json.dumps({"ts": now, **obs}, ensure_ascii=False) + "\n")
                out.flush()
                saved += 1
                bssids.add(obs["bssid"])
    os.close(fd)
    print(f"saved {saved} lines, {len(bssids)} BSSIDs, dropped {dropped}, status lines {status}",
          file=sys.stderr)


if __name__ == "__main__":
    main()
