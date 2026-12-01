#!/usr/bin/env python3
"""Board half of the ESP32 laptop bridge: sniffer lines on stdin -> Observations on UDP.

Use it when an ESP32 node is plugged into the laptop. The laptop half (esp_serial_out.ps1) reads the
COM port and pipes the lines over ssh into this script on the board:

    pwsh -NoProfile -File esp32\\tools\\esp_serial_out.ps1 -Port COM7 -Dtr |
      ssh arduino@twinproof.local "python3 -u ~/twinproof/esp32/tools/esp_stdin_udp.py"

Same rules as esp_log.py: "ts" is added on arrival (the board's clock, shared with the engine), "#"
status lines are counted and printed, anything that is not a JSON object with a "bssid" (boot noise,
a half line) is dropped. Prints a status line every 10 s. Stdlib only.
"""
import argparse
import json
import socket
import sys
import time


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--udp", default="127.0.0.1:5005", help="HOST:PORT to send Observations to")
    args = ap.parse_args()
    host, port = args.udp.rsplit(":", 1)
    dst = (host, int(port))

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sent = status = junk = 0
    srcs = set()
    last = time.time()
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            status += 1
            print("status:", line[:100], flush=True)
            continue
        try:
            obs = json.loads(line)
        except ValueError:
            junk += 1
            continue
        if not isinstance(obs, dict) or "bssid" not in obs:
            junk += 1
            continue
        obs["ts"] = time.time()
        srcs.add(str(obs.get("src")))
        sock.sendto(json.dumps(obs, separators=(",", ":")).encode(), dst)
        sent += 1
        if time.time() - last >= 10:
            print(f"sent {sent} to {dst[0]}:{dst[1]}, status {status}, dropped {junk}, src {sorted(srcs)}", flush=True)
            last = time.time()
    print(f"stdin closed: sent {sent}, status {status}, dropped {junk}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
