#!/usr/bin/env python3
"""Test listener for UDP 5005: count the Observations each sensor sends.

Stands in for Member 2's engine while testing the ESP32 forwarding. It checks that
every datagram is a JSON object with "ts", "src" and "bssid", and prints a summary
per src. Nothing is saved. Stop it before the engine runs (only one program can
listen on the port).

Usage (on the board):
    python3 udp_count.py --seconds 20
"""
import argparse
import json
import socket
import time


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5005)
    ap.add_argument("--seconds", type=float, default=20)
    args = ap.parse_args()

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((args.bind, args.port))
    s.settimeout(0.5)
    end = time.monotonic() + args.seconds
    per_src = {}
    bad = 0
    lag = []
    print(f"listening on {args.bind}:{args.port} for {args.seconds:.0f} s")
    while time.monotonic() < end:
        try:
            data, _ = s.recvfrom(65535)
        except socket.timeout:
            continue
        try:
            obs = json.loads(data)
            ok = isinstance(obs, dict) and all(k in obs for k in ("ts", "src", "bssid"))
        except ValueError:
            ok = False
        if not ok:
            bad += 1
            continue
        lag.append(time.time() - float(obs["ts"]))
        src = per_src.setdefault(str(obs["src"]), {"lines": 0, "bssids": set(), "ch": set()})
        src["lines"] += 1
        src["bssids"].add(obs["bssid"])
        if obs.get("ch") is not None:
            src["ch"].add(obs["ch"])

    for name, src in sorted(per_src.items()):
        chans = ",".join(str(c) for c in sorted(src["ch"])) or "-"
        print(f"{name}: {src['lines']} lines, {len(src['bssids'])} BSSIDs, ch {chans}, "
              f"{src['lines'] / args.seconds:.1f} lines/s")
    if lag:
        print(f"delay from ts to arrival: max {max(lag) * 1000:.0f} ms")
    print(f"bad datagrams: {bad}")
    if not per_src:
        print("nothing received")


if __name__ == "__main__":
    main()
