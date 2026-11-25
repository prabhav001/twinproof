#!/usr/bin/env python3
"""TwinProof UDP 5006 forwarder (runs on the board's Debian host, not in App Lab).

App Lab runs the alert relay's Python side in a Docker container and can only
publish TCP ports, so UDP sent to the board on port 5006 never reaches it. This
script listens on UDP 5006 on the host and passes each datagram, unchanged, to
the relay container's own IP on port 5006. The relay does all the validation.

The container IP changes every time the app starts, so it is looked up with
`docker inspect` and re-checked every CACHE_S seconds. If the app is not
running, packets are dropped and a line is logged.

Usage: twinproof-udp-forward.py [--bind 0.0.0.0] [--port 5006]
                                [--container twinproof-alert-main-1]
Stdlib only. The user running it must be in the docker group.
"""

import argparse
import json
import socket
import subprocess
import time

CACHE_S = 5.0           # re-check the container IP at most this often
MAX_DATAGRAM = 4096     # same limit as the relay


def log(*args):
    print(time.strftime("%H:%M:%S"), *args, flush=True)


def container_ip(name):
    """Return the running container's IP, or None if it is not running."""
    try:
        out = subprocess.run(
            ["docker", "inspect", "--format",
             "{{json .State.Running}} {{json .NetworkSettings.Networks}}", name],
            capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0:
        return None
    running, _, nets = out.stdout.strip().partition(" ")
    if running != "true":
        return None
    try:
        for net in json.loads(nets).values():
            if net.get("IPAddress"):
                return net["IPAddress"]
    except (ValueError, AttributeError):
        pass
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5006)
    ap.add_argument("--container", default="twinproof-alert-main-1")
    args = ap.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.bind, args.port))
    log("forwarding UDP", f"{args.bind}:{args.port}", "->", args.container, f"port {args.port}")

    target, checked = None, 0.0
    while True:
        data, (src, _sport) = sock.recvfrom(MAX_DATAGRAM)
        now = time.monotonic()
        if target is None or now - checked >= CACHE_S:
            new = container_ip(args.container)
            checked = now
            if new != target:
                log("relay container", args.container, "is at", new or "(not running)")
            target = new
        if target is None:
            log("dropped packet from", src, "- relay app is not running")
            continue
        try:
            sock.sendto(data, (target, args.port))
        except OSError as e:
            log("send to", target, "failed:", e)
            target = None       # look it up again on the next packet


if __name__ == "__main__":
    main()
