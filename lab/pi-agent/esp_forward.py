#!/usr/bin/env python3
"""Forward an ESP32 sniffer node's JSON lines from this Raspberry Pi to the UNO Q (UDP 5005).

    esp_forward.py --board 192.168.50.20 [--port auto] [--baud 115200]

Why: the UNO Q has one USB-C port feeding the AWUS1900, the Ethernet adapter and everything else, and
the classic-ESP32 node browns out on it.  A Pi's USB ports have power to spare, and the lab Ethernet is
already there.  Lines are sent unchanged (one datagram per line); the board's reader identifies the node
by its "src" field.  Stdlib only.  Reconnects by itself when the ESP32 is unplugged and plugged back in.

Data handling: the sniffer prints only beacon summaries and per-BSSID deauth counts (no client MACs);
this script adds nothing and stores nothing.
"""
from __future__ import annotations

import argparse
import glob
import os
import select
import socket
import sys
import termios
import time


def open_serial(path: str, baud: int) -> int:
    fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    a = termios.tcgetattr(fd)
    speed = getattr(termios, f"B{baud}", termios.B115200)
    a[0] = 0
    a[1] = 0
    a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
    a[3] = 0
    a[4] = a[5] = speed
    a[6][termios.VMIN] = 0
    a[6][termios.VTIME] = 0
    termios.tcsetattr(fd, termios.TCSANOW, a)
    return fd


def find_port(want: str) -> str | None:
    if want != "auto":
        return want if os.path.exists(want) else None
    ports = sorted(glob.glob("/dev/serial/by-id/*Espressif*") + glob.glob("/dev/serial/by-id/*CP210*")
                   + glob.glob("/dev/ttyACM*") + glob.glob("/dev/ttyUSB*"))
    return ports[0] if ports else None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--board", required=True, help="UNO Q address, e.g. 192.168.50.20")
    ap.add_argument("--udp-port", type=int, default=5005)
    ap.add_argument("--port", default="auto", help="serial device, or auto")
    ap.add_argument("--baud", type=int, default=115200)
    a = ap.parse_args()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dest = (a.board, a.udp_port)
    sent = 0
    last_report = time.time()
    while True:
        port = find_port(a.port)
        if not port:
            print("no ESP32 serial port yet; retrying", flush=True)
            time.sleep(3)
            continue
        try:
            fd = open_serial(port, a.baud)
        except OSError as exc:
            print(f"cannot open {port}: {exc}", flush=True)
            time.sleep(3)
            continue
        print(f"forwarding {port} -> {dest[0]}:{dest[1]}", flush=True)
        buf = b""
        try:
            while True:
                r, _, _ = select.select([fd], [], [], 2.0)
                if not r:
                    continue
                chunk = os.read(fd, 8192)
                if not chunk:
                    raise OSError("device closed")
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    line = line.strip()
                    if line.startswith(b"{") or line.startswith(b"# TwinProof"):
                        try:
                            sock.sendto(line[:1400], dest)
                            sent += 1
                        except OSError:
                            pass                     # board not up yet; keep reading
                if len(buf) > 65536:
                    buf = b""
                if time.time() - last_report > 60:
                    print(f"{sent} lines forwarded", flush=True)
                    last_report = time.time()
        except OSError as exc:
            print(f"{port}: {exc}; waiting for the ESP32 to come back", flush=True)
            try:
                os.close(fd)
            except OSError:
                pass
            time.sleep(2)


if __name__ == "__main__":
    sys.exit(main())
