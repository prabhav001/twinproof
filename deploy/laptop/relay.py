#!/usr/bin/env python3
"""Laptop relay: 127.0.0.1:<port> -> the UNO Q's TwinProof server (stdlib only, Windows/Linux/macOS).

    python deploy/laptop/relay.py --board 192.168.50.20 [--port 8080]

Why: with no router there is no Wi-Fi for the phone.  The phone is plugged into the laptop by USB and
`adb reverse tcp:8080 tcp:8080` makes the phone's own 127.0.0.1:8080 reach this relay, which passes the
bytes (including the live event stream) to the board over the lab Ethernet.  The laptop's browser also
opens the dashboard at http://127.0.0.1:8080, which browsers treat as a secure page (sound, speech).
"""
from __future__ import annotations

import argparse
import asyncio
import sys
import time


async def pipe(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await r.read(65536)
            if not data:
                break
            w.write(data)
            await w.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        try:
            w.close()
        except Exception:                               # noqa: BLE001
            pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--board", default="192.168.50.20")
    ap.add_argument("--board-port", type=int, default=8080)
    ap.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()
    stats = {"conns": 0, "fail": 0}

    async def handle(cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
        try:
            br, bw = await asyncio.wait_for(asyncio.open_connection(a.board, a.board_port), 3)
        except Exception as exc:                        # noqa: BLE001
            stats["fail"] += 1
            print(f"{time.strftime('%H:%M:%S')} board {a.board}:{a.board_port} not reachable: {exc}", flush=True)
            cw.close()
            return
        stats["conns"] += 1
        for s in (cw.get_extra_info("socket"), bw.get_extra_info("socket")):
            try:
                import socket
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)   # alarms must not wait for Nagle
            except Exception:                           # noqa: BLE001
                pass
        await asyncio.gather(pipe(cr, bw), pipe(br, cw))

    async def run() -> None:
        srv = await asyncio.start_server(handle, "127.0.0.1", a.port)
        print(f"TwinProof link: http://127.0.0.1:{a.port}  ->  http://{a.board}:{a.board_port}   (close this window to stop)",
              flush=True)
        async with srv:
            await srv.serve_forever()

    try:
        asyncio.run(run())
    except OSError as exc:
        print(f"cannot listen on 127.0.0.1:{a.port}: {exc}")
        return 1
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
