# TwinProof alert relay: UDP port 5006 -> MCU alert state over the Bridge.
#
# Member 2's engine sends one JSON datagram per state change, for example
#   {"state": "SUSPICIOUS"}
# and this app passes 0 / 1 / 2 to the sketch with Bridge.call("set_state", n),
# the call that was verified on the board on 2026-11-23 (Bridge.notify is untested).
#
# Rules:
#   - Anything that is not a JSON object with a known "state" string is dropped.
#     Extra keys are ignored, so the engine may send more fields later.
#   - The current state is re-sent every REFRESH_S seconds, so the MCU catches up
#     after a reset or a failed call. Silence from the engine keeps the last state
#     (an alert is never cleared just because packets stopped).
#   - Nothing from the packet is logged except the sender IP and the reason it
#     was dropped.

import json
import socket
import time

LISTEN_ADDR = "0.0.0.0"         # all interfaces, so the laptop can test over Ethernet
LISTEN_PORT = 5006
MAX_DATAGRAM = 4096             # anything longer arrives truncated and fails to parse
REFRESH_S = 5.0                 # re-send the current state this often

STATES = {"NORMAL": 0, "SUSPICIOUS": 1, "CONFIRMED_IMPOSTOR": 2}
NAMES = {v: k for k, v in STATES.items()}


def parse_state(data):
    """Return (code, None) for a valid packet, or (None, reason) to drop it."""
    try:
        msg = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None, "not valid JSON"
    if not isinstance(msg, dict):
        return None, "JSON is not an object"
    state = msg.get("state")
    if not isinstance(state, str):
        return None, "missing or non-string 'state'"
    if state not in STATES:
        return None, "unknown state"
    return STATES[state], None


def log(*args):
    print(time.strftime("%H:%M:%S"), *args, flush=True)


class Relay:
    def __init__(self, send):
        self.send = send          # function(code) -> None, raises on failure
        self.current = 0          # the MCU boots in NORMAL
        self.synced = False       # True once the MCU has acknowledged self.current
        self.last_sent = 0.0

    def push(self, now):
        try:
            self.send(self.current)
            self.synced = True
        except Exception as e:  # keep running; the refresh will retry
            self.synced = False
            log("Bridge.call failed:", type(e).__name__, e)
        self.last_sent = now

    def on_packet(self, data, sender_ip, now):
        code, reason = parse_state(data)
        if code is None:
            log("dropped packet from", sender_ip, "-", reason)
            return
        if code != self.current or not self.synced:
            log("state ->", NAMES[code], "(from", sender_ip + ")")
            self.current = code
            self.push(now)

    def on_idle(self, now):
        if now - self.last_sent >= REFRESH_S:
            self.push(now)


def main():
    from arduino.app_utils import App, Bridge   # only exists on the board

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((LISTEN_ADDR, LISTEN_PORT))
    sock.settimeout(1.0)          # wake up at least once a second for the refresh

    relay = Relay(lambda code: Bridge.call("set_state", code))
    log("listening on UDP", LISTEN_ADDR, LISTEN_PORT)

    def loop():
        try:
            data, (ip, _port) = sock.recvfrom(MAX_DATAGRAM)
        except socket.timeout:
            pass
        else:
            relay.on_packet(data, ip, time.monotonic())
        relay.on_idle(time.monotonic())

    App.run(user_loop=loop)


if __name__ == "__main__":
    main()
