"""One event stream for every consumer.

The detection engine publishes; the web dashboard and the mobile app read the same stream over SSE
(with Last-Event-ID resume, so a phone that loses Wi-Fi for a moment replays what it missed), and the
MCU, voice and push-notification sinks receive the same events in-process.  Nobody computes a verdict
of their own.

Standard event fields (API_CONTRACT.md): event_id, seq, event_type, severity, verdict, ssid, bssid,
channel, rssi, detection_timestamp, sensor_id, evidence, verification_status, confidence,
acknowledgement_status, incident_id, alarm_id, mode, message.
"""
from __future__ import annotations

import asyncio
import logging
import queue
import threading
import time
import uuid
from collections import deque
from typing import Callable, Optional

from .store import Store

log = logging.getLogger("twinproof.events")

FIELDS = ("event_type", "severity", "verdict", "ssid", "bssid", "channel", "rssi", "detection_timestamp", "sensor_id",
          "evidence", "verification_status", "confidence", "acknowledgement_status", "incident_id", "alarm_id", "mode", "message")


class EventBus:
    def __init__(self, store: Store):
        self.store = store
        self.seq = store.last_seq()
        self.ring: deque = deque(maxlen=3000)
        for ev in store.recent_events(500):
            self.ring.append(ev)
        self._lock = threading.Lock()
        self._subs: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = []
        self._sinks: list[tuple[str, Callable[[dict], None]]] = []
        self._q: "queue.Queue[dict]" = queue.Queue()
        threading.Thread(target=self._dispatch, daemon=True, name="event-sinks").start()

    def add_sink(self, name: str, fn: Callable[[dict], None]) -> None:
        self._sinks.append((name, fn))

    def publish(self, event_type: str, **kw) -> dict:
        with self._lock:
            self.seq += 1
            ev = {"seq": self.seq, "event_id": uuid.uuid4().hex, "t": time.time(), "event_type": event_type}
            for f in FIELDS[1:]:
                ev[f] = kw.pop(f, None)
            ev.setdefault("severity", "info")
            if ev["severity"] is None:
                ev["severity"] = "info"
            if ev["detection_timestamp"] is None:
                ev["detection_timestamp"] = ev["t"]
            ev["data"] = kw or None
            self.ring.append(ev)
        try:
            self.store.add_event(ev)
        except Exception:
            log.exception("store event")
        for loop, q in list(self._subs):
            try:
                loop.call_soon_threadsafe(q.put_nowait, ev)
            except RuntimeError:
                pass
        self._q.put(ev)
        return ev

    def _dispatch(self) -> None:
        while True:
            ev = self._q.get()
            for name, fn in self._sinks:
                try:
                    fn(ev)
                except Exception:
                    log.exception("sink %s", name)

    def since(self, seq: int) -> list[dict]:
        if self.ring and self.ring[0]["seq"] <= seq + 1:
            return [e for e in self.ring if e["seq"] > seq]
        return self.store.events_since(seq, 2000)

    def subscribe(self) -> asyncio.Queue:
        loop = asyncio.get_running_loop()
        q: asyncio.Queue = asyncio.Queue(maxsize=5000)
        self._subs.append((loop, q))
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._subs = [(l, x) for l, x in self._subs if x is not q]

    def recent(self, n: int = 200, types: Optional[set] = None) -> list[dict]:
        out = [e for e in self.ring if not types or e["event_type"] in types]
        return out[-n:]
