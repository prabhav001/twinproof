"""SQLite storage on the UNO Q eMMC: baseline, RF model, incidents, events, verifications, scenario runs.

Only metadata is stored.  Raw frames are kept solely as small evidence .pcap files for incidents on
protected SSIDs.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, event_id TEXT UNIQUE, t REAL, type TEXT, json TEXT);
CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, opened REAL, updated REAL, json TEXT);
CREATE TABLE IF NOT EXISTS verifications (id TEXT PRIMARY KEY, t REAL, bssid TEXT, json TEXT);
CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, t REAL, scenario TEXT, mode TEXT, json TEXT);
CREATE INDEX IF NOT EXISTS events_t ON events(t);
"""


class Store:
    def __init__(self, data_dir: str):
        self.dir = Path(data_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "evidence").mkdir(exist_ok=True)
        self.path = self.dir / "twinproof.db"
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self.lock = threading.Lock()

    # ------------------------------------------------------------------ kv
    def get(self, key: str, default: Any = None) -> Any:
        with self.lock:
            row = self.db.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def put(self, key: str, value: Any) -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO kv VALUES (?,?,?)", (key, json.dumps(value, default=str), time.time()))

    # ------------------------------------------------------------------ events
    def last_seq(self) -> int:
        with self.lock:
            row = self.db.execute("SELECT MAX(seq) FROM events").fetchone()
        return row[0] or 0

    def add_event(self, ev: dict) -> None:
        with self.lock:
            self.db.execute("INSERT OR IGNORE INTO events VALUES (?,?,?,?,?)",
                            (ev["seq"], ev["event_id"], ev["t"], ev["event_type"], json.dumps(ev, default=str)))

    def events_since(self, seq: int, limit: int = 500) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT json FROM events WHERE seq>? ORDER BY seq LIMIT ?", (seq, limit)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def recent_events(self, limit: int = 200) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT json FROM events ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
        return [json.loads(r[0]) for r in reversed(rows)]

    # ------------------------------------------------------------------ incidents
    def save_incident(self, inc: dict) -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO incidents VALUES (?,?,?,?)",
                            (inc["id"], inc["opened"], inc["updated"], json.dumps(inc, default=str)))

    def incidents(self, limit: int = 200) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT json FROM incidents ORDER BY opened DESC LIMIT ?", (limit,)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def incident(self, iid: str) -> Optional[dict]:
        with self.lock:
            row = self.db.execute("SELECT json FROM incidents WHERE id=?", (iid,)).fetchone()
        return json.loads(row[0]) if row else None

    # ------------------------------------------------------------------ verifications / runs
    def save_verification(self, v: dict) -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO verifications VALUES (?,?,?,?)",
                            (v["id"], v.get("started") or time.time(), v["bssid"], json.dumps(v, default=str)))

    def verifications(self, limit: int = 100) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT json FROM verifications ORDER BY t DESC LIMIT ?", (limit,)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def save_run(self, run: dict) -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO runs VALUES (?,?,?,?,?)",
                            (run["id"], run["started"], run["scenario"], run["mode"], json.dumps(run, default=str)))

    def runs(self, limit: int = 500) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT json FROM runs ORDER BY t DESC LIMIT ?", (limit,)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def clear_runs(self, mode: Optional[str] = None) -> None:
        with self.lock:
            if mode:
                self.db.execute("DELETE FROM runs WHERE mode=?", (mode,))
            else:
                self.db.execute("DELETE FROM runs")

    def size_bytes(self) -> int:
        tot = 0
        for p in self.dir.rglob("*"):
            if p.is_file():
                tot += p.stat().st_size
        return tot

    def evidence_path(self, iid: str) -> Path:
        return self.dir / "evidence" / f"{iid}.pcap"

    def snapshot_path(self, iid: str) -> Path:
        return self.dir / "evidence" / f"{iid}.jpg"
