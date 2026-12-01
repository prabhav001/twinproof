"""Shared data structures."""
from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

VERDICTS = ("NORMAL", "SUSPICIOUS", "CONFIRMED_EVIL_TWIN")
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Observation:
    """One AP observation from any sensor.

    * The AWUS1900 produces one observation per captured frame (count = 1, raw frame kept for evidence).
    * An ESP32-S3 node produces one summary per BSSID per second (count = beacons in that second).
    """
    t: float
    sensor: str
    kind: str                                  # beacon | deauth | disassoc
    bssid: str
    ssid: Optional[str] = None
    channel: Optional[int] = None
    rssi: Optional[float] = None
    rssi_min: Optional[float] = None
    rssi_max: Optional[float] = None
    count: int = 1
    duty: Optional[float] = None               # ESP32: fraction of the summary second spent on this channel
    security: str = ""
    sec_detail: Optional[dict] = None
    beacon_interval: Optional[int] = None
    ie_sig: str = ""
    rsn_hash: str = ""
    rates: list = field(default_factory=list)
    vendor: list = field(default_factory=list)
    ht: Optional[bool] = None
    vht: Optional[bool] = None
    he: Optional[bool] = None
    country: Optional[str] = None
    tsf: Optional[int] = None
    seq: Optional[int] = None
    clock_us: Optional[int] = None             # sensor's own microsecond clock for this beacon
    src: Optional[str] = None
    dst: Optional[str] = None
    reason: Optional[int] = None
    raw: Optional[bytes] = None
    mode: str = "live"                         # live | simulated | replay


@dataclass
class Evidence:
    code: str
    title: str
    detail: str
    severity: str                              # info | low | medium | high | critical
    category: str                              # identity | configuration | physical | active
    expected: Any = None
    observed: Any = None
    sensors: list = field(default_factory=list)
    first_seen: float = field(default_factory=time.time)
    data: dict = field(default_factory=dict)

    def public(self) -> dict:
        d = asdict(self)
        return d


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"
