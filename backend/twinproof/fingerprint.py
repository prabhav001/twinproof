"""Per-BSSID fingerprint accumulation.

For every BSSID that advertises a protected SSID (and only those: data minimisation) TwinProof keeps:

* the configuration identity: security class, RSN details, element-layout hash, rates, beacon
  interval, vendor elements, channel(s);
* per-sensor RSSI windows (input of the RF-signature model);
* TSF and sequence-number *tracks*: one physical AP produces one monotonic TSF clock and one
  sequence counter.  Two transmitters sharing a BSSID produce two interleaved tracks;
* TSF clock-skew estimates (Jana & Kasera, IEEE TMC 2010): the AP's TSF runs off its own crystal,
  whose frequency error (ppm) is a stable hardware property that a cloned BSSID does not copy;
* beacon rate as seen by fixed-channel sensors (a second transmitter doubles it);
* a small ring of raw frames, written to an evidence .pcap when an incident is raised.
"""
from __future__ import annotations

import math
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Optional

from .models import Observation

TU_S = 1.024e-3


# --------------------------------------------------------------------------- tracks
@dataclass
class Track:
    tid: int
    offset_us: float                 # tsf - reference clock (us) at last update
    last_ref: float                  # reference clock (us) at last update
    last_t: float
    last_tsf: int
    first_t: float
    times: deque = field(default_factory=lambda: deque(maxlen=400))
    last_seq: Optional[int] = None

    def public(self, now: float) -> dict:
        recent = sum(1 for t in self.times if now - t <= 30)
        return {"id": self.tid, "tsf_s": round(self.last_tsf / 1e6, 3), "uptime_h": round(self.last_tsf / 3.6e9, 3),
                "beacons_30s": recent, "last_seen_s": round(now - self.last_t, 1), "first_seen": self.first_t}


class TSFTracker:
    """Assigns each beacon to a TSF track using (tsf - host time) continuity.

    Host time comes from the kernel capture timestamp; tolerance covers USB/driver jitter and
    crystal drift.  Independent APs differ in TSF by their boot-time difference (seconds to days),
    so their offsets never fall inside the tolerance unless an attacker deliberately synchronises TSF.
    """

    def __init__(self, tol_us: float = 30_000.0):
        self.tracks: list[Track] = []
        self.tol_us = tol_us
        self._next = 1

    def add(self, t: float, tsf: int, ref_us: Optional[float] = None) -> Track:
        """ref_us: the sensor's own continuous clock when it is known to be continuous (ESP32 esp_timer);
        otherwise the kernel capture timestamp is used."""
        host_us = ref_us if ref_us is not None else t * 1e6
        off = tsf - host_us
        best, best_d = None, None
        for tr in self.tracks:
            gap_us = max(0.0, host_us - tr.last_ref)
            tol = self.tol_us + 100e-6 * gap_us            # 100 ppm drift allowance over the gap
            d = abs(off - tr.offset_us)
            if d <= tol and (best_d is None or d < best_d):
                best, best_d = tr, d
        if best is None:
            best = Track(tid=self._next, offset_us=off, last_ref=host_us, last_t=t, last_tsf=tsf, first_t=t)
            self._next += 1
            self.tracks.append(best)
        best.offset_us = off
        best.last_ref = host_us
        best.last_t = t
        best.last_tsf = tsf
        best.times.append(t)
        # forget tracks silent for 5 minutes (AP rebooted, or left)
        self.tracks = [tr for tr in self.tracks if t - tr.last_t < 300]
        return best

    def concurrent(self, now: float, window: float = 30.0, min_beacons: int = 6, alive: float = 10.0) -> list[Track]:
        return [tr for tr in self.tracks
                if now - tr.last_t <= alive and sum(1 for x in tr.times if now - x <= window) >= min_beacons]


class SeqTracker:
    """Sequence-number continuity: one transmitter = one 12-bit counter advancing with every
    management frame it sends (mostly beacons).  Returns the number of concurrent counters."""

    def __init__(self):
        self.tracks: list[dict] = []

    def add(self, t: float, seq: int, bi_s: float) -> int:
        best = None
        for tr in self.tracks:
            dt = max(0.0, t - tr["t"])
            expect = dt / bi_s
            adv = (seq - tr["seq"]) % 4096
            # allow missed beacons, probe responses and hopping gaps: advance between 0 and 3x expected + 24
            if adv <= 3 * expect + 24:
                best = tr
                break
        if best is None:
            best = {"seq": seq, "t": t, "n": 0, "first": t, "times": deque(maxlen=200)}
            self.tracks.append(best)
        best["seq"], best["t"] = seq, t
        best["n"] += 1
        best["times"].append(t)
        self.tracks = [tr for tr in self.tracks if t - tr["t"] < 120]
        return len(self.tracks)

    def concurrent(self, now: float, window: float = 30.0, min_frames: int = 6) -> int:
        return sum(1 for tr in self.tracks if now - tr["t"] <= 10 and sum(1 for x in tr["times"] if now - x <= window) >= min_frames)


# --------------------------------------------------------------------------- clock skew
class SkewEstimator:
    """Pooled least-squares slope of AP TSF against the sensor's own microsecond clock.

    The sensor clock (radiotap TSFT of the AWUS1900, esp_timer on the ESP32) can jump, e.g. when the
    driver resets its TSF on a channel change.  Samples are split into segments at such jumps and the
    slope is pooled across segments with per-segment intercepts.
    skew_ppm = (slope - 1) * 1e6.  The sensor's own crystal error is common to every AP measured by that
    sensor, so skews are compared per sensor.
    """

    def __init__(self, maxlen: int = 1500):
        self.segs: list[list[tuple[float, float]]] = [[]]
        self.last: Optional[tuple[float, float, float]] = None
        self.maxlen = maxlen

    def add(self, host_t: float, clock_us: int, tsf: int) -> None:
        if self.last is not None:
            lt, lc, ltsf = self.last
            d_clock = clock_us - lc
            d_host = (host_t - lt) * 1e6
            d_tsf = tsf - ltsf
            if d_clock <= 0 or abs(d_clock - d_host) > 50_000 or abs(d_tsf - d_clock) > 50_000 + 2e-4 * d_clock:
                self.segs.append([])
        self.last = (host_t, clock_us, tsf)
        self.segs[-1].append((float(clock_us), float(tsf)))
        total = sum(len(s) for s in self.segs)
        while total > self.maxlen and self.segs:
            self.segs[0].pop(0)
            total -= 1
            if not self.segs[0]:
                self.segs.pop(0)
        if len(self.segs) > 50:
            self.segs = self.segs[-50:]

    def estimate(self, min_n: int = 20, min_span_s: float = 15.0) -> Optional[dict]:
        sxx = sxy = 0.0
        n = 0
        span = 0.0
        resid_terms = []
        for seg in self.segs:
            if len(seg) < 3:
                continue
            x0 = seg[0][0]
            y0 = seg[0][1]
            xs = [x - x0 for x, _ in seg]
            ys = [y - y0 for _, y in seg]
            mx = sum(xs) / len(xs)
            my = sum(ys) / len(ys)
            for x, y in zip(xs, ys):
                sxx += (x - mx) ** 2
                sxy += (x - mx) * (y - my)
            resid_terms.append((xs, ys, mx, my))
            n += len(seg)
            span += xs[-1] - xs[0]
        if n < min_n or sxx <= 0 or span < min_span_s * 1e6:
            return None
        slope = sxy / sxx
        sse = 0.0
        for xs, ys, mx, my in resid_terms:
            for x, y in zip(xs, ys):
                sse += (y - my - slope * (x - mx)) ** 2
        dof = max(1, n - len(resid_terms) - 1)
        sigma = math.sqrt(sse / dof)
        se = sigma / math.sqrt(sxx)
        return {"ppm": (slope - 1.0) * 1e6, "se_ppm": se * 1e6, "n": n, "span_s": span / 1e6,
                "resid_us": sigma, "segments": len(resid_terms)}


# --------------------------------------------------------------------------- per-sensor RSSI
class RssiWindow:
    def __init__(self, seconds: float = 10.0):
        self.seconds = seconds
        self.samples: deque[tuple[float, float, int]] = deque(maxlen=2000)
        self.history: deque[tuple[float, float]] = deque(maxlen=600)   # 1 Hz series for charts
        self._last_hist = 0.0

    def add(self, t: float, rssi: float, weight: int = 1) -> None:
        self.samples.append((t, rssi, weight))
        while self.samples and t - self.samples[0][0] > self.seconds:
            self.samples.popleft()
        if t - self._last_hist >= 1.0:
            m = self.mean(t)
            if m is not None:
                self.history.append((round(t, 2), round(m, 1)))
            self._last_hist = t

    def mean(self, now: float, seconds: Optional[float] = None) -> Optional[float]:
        s = seconds or self.seconds
        tot = w = 0.0
        for t, r, k in self.samples:
            if now - t <= s:
                tot += r * k
                w += k
        return tot / w if w else None

    def std(self, now: float) -> Optional[float]:
        vals = [r for t, r, _ in self.samples if now - t <= self.seconds]
        if len(vals) < 2:
            return None
        m = sum(vals) / len(vals)
        return math.sqrt(sum((v - m) ** 2 for v in vals) / (len(vals) - 1))

    def last_t(self) -> float:
        return self.samples[-1][0] if self.samples else 0.0


# --------------------------------------------------------------------------- AP state
@dataclass
class SensorView:
    rssi: RssiWindow = field(default_factory=RssiWindow)
    tsf: TSFTracker = field(default_factory=TSFTracker)
    seq: SeqTracker = field(default_factory=SeqTracker)
    skew: dict = field(default_factory=dict)                     # track id -> SkewEstimator
    beacons: deque = field(default_factory=lambda: deque(maxlen=2000))   # (t, count) for rate
    channels: Counter = field(default_factory=Counter)
    fixed_channel: bool = False
    first: float = 0.0
    last: float = 0.0
    n: int = 0

    def rate(self, now: float, window: float = 6.0) -> Optional[float]:
        """Beacons per second of on-channel listening time (ESP32 summaries carry their duty cycle)."""
        if not self.fixed_channel or not self.beacons or now - self.first < window:
            return None
        tot = sum(c for t, c, _ in self.beacons if now - t <= window)
        listen = sum(d for t, _, d in self.beacons if now - t <= window)
        return tot / listen if listen > 0 else None


class APState:
    def __init__(self, bssid: str, ssid: str):
        self.bssid = bssid
        self.ssid = ssid
        self.first_seen = 0.0
        self.last_seen = 0.0
        self.beacons = 0
        self.sensors: dict[str, SensorView] = {}
        self.attr: dict[str, Counter] = {k: Counter() for k in
                                         ("security", "ie_sig", "rsn_hash", "beacon_interval", "channel", "rates", "vendor", "country", "phy")}
        self.sec_detail: Optional[dict] = None
        self.latest: dict = {}
        self.raw: deque = deque(maxlen=300)
        self.deauth: deque = deque(maxlen=500)
        self.mode = "live"
        self.ch_recent: deque = deque(maxlen=4000)      # (t, announced channel, beacons) for CHANNEL_SPLIT

    # ------------------------------------------------------------------ ingest
    def add(self, ob: Observation) -> None:
        if ob.kind in ("deauth", "disassoc"):
            self.deauth.append((ob.t, ob.kind, ob.sensor, ob.reason, ob.dst))
            if ob.raw is not None:
                self.raw.append((ob.t, ob.raw))
            return
        self.mode = ob.mode
        if not self.first_seen:
            self.first_seen = ob.t
        self.last_seen = max(self.last_seen, ob.t)
        self.beacons += ob.count
        sv = self.sensors.get(ob.sensor)
        if sv is None:
            sv = self.sensors[ob.sensor] = SensorView(first=ob.t)
            sv.fixed_channel = ob.duty is not None
        sv.last = ob.t
        sv.n += ob.count
        if ob.duty is None:
            sv.fixed_channel = False
        sv.beacons.append((ob.t, ob.count, ob.duty if ob.duty is not None else 1.0))
        if ob.channel:
            sv.channels[ob.channel] += ob.count
            self.ch_recent.append((ob.t, ob.channel, ob.count))
        if ob.rssi is not None:
            sv.rssi.add(ob.t, float(ob.rssi), ob.count)
        if ob.tsf is not None:
            # ESP32 summaries carry esp_timer (continuous); the AWUS1900's radiotap TSFT may reset on a
            # channel change, so its tracks use the kernel capture time instead.
            tr = sv.tsf.add(ob.t, ob.tsf, float(ob.clock_us) if (ob.duty is not None and ob.clock_us is not None) else None)
            if ob.clock_us is not None:
                est = sv.skew.get(tr.tid)
                if est is None:
                    est = sv.skew[tr.tid] = SkewEstimator()
                est.add(ob.t, ob.clock_us, ob.tsf)
        if ob.seq is not None and ob.beacon_interval:
            sv.seq.add(ob.t, ob.seq, ob.beacon_interval * TU_S)
        w = ob.count
        if ob.security:
            self.attr["security"][ob.security] += w
        if ob.ie_sig:
            self.attr["ie_sig"][ob.ie_sig] += w
        if ob.rsn_hash:
            self.attr["rsn_hash"][ob.rsn_hash] += w
        if ob.beacon_interval:
            self.attr["beacon_interval"][ob.beacon_interval] += w
        if ob.channel:
            self.attr["channel"][ob.channel] += w
        if ob.rates:
            self.attr["rates"][",".join(f"{r:g}" for r in sorted(set(ob.rates)))] += w
        if ob.vendor:
            self.attr["vendor"]["+".join(sorted(set(ob.vendor)))] += w
        if ob.country:
            self.attr["country"][ob.country] += w
        if ob.ht is not None:
            self.attr["phy"][("HT " if ob.ht else "") + ("VHT " if ob.vht else "") + ("HE" if ob.he else "") or "legacy"] += w
        if ob.sec_detail:
            self.sec_detail = ob.sec_detail
        self.latest = {"channel": ob.channel or self.latest.get("channel"), "security": ob.security or self.latest.get("security"),
                       "t": ob.t, "sensor": ob.sensor}
        if ob.raw is not None:
            self.raw.append((ob.t, ob.raw))

    # ------------------------------------------------------------------ queries
    def live_channels(self, now: float, window: float = 10.0, fresh: float = 4.0, min_beacons: int = 3) -> dict[int, int]:
        """Channels this BSSID is announcing *at the same time*: each with at least `min_beacons` beacons in
        the last `window` s and one in the last `fresh` s.  A legitimate channel change leaves the old
        channel stale within `fresh` seconds, so only two simultaneous transmitters stay above both limits."""
        cnt: dict[int, int] = {}
        last: dict[int, float] = {}
        for t, ch, n in reversed(self.ch_recent):
            if now - t > window:
                break
            cnt[ch] = cnt.get(ch, 0) + n
            last[ch] = max(last.get(ch, 0.0), t)
        return {ch: n for ch, n in cnt.items() if n >= min_beacons and now - last[ch] <= fresh}

    def dominant(self, key: str):
        c = self.attr[key]
        return c.most_common(1)[0][0] if c else None

    def variants(self, key: str) -> list:
        return [k for k, _ in self.attr[key].most_common()]

    def identity(self) -> dict:
        return {"security": self.dominant("security"), "ie_sig": self.dominant("ie_sig"), "rsn_hash": self.dominant("rsn_hash"),
                "beacon_interval": self.dominant("beacon_interval"), "channels": sorted(self.attr["channel"]),
                "rates": self.dominant("rates"), "vendor": self.dominant("vendor") or "", "country": self.dominant("country"),
                "phy": self.dominant("phy"), "sec_detail": self.sec_detail}

    def rssi_vector(self, now: float, max_age: float = 15.0) -> dict[str, float]:
        out = {}
        for sid, sv in self.sensors.items():
            if now - sv.last <= max_age:
                m = sv.rssi.mean(now)
                if m is not None:
                    out[sid] = m
        return out

    def best_rssi(self, now: float) -> Optional[float]:
        v = self.rssi_vector(now)
        return max(v.values()) if v else None

    def skews(self) -> dict:
        out = {}
        for sid, sv in self.sensors.items():
            for tid, est in sv.skew.items():
                e = est.estimate()
                if e:
                    out.setdefault(sid, {})[tid] = e
        return out

    def recent_deauth(self, now: float, window: float = 10.0) -> int:
        return sum(1 for t, *_ in self.deauth if now - t <= window)

    def public(self, now: float) -> dict:
        return {
            "bssid": self.bssid, "ssid": self.ssid, "first_seen": self.first_seen, "last_seen": self.last_seen,
            "age_s": round(now - self.last_seen, 1), "beacons": self.beacons, "identity": self.identity(),
            "rssi": {k: round(v, 1) for k, v in self.rssi_vector(now).items()}, "best_rssi": self.best_rssi(now),
            "channel": self.latest.get("channel"), "mode": self.mode,
            "sensors": {sid: {"n": sv.n, "last_s": round(now - sv.last, 1), "channels": dict(sv.channels),
                              "rate_per_s": (round(sv.rate(now), 2) if sv.rate(now) is not None else None),
                              "tracks": [tr.public(now) for tr in sv.tsf.tracks],
                              "seq_counters": sv.seq.concurrent(now)}
                        for sid, sv in self.sensors.items()},
            "skew": self.skews(),
        }

    def rssi_history(self) -> dict:
        return {sid: list(sv.rssi.history) for sid, sv in self.sensors.items()}
