"""Edge ML: per-AP RF-signature model, trained on the UNO Q during LEARN.

Why a model at all: every configuration field of a beacon (SSID, BSSID, security, element layout)
can be copied by an attacker, but the attacker cannot be at the trusted AP's physical location.
With three receivers (AWUS1900 on the UNO Q, two ESP32-S3 nodes at different places) every AP has
an RSSI *vector*.  For each approved AP the model learns the distribution of that vector
(multivariate Gaussian, shrinkage covariance with a variance floor for fading), unsupervised, from the
trusted baseline only — no attack examples are needed.  At run time a new or known BSSID is scored by
its Mahalanobis distance to every approved AP; the chi-square tail probability gives a p-value with a
clear meaning ("how unusual is this signal pattern for a trusted AP"), instead of an arbitrary score.

Limits (stated in the UI): RSSI is affected by people and objects; an attacker placed right next to a
trusted AP is not separable by RSSI alone.  It is one evidence class among several, never a verdict.
"""
from __future__ import annotations

import math
import time
from typing import Optional

import numpy as np

VAR_FLOOR = 9.0          # dB^2 (sigma 3 dB): small-scale fading and people moving in the room
SHRINK = 0.3             # shrinkage of the sample covariance towards its diagonal


def _gammaincc(a: float, x: float) -> float:
    """Regularised upper incomplete gamma Q(a, x) (Numerical Recipes gser/gcf)."""
    if x <= 0:
        return 1.0
    gln = math.lgamma(a)
    if x < a + 1:
        ap, s, d = a, 1.0 / a, 1.0 / a
        for _ in range(500):
            ap += 1
            d *= x / ap
            s += d
            if abs(d) < abs(s) * 1e-12:
                break
        return max(0.0, 1.0 - s * math.exp(-x + a * math.log(x) - gln))
    b = x + 1 - a
    c = 1e300
    d = 1 / b
    h = d
    for i in range(1, 500):
        an = -i * (i - a)
        b += 2
        d = an * d + b
        d = 1e-300 if abs(d) < 1e-300 else d
        c = b + an / c
        c = 1e-300 if abs(c) < 1e-300 else c
        d = 1 / d
        de = d * c
        h *= de
        if abs(de - 1) < 1e-12:
            break
    return math.exp(-x + a * math.log(x) - gln) * h


def chi2_sf(x: float, k: int) -> float:
    return _gammaincc(k / 2.0, x / 2.0)


class APProfile:
    def __init__(self, bssid: str, sensors: list[str], mean: np.ndarray, cov: np.ndarray, n: int):
        self.bssid, self.sensors, self.mean, self.cov, self.n = bssid, sensors, mean, cov, n

    def to_json(self) -> dict:
        return {"bssid": self.bssid, "sensors": self.sensors, "mean": self.mean.round(2).tolist(),
                "cov": self.cov.round(3).tolist(), "n": self.n}

    @classmethod
    def from_json(cls, d: dict) -> "APProfile":
        return cls(d["bssid"], d["sensors"], np.array(d["mean"], float), np.array(d["cov"], float), d["n"])


def fit_profile(bssid: str, vectors: list[dict[str, float]], min_n: int = 5) -> Optional[APProfile]:
    """vectors: list of {sensor_id: rssi} samples (1 Hz window means) collected during LEARN."""
    sensors = sorted({s for v in vectors for s in v})
    rows = [[v[s] for s in sensors] for v in vectors if all(s in v for s in sensors)]
    if len(rows) < min_n or not sensors:
        # fall back to the sensors that were present in most samples
        counts = {s: sum(1 for v in vectors if s in v) for s in sensors}
        sensors = [s for s in sensors if counts[s] >= max(min_n, len(vectors) // 2)]
        rows = [[v[s] for s in sensors] for v in vectors if all(s in v for s in sensors)]
        if len(rows) < min_n or not sensors:
            return None
    X = np.array(rows, float)
    mu = X.mean(axis=0)
    S = np.cov(X, rowvar=False) if len(rows) > 1 else np.zeros((len(sensors), len(sensors)))
    S = np.atleast_2d(S)
    D = np.diag(np.diag(S))
    S = (1 - SHRINK) * S + SHRINK * D
    S = S + np.eye(len(sensors)) * VAR_FLOOR
    return APProfile(bssid, sensors, mu, S, len(rows))


def score(profile: APProfile, vec: dict[str, float]) -> Optional[dict]:
    idx = [i for i, s in enumerate(profile.sensors) if s in vec]
    if not idx:
        return None
    x = np.array([vec[profile.sensors[i]] for i in idx], float)
    mu = profile.mean[idx]
    S = profile.cov[np.ix_(idx, idx)]
    diff = x - mu
    d2 = float(diff @ np.linalg.solve(S, diff))
    return {"bssid": profile.bssid, "d2": d2, "d": math.sqrt(max(0.0, d2)), "dof": len(idx),
            "p": chi2_sf(d2, len(idx)), "sensors": [profile.sensors[i] for i in idx],
            "delta_db": {profile.sensors[i]: round(float(diff[k]), 1) for k, i in enumerate(idx)}}


class RFSignatureModel:
    def __init__(self):
        self.profiles: dict[str, APProfile] = {}
        self.last_inference_us: Optional[float] = None
        self.inferences = 0

    def to_json(self) -> dict:
        return {b: p.to_json() for b, p in self.profiles.items()}

    def load(self, d: dict) -> None:
        self.profiles = {b: APProfile.from_json(p) for b, p in (d or {}).items()}

    def fit(self, bssid: str, vectors: list[dict[str, float]]) -> Optional[APProfile]:
        p = fit_profile(bssid, vectors)
        if p:
            self.profiles[bssid] = p
        return p

    def best_match(self, vec: dict[str, float], among: Optional[list[str]] = None, min_dims: int = 2) -> Optional[dict]:
        """Closest approved AP to this RSSI vector (largest p-value)."""
        t0 = time.perf_counter()
        best = None
        for b, p in self.profiles.items():
            if among is not None and b not in among:
                continue
            s = score(p, vec)
            if s is None or s["dof"] < min_dims:
                continue
            if best is None or s["p"] > best["p"]:
                best = s
        self.last_inference_us = (time.perf_counter() - t0) * 1e6
        self.inferences += 1
        return best

    def self_score(self, bssid: str, vec: dict[str, float], min_dims: int = 2) -> Optional[dict]:
        p = self.profiles.get(bssid)
        if not p:
            return None
        s = score(p, vec)
        if s is None or s["dof"] < min_dims:
            return None
        return s

    def status(self) -> dict:
        return {"kind": "per-AP multivariate Gaussian RF signature (shrinkage covariance, chi-square test)",
                "profiles": len(self.profiles), "last_inference_us": (round(self.last_inference_us, 1)
                                                                      if self.last_inference_us is not None else None),
                "inferences": self.inferences, "runs_on": "QRB2210 CPU (NumPy); the Adreno GPU is not used: inference takes microseconds"}
