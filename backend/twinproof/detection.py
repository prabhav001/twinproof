"""Baseline, evidence rules and verdicts.

A verdict is never a single rule firing.  Each rule produces an Evidence item in one of four
independent classes:

    identity       who the AP claims to be (BSSID, OUI)
    configuration  what it advertises (security, RSN, element layout, rates, interval, channel)
    physical       what its radio does (TSF tracks, sequence counters, beacon rate, clock skew,
                   RF-signature position, deauthentication floods)
    active         what the canary proved by talking to it (certificate, handshake)

    NORMAL              no evidence of medium severity or above
    SUSPICIOUS          at least one medium+ item
    CONFIRMED_EVIL_TWIN either a passive anomaly AND a failed cryptographic verification
                        (certificate not issued by the lab CA / pinned hash mismatch / PSK handshake
                        failure), or two concurrent TSF clocks on one BSSID persisting for
                        `clone_confirm_s` (physically one AP cannot run two clocks)
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

from .dot11 import SECURITY_RANK, is_locally_administered, oui_of
from .fingerprint import TU_S, APState
from .ml import RFSignatureModel
from .models import Evidence, SEVERITY_ORDER

ENTERPRISE = {"WPA-ENT", "WPA2-ENT", "WPA3-ENT"}
NOISY_PHYSICAL = {"RF_LOCATION", "SKEW_MISMATCH", "BEACON_RATE", "CLONE_SEQ"}


@dataclass
class DetectionConfig:
    min_beacons_unknown: int = 3
    rf_p_threshold: float = 1e-3
    rf_min_dims: int = 2
    beacon_rate_factor: float = 1.6
    clone_confirm_s: float = 15.0
    deauth_threshold: int = 15
    skew_min_ppm: float = 2.0
    skew_sigma: float = 4.0


@dataclass
class ProtectedNetwork:
    ssid: str
    expected_security: str
    expected_channels: list[int] = field(default_factory=list)
    approved: dict[str, dict] = field(default_factory=dict)
    verify: dict = field(default_factory=dict)

    def approved_oui(self) -> set[str]:
        return {oui_of(b) for b in self.approved}

    def fleet(self, key: str) -> set:
        return {a.get(key) for a in self.approved.values() if a.get(key) is not None}

    def to_json(self) -> dict:
        return {"ssid": self.ssid, "expected_security": self.expected_security, "expected_channels": self.expected_channels,
                "approved": self.approved, "verify": {k: v for k, v in self.verify.items() if k not in ("password", "psk")}}


@dataclass
class Assessment:
    bssid: str
    ssid: str
    verdict: str
    classification: str
    evidence: list[Evidence]
    strength: str
    classes: list[str]
    approved: bool

    def public(self) -> dict:
        return {"bssid": self.bssid, "ssid": self.ssid, "verdict": self.verdict, "classification": self.classification,
                "strength": self.strength, "classes": self.classes, "approved": self.approved,
                "evidence": [e.public() for e in self.evidence]}


def _diff_fields(exp: dict, obs: dict) -> list[dict]:
    out = []
    labels = {"beacon_interval": "Beacon interval (TU)", "rates": "Supported rates (Mb/s)", "vendor": "Vendor elements",
              "phy": "PHY capabilities", "country": "Country element", "rsn_hash": "RSN element hash", "ie_sig": "Element-layout hash"}
    for k, lab in labels.items():
        e, o = exp.get(k), obs.get(k)
        if e is not None and o is not None and e != o:
            out.append({"field": lab, "expected": e, "observed": o})
    return out


class Detector:
    def __init__(self, cfg: Optional[DetectionConfig] = None):
        self.cfg = cfg or DetectionConfig()
        self._first: dict[tuple[str, str], float] = {}

    def _ev(self, bssid: str, **kw) -> Evidence:
        key = (bssid, kw["code"])
        if key not in self._first:
            self._first[key] = time.time()
        return Evidence(first_seen=self._first[key], **kw)

    def forget(self, bssid: str) -> None:
        for k in [k for k in self._first if k[0] == bssid]:
            del self._first[k]

    # ------------------------------------------------------------------ evaluation
    def evaluate(self, ap: APState, net: ProtectedNetwork, model: RFSignatureModel, now: float,
                 verification: Optional[dict] = None) -> Assessment:
        c = self.cfg
        ev: list[Evidence] = []
        b = ap.bssid
        approved = b in net.approved
        ident = ap.identity()
        ref = net.approved.get(b)
        if not approved and ap.beacons < c.min_beacons_unknown:
            return Assessment(bssid=b, ssid=net.ssid, verdict="NORMAL", classification="observing", evidence=[],
                              strength="collecting beacons", classes=[], approved=False)

        # ---------------- identity
        if not approved and net.approved and ap.beacons >= c.min_beacons_unknown:
            ev.append(self._ev(b, code="UNKNOWN_BSSID", title="Unregistered BSSID broadcasting a protected SSID",
                               detail=f"'{net.ssid}' is advertised by {b}, which is not one of the "
                                      f"{len(net.approved)} approved BSSIDs. A shared network name alone is not an attack "
                                      f"(many legitimate APs share one SSID), so this needs corroboration.",
                               severity="medium", category="identity", expected=sorted(net.approved), observed=b))
            if is_locally_administered(b):
                ev.append(self._ev(b, code="LAA_BSSID", title="Locally administered (software-set) MAC address",
                                   detail="The BSSID has the locally-administered bit set, typical of a MAC chosen in software.",
                                   severity="low", category="identity", observed=b))
            elif net.approved and oui_of(b) not in net.approved_oui():
                ev.append(self._ev(b, code="OUI_UNFAMILIAR", title="Vendor prefix not used by the approved APs",
                                   detail=f"OUI {oui_of(b)} differs from the approved fleet ({', '.join(sorted(net.approved_oui()))}).",
                                   severity="low", category="identity", expected=sorted(net.approved_oui()), observed=oui_of(b)))

        # ---------------- configuration
        exp_sec = (ref or {}).get("security") or net.expected_security
        sec = ident["security"]
        if sec and exp_sec and sec != exp_sec:
            r_obs, r_exp = SECURITY_RANK.get(sec, 0), SECURITY_RANK.get(exp_sec, 0)
            model_change = (sec in ENTERPRISE) != (exp_sec in ENTERPRISE)
            if r_obs < r_exp:
                ev.append(self._ev(b, code="SECURITY_DOWNGRADE", title=f"Security downgrade: {exp_sec} → {sec}",
                                   detail=(f"The trusted network is {exp_sec}; this AP advertises {sec}. "
                                           + ("An open network cannot prove its identity and lets an attacker see all traffic. "
                                              if sec == "OPEN" else "")
                                           + ("Enterprise and personal authentication are different trust models. " if model_change else "")),
                                   severity="high", category="configuration", expected=exp_sec, observed=sec))
            else:
                ev.append(self._ev(b, code="SECURITY_MISMATCH", title=f"Security configuration differs: {exp_sec} → {sec}",
                                   detail=f"Expected {exp_sec}, observed {sec}.", severity="high" if model_change else "medium",
                                   category="configuration", expected=exp_sec, observed=sec))
        elif sec and len(ap.variants("security")) > 1 and approved:
            share = ap.attr["security"]
            tot = sum(share.values())
            if min(share.values()) / tot > 0.15:
                ev.append(self._ev(b, code="CONFIG_VARIANTS", title="Two security configurations under one BSSID",
                                   detail=f"Beacons for {b} alternate between {', '.join(share)}: more than one transmitter.",
                                   severity="high", category="configuration", observed=dict(share)))

        # element layout / rates / interval relative to the approved AP (or to the fleet for an unknown BSSID)
        obs_fp = {"beacon_interval": ident["beacon_interval"], "rates": ident["rates"], "vendor": ident["vendor"],
                  "phy": ident["phy"], "country": ident["country"], "rsn_hash": ident["rsn_hash"], "ie_sig": ident["ie_sig"]}
        if ref:
            diffs = _diff_fields(ref, obs_fp)
        elif net.approved and ident["ie_sig"] not in net.fleet("ie_sig"):
            exemplar = next(iter(net.approved.values()))
            diffs = _diff_fields(exemplar, obs_fp)
        else:
            diffs = []
        rsn_diff = [d for d in diffs if d["field"] == "RSN element hash"]
        non_rsn = [d for d in diffs if d["field"] != "RSN element hash"]
        has_sec = any(e.code in ("SECURITY_DOWNGRADE", "SECURITY_MISMATCH") for e in ev)
        if rsn_diff and not has_sec:
            ev.append(self._ev(b, code="RSN_MISMATCH", title="RSN parameters differ from the trusted AP",
                               detail="Same security class, but ciphers/AKM/management-frame-protection flags differ.",
                               severity="medium", category="configuration", expected=rsn_diff[0]["expected"],
                               observed=ident["sec_detail"]))
        if non_rsn:
            shown = [d for d in non_rsn if d["field"] != "Element-layout hash"] or non_rsn
            ev.append(self._ev(b, code="FINGERPRINT_DEVIATION", title="Beacon fingerprint deviates from the baseline",
                               detail="The information elements differ from those of the trusted AP: " +
                                      "; ".join(f"{d['field']}: expected {d['expected']}, observed {d['observed']}" for d in shown[:4]),
                               severity="medium", category="configuration", data={"diffs": diffs}))
        allowed_ch = set((ref or {}).get("channels") or []) | set(net.expected_channels)
        chans = set(ident["channels"])
        if allowed_ch and chans and not chans <= allowed_ch:
            ev.append(self._ev(b, code="UNEXPECTED_CHANNEL", title="Operating on an unexpected channel",
                               detail=f"Seen on channel(s) {sorted(chans)}; the protected network uses {sorted(allowed_ch)}.",
                               severity="low", category="configuration", expected=sorted(allowed_ch), observed=sorted(chans)))

        # ---------------- physical
        if approved:
            live_ch = ap.live_channels(now)
            if len(live_ch) >= 2:
                ev.append(self._ev(b, code="CHANNEL_SPLIT", title="One BSSID on two channels at once",
                                   detail=(f"{b} is announcing channels {', '.join(str(c) for c in sorted(live_ch))} at the same time "
                                           f"({', '.join(f'ch {c}: {n} beacons' for c, n in sorted(live_ch.items()))} in 10 s). "
                                           f"One radio is on one channel: a second transmitter is using this BSSID."),
                                   severity="high", category="physical", observed=live_ch))
        clone_tracks = []
        for sid, sv in ap.sensors.items():
            conc = sv.tsf.concurrent(now)
            if len(conc) >= 2:
                clone_tracks.append((sid, conc))
        if clone_tracks:
            sid, conc = clone_tracks[0]
            gap = abs(conc[0].last_tsf - conc[1].last_tsf) / 1e6
            ev.append(self._ev(b, code="CLONE_TSF", title="Two independent clocks behind one BSSID",
                               detail=(f"Beacons for {b} carry two interleaved TSF timelines ({len(conc)} tracks, "
                                       f"{gap:,.1f} s apart, seen by {', '.join(s for s, _ in clone_tracks)}). One radio has one clock: "
                                       f"a second transmitter is using this BSSID."),
                               severity="critical", category="physical", sensors=[s for s, _ in clone_tracks],
                               observed=[t.public(now) for t in conc]))
        for sid, sv in ap.sensors.items():
            n = sv.seq.concurrent(now)
            if n >= 2 and not clone_tracks:
                ev.append(self._ev(b, code="CLONE_SEQ", title="Two sequence-number counters for one BSSID",
                                   detail=f"{sid} sees {n} independent 802.11 sequence counters for {b}.",
                                   severity="high", category="physical", sensors=[sid], observed=n))
                break
        bi = ident["beacon_interval"]
        if bi:
            expected_rate = 1.0 / (bi * TU_S)
            for sid, sv in ap.sensors.items():
                if not sv.fixed_channel:
                    continue
                r = sv.rate(now)
                if r is not None and r > c.beacon_rate_factor * expected_rate:
                    ev.append(self._ev(b, code="BEACON_RATE", title="Beacon rate higher than one AP can produce",
                                       detail=f"{sid} receives {r:.1f} beacons/s; interval {bi} TU allows {expected_rate:.1f}/s.",
                                       severity="medium", category="physical", sensors=[sid],
                                       expected=round(expected_rate, 2), observed=round(r, 2)))
                    break
        # clock skew
        skews = ap.skews()
        if ref and ref.get("skew"):
            for sid, by_track in skews.items():
                base = ref["skew"].get(sid)
                if not base:
                    continue
                for tid, est in by_track.items():
                    tol = max(c.skew_min_ppm, c.skew_sigma * (est["se_ppm"] ** 2 + base.get("se_ppm", 0.3) ** 2) ** 0.5)
                    if abs(est["ppm"] - base["ppm"]) > tol:
                        ev.append(self._ev(b, code="SKEW_MISMATCH", title="Clock-skew fingerprint does not match",
                                           detail=(f"TSF clock skew {est['ppm']:+.2f} ppm (±{est['se_ppm']:.2f}) at {sid}; the trusted AP "
                                                   f"measured {base['ppm']:+.2f} ppm. Crystal error is a hardware property that "
                                                   f"cloning a BSSID does not copy."),
                                           severity="high", category="physical", sensors=[sid],
                                           expected=round(base["ppm"], 2), observed=round(est["ppm"], 2)))
                        break
        # RF signature (ML)
        vec = ap.rssi_vector(now)
        if len(vec) >= c.rf_min_dims and model.profiles:
            if approved and b in model.profiles:
                s = model.self_score(b, vec, c.rf_min_dims)
                if s and s["p"] < c.rf_p_threshold:
                    ev.append(self._ev(b, code="RF_LOCATION", title="Trusted BSSID heard from an unexpected place",
                                       detail=(f"Signal pattern across {', '.join(s['sensors'])} deviates from this AP's learned "
                                               f"RF signature (Mahalanobis d = {s['d']:.1f}, p = {s['p']:.1e})."),
                                       severity="medium", category="physical", sensors=s["sensors"],
                                       data={"score": s}))
            elif not approved:
                s = model.best_match(vec, list(net.approved), c.rf_min_dims)
                if s and s["p"] < c.rf_p_threshold:
                    ev.append(self._ev(b, code="RF_LOCATION", title="Transmitting from a location no trusted AP occupies",
                                       detail=(f"RSSI vector {', '.join(f'{k} {v:.0f} dBm' for k, v in vec.items())} does not match any approved "
                                               f"AP's RF signature (closest {s['bssid']}: d = {s['d']:.1f}, p = {s['p']:.1e})."),
                                       severity="medium", category="physical", sensors=s["sensors"], data={"score": s, "vector": vec}))
        n_de = ap.recent_deauth(now)
        if n_de >= c.deauth_threshold:
            ev.append(self._ev(b, code="DEAUTH_FLOOD", title="Deauthentication flood naming this BSSID",
                               detail=f"{n_de} deauthentication/disassociation frames in 10 s. Forged deauths push clients "
                                      f"off the real AP towards a twin; 802.11w (PMF) blocks them.",
                               severity="medium", category="physical", observed=n_de))

        # ---------------- active verification
        v = verification or {}
        active_confirm = False
        canary_pass = False
        if v.get("status") == "done":
            res = v.get("result")
            if res in ("cert_mismatch", "ca_untrusted"):
                active_confirm = True
                ev.append(self._ev(b, code="CANARY_CERT", title="Canary: RADIUS certificate is not ours",
                                   detail=v.get("summary", ""), severity="critical", category="active",
                                   expected=v.get("expected"), observed=v.get("observed"), data={"verification": v}))
            elif res == "psk_handshake_failed":
                active_confirm = True
                ev.append(self._ev(b, code="CANARY_PSK", title="Canary: 4-way handshake failed with the network key",
                                   detail=v.get("summary", ""), severity="high", category="active", data={"verification": v}))
            elif res in ("cert_pinned_ok", "psk_handshake_ok"):
                canary_pass = True
                ev.append(self._ev(b, code="CANARY_PASS", title="Canary: AP proved knowledge of our credentials",
                                   detail=v.get("summary", ""), severity="info", category="active", data={"verification": v}))
            elif res == "not_applicable":
                ev.append(self._ev(b, code="CANARY_NA", title="Canary: no cryptographic identity to verify",
                                   detail=v.get("summary", ""), severity="info", category="active", data={"verification": v}))
            elif res:
                ev.append(self._ev(b, code="CANARY_INCONCLUSIVE", title="Canary: inconclusive",
                                   detail=v.get("summary", ""), severity="info", category="active", data={"verification": v}))

        # ---------------- corroboration for trusted APs
        # Signal strength, clock-skew estimates, beacon counts and sequence counters move with real radio
        # conditions (people walking past the bench, a sensor hopping channels).  On an approved BSSID one
        # of these alone is shown as a low-severity watch item; it raises an alert only together with a
        # second, independent finding.  Identity/configuration changes and two clocks still alert at once.
        if approved:
            noisy = [e for e in ev if e.code in NOISY_PHYSICAL and SEVERITY_ORDER[e.severity] >= 2]
            firm = [e for e in ev if e.category != "active" and e.code not in NOISY_PHYSICAL and SEVERITY_ORDER[e.severity] >= 2]
            if noisy and not firm and len({e.code for e in noisy}) < 2:
                for e in noisy:
                    e.severity = "low"
                    if "needs a second" not in e.detail:
                        e.detail += " Shown for context: on a trusted AP this needs a second, independent finding before it raises an alert."

        # ---------------- verdict
        passive = [e for e in ev if e.category != "active" and SEVERITY_ORDER[e.severity] >= 2]
        clone = next((e for e in ev if e.code == "CLONE_TSF"), None)
        clone_confirm = clone is not None and now - clone.first_seen >= c.clone_confirm_s
        if (active_confirm and passive) or clone_confirm:
            verdict = "CONFIRMED_EVIL_TWIN"
        elif passive:
            verdict = "SUSPICIOUS"
        else:
            verdict = "NORMAL"
        if verdict == "CONFIRMED_EVIL_TWIN":
            classification = "cloned_bssid" if clone_confirm and not active_confirm else "evil_twin"
        elif verdict == "SUSPICIOUS":
            classification = ("rogue_ap" if canary_pass and not approved else
                              "anomalous_trusted" if approved else "suspected_twin")
        else:
            classification = "trusted" if approved else "observing"
        classes = sorted({e.category for e in ev if SEVERITY_ORDER[e.severity] >= 2})
        if verdict == "CONFIRMED_EVIL_TWIN":
            strength = "Confirmed by cryptographic proof" if active_confirm else "Confirmed by physical proof (two clocks on one BSSID)"
        elif verdict == "SUSPICIOUS":
            hi = any(SEVERITY_ORDER[e.severity] >= 3 for e in passive)
            level = ("High" if len(classes) >= 3 or (hi and len(classes) >= 2) else "Medium" if len(classes) >= 2 or hi else "Low")
            strength = f"{level} suspicion from {len(classes)} independent evidence class{'es' if len(classes) != 1 else ''}"
        else:
            strength = "No anomalies"
        ev.sort(key=lambda e: (-SEVERITY_ORDER[e.severity], e.first_seen))
        return Assessment(bssid=b, ssid=net.ssid, verdict=verdict, classification=classification, evidence=ev,
                          strength=strength, classes=classes, approved=approved)
