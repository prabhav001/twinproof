"""TwinProof tests.  Run on the UNO Q or a laptop:   python3 -m pytest backend/tests -v

Hardware is never touched: frames are built byte-exact by dot11.build_*, the MCU link is tested with
its own codec, and the end-to-end test uses the simulated RF environment (labelled as such).
"""
import io
import os
import sys
import tempfile
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from twinproof import dot11, pcap  # noqa: E402
from twinproof.detection import DetectionConfig, Detector, ProtectedNetwork  # noqa: E402
from twinproof.fingerprint import APState, SkewEstimator, TSFTracker  # noqa: E402
from twinproof.mcu import mp_pack, mp_unpack  # noqa: E402
from twinproof.ml import RFSignatureModel, chi2_sf  # noqa: E402
from twinproof.models import Observation  # noqa: E402
from twinproof.sensors import summary_to_observation  # noqa: E402
from twinproof.verification import decide_enterprise, new_record  # noqa: E402

B1, B2 = "b8:27:eb:11:22:33", "00:c0:ca:44:55:66"


# ------------------------------------------------------------------ parser
def test_beacon_roundtrip_with_radiotap():
    body = dot11.build_beacon(B1, "TwinProof-Lab", 6, 123456789, 77)
    f = dot11.parse_radiotap_frame(dot11.build_radiotap(-48, 2437, 99999) + body)
    assert (f.kind, f.bssid, f.ssid, f.channel, f.rssi, f.rx_tsft, f.tsf, f.seq) == \
        ("beacon", B1, "TwinProof-Lab", 6, -48, 99999, 123456789, 77)
    assert f.security == "WPA2-ENT" and f.rsn.akms == ["802.1X"]
    assert f.beacon_interval == 100 and "WMM" in f.vendor


def test_fcs_is_stripped_and_bad_fcs_dropped():
    body = dot11.build_beacon(B1, "X", 1, 1, 1)
    rt = bytearray(dot11.build_radiotap(-50, 2412))
    i = rt.index(b"\x00", 8)                         # flags byte follows the 8-byte header
    rt[i] = dot11.RT_FLAG_FCS
    assert dot11.parse_radiotap_frame(bytes(rt) + body + b"\xde\xad\xbe\xef").ssid == "X"
    rt[i] = dot11.RT_FLAG_FCS | dot11.RT_FLAG_BADFCS
    assert dot11.parse_radiotap_frame(bytes(rt) + body + b"\0" * 4) is None


@pytest.mark.parametrize("sec", ["OPEN", "WPA2-PSK", "WPA2-ENT", "WPA3-SAE"])
def test_security_classes(sec):
    assert dot11.parse_80211(dot11.build_beacon(B1, "S", 1, 0, 0, security=sec)).security == sec


def test_ie_signature_changes_with_vendor_elements_but_not_with_tsf():
    a = dot11.parse_80211(dot11.build_beacon(B1, "S", 1, 10, 1))
    b = dot11.parse_80211(dot11.build_beacon(B1, "S", 1, 99999, 2))
    c = dot11.parse_80211(dot11.build_beacon(B1, "S", 1, 10, 1, vendor=[(b"\x00\x50\xf2", 2), (b"\x00\x10\x18", 2)]))
    assert a.ie_sig == b.ie_sig != c.ie_sig


def test_deauth_and_other_frames():
    f = dot11.parse_80211(dot11.build_deauth(B1, reason=7))
    assert f.kind == "deauth" and f.bssid == B1 and f.reason == 7
    data_frame = b"\x08\x01" + b"\0" * 30
    assert dot11.parse_80211(data_frame) is None


def test_pcap_roundtrip():
    pkt = dot11.build_radiotap(-40, 2412) + dot11.build_beacon(B1, "S", 1, 5, 5)
    buf = io.BytesIO()
    w = pcap.PcapWriter(buf)
    w.write(1.5, pkt)
    buf.seek(0)
    ts, data = next(pcap.read_pcap(buf))
    assert abs(ts - 1.5) < 1e-6 and data == pkt


# ------------------------------------------------------------------ MCU codec
@pytest.mark.parametrize("v", [None, True, False, 0, 127, -5, 300, 70000, -40000, 2 ** 40, 1.25, "", "tp_state", "x" * 40,
                               [0, 1, "tp_hb", [3]], {"a": [1, 2]}])
def test_msgpack_roundtrip(v):
    out, n = mp_unpack(mp_pack(v))
    assert out == v and n == len(mp_pack(v))


# ------------------------------------------------------------------ physics
def test_tsf_tracks_split_two_transmitters():
    tr = TSFTracker()
    t0 = 1000.0
    for k in range(40):
        t = t0 + k * 0.1024
        tr.add(t, int((t - 0) * 1e6) + 86_400_000_000)          # AP up one day
        tr.add(t + 0.03, int((t + 0.03) * 1e6) + 2_400_000_000)   # clone up 40 min
    assert len(tr.concurrent(t0 + 4.2)) == 2


def test_single_ap_one_track_despite_jitter():
    tr = TSFTracker()
    import random
    for k in range(100):
        t = 50 + k * 0.1024
        tr.add(t + random.uniform(-0.004, 0.004), int(t * 1e6) + 10_000_000)
    assert len(tr.concurrent(50 + 100 * 0.1024)) == 1


def test_skew_estimate():
    est = SkewEstimator()
    for k in range(300):
        c = k * 102_400
        est.add(k * 0.1024, c, int(c * (1 + 12.5e-6)) + 7)
    e = est.estimate()
    assert abs(e["ppm"] - 12.5) < 0.2


# ------------------------------------------------------------------ ML
def test_chi2_sf_matches_tables():
    assert abs(chi2_sf(16.266, 3) - 0.001) < 2e-5
    assert abs(chi2_sf(13.816, 2) - 0.001) < 2e-5
    assert abs(chi2_sf(3.841, 1) - 0.05) < 1e-4


def test_rf_signature_flags_other_position():
    import random
    m = RFSignatureModel()
    m.fit(B1, [{"q": -40 + random.gauss(0, 1.5), "a": -50 + random.gauss(0, 1.5), "b": -65 + random.gauss(0, 1.5)} for _ in range(30)])
    assert m.best_match({"q": -41, "a": -49, "b": -66})["p"] > 0.05
    assert m.best_match({"q": -42, "a": -68, "b": -45})["p"] < 1e-3


# ------------------------------------------------------------------ detection
def _ap(bssid, sec="WPA2-ENT", vendor=None, n=30, t0=1000.0, rssi=-40.0):
    ap = APState(bssid, "TwinProof-Lab")
    for k in range(n):
        t = t0 + k * 0.1024
        f = dot11.parse_80211(dot11.build_beacon(bssid, "TwinProof-Lab", 1, int(t * 1e6), k, security=sec, vendor=vendor))
        f.rssi = rssi
        from twinproof.capture import frame_to_observation
        ap.add(frame_to_observation(f, t, "unoq-alfa", b"", "simulated"))
    return ap


def _net():
    trusted = _ap(B1)
    ident = trusted.identity()
    net = ProtectedNetwork("TwinProof-Lab", "WPA2-ENT", [1, 6])
    net.approved[B1] = {**ident, "bssid": B1, "channels": ident["channels"]}
    return net, trusted


def test_trusted_ap_is_normal_and_duplicate_ssid_is_suspicious_not_confirmed():
    net, trusted = _net()
    d = Detector(DetectionConfig())
    now = trusted.last_seen
    assert d.evaluate(trusted, net, RFSignatureModel(), now).verdict == "NORMAL"
    twin = _ap(B2)
    a = d.evaluate(twin, net, RFSignatureModel(), now)
    assert a.verdict == "SUSPICIOUS" and "UNKNOWN_BSSID" in [e.code for e in a.evidence]


def test_open_twin_is_downgrade():
    net, trusted = _net()
    a = Detector().evaluate(_ap(B2, sec="OPEN"), net, RFSignatureModel(), trusted.last_seen)
    assert "SECURITY_DOWNGRADE" in [e.code for e in a.evidence] and a.verdict == "SUSPICIOUS"


def test_canary_cert_mismatch_confirms():
    net, trusted = _net()
    twin = _ap(B2)
    ver = {"status": "done", "result": "cert_mismatch", "summary": "x"}
    a = Detector().evaluate(twin, net, RFSignatureModel(), trusted.last_seen, ver)
    assert a.verdict == "CONFIRMED_EVIL_TWIN" and a.classification == "evil_twin"


def test_canary_alone_on_a_trusted_ap_does_not_confirm():
    """Confirmation needs a passive anomaly too: a canary glitch on an approved, clean AP stays NORMAL."""
    net, trusted = _net()
    ver = {"status": "done", "result": "cert_mismatch", "summary": "x"}
    assert Detector().evaluate(trusted, net, RFSignatureModel(), trusted.last_seen, ver).verdict == "NORMAL"


def test_canary_pass_on_unknown_bssid_is_rogue_ap():
    net, trusted = _net()
    ver = {"status": "done", "result": "cert_pinned_ok", "summary": "x"}
    a = Detector().evaluate(_ap(B2), net, RFSignatureModel(), trusted.last_seen, ver)
    assert a.verdict == "SUSPICIOUS" and a.classification == "rogue_ap"


def test_decide_enterprise():
    r = new_record(B2, "S", "WPA2-ENT", "live")
    decide_enterprise(r, "aa" * 32, "TwinProof Lab CA", {"hash": "bb" * 32, "subject": "CN=radius", "issuer": "CN=TwinProof Lab CA"}, None)
    assert r["result"] == "cert_mismatch" and "No inner credentials" in r["summary"]
    r = new_record(B1, "S", "WPA2-ENT", "live")
    decide_enterprise(r, "aa" * 32, "", {"hash": "aa" * 32}, {"eap_success": True})
    assert r["result"] == "cert_pinned_ok"
    r = new_record(B1, "S", "WPA2-ENT", "live")
    decide_enterprise(r, "aa" * 32, "", {}, None)
    assert r["result"] == "unreachable"


def test_esp32_summary_line():
    m = {"t": "obs", "id": "esp32-a", "b": B1.upper(), "s": "TwinProof-Lab", "c": 6, "n": 9, "r": -51.5, "bi": 100, "sec": "WPA2-ENT",
         "rh": "1", "ih": "2", "tsf": 5, "lu": 6, "sq": 7, "dw": 0.5}
    o = summary_to_observation(m, 1.0, "esp32-a", "live")
    assert o.bssid == B1 and o.count == 9 and o.duty == 0.5 and o.clock_us == 6


# ------------------------------------------------------------------ end to end (simulated RF)
@pytest.mark.slow
def test_team_esp_line_gives_rssi_and_counts_only():
    """Team sniffer lines (twinproof-main/esp32/sniffer) feed RSSI, beacon counts and the announced channel,
    never a fingerprint/TSF/security value computed differently from the AWUS1900's."""
    from twinproof.sensors import team_line_to_observations
    line = {"src": "esp1", "bssid": B1.upper(), "ssid": "TwinProof_Lab_Ent", "ch": 1, "akm": "8021X", "seq": 42,
            "tsf": 123, "ie_hash": "3f9a0c1d2e4b5a69", "rssi": -48, "beacons": 10, "deauth": 2}
    obs = team_line_to_observations(line, 1000.0, "esp32-a", "live")
    b = [o for o in obs if o.kind == "beacon"][0]
    assert (b.bssid, b.channel, b.rssi, b.count, b.duty) == (B1, 1, -48, 10, 1.0)
    assert b.ie_sig == "" and b.security == "" and b.tsf is None and b.seq is None and b.clock_us is None
    assert [o.count for o in obs if o.kind == "deauth"] == [2]
    assert team_line_to_observations({"src": "esp1", "bssid": B1, "rssi": None, "beacons": 0, "deauth": 0}, 1.0, "x", "live") == []


def _esp_obs(ap, t, ch, sensor, n=10):
    ap.add(Observation(t=t, sensor=sensor, kind="beacon", bssid=ap.bssid, ssid="TwinProof-Lab", channel=ch, rssi=-50, count=n, duty=1.0))


def test_one_bssid_on_two_channels_is_suspicious_but_a_channel_change_is_not():
    net, trusted = _net()
    d = Detector(DetectionConfig())
    t = trusted.last_seen
    for k in range(6):                       # clone on channel 6 heard by the channel-6 sensor, trusted still on 1
        _esp_obs(trusted, t + k, 1, "esp32-a")
        _esp_obs(trusted, t + k, 6, "esp32-b")
    a = d.evaluate(trusted, net, RFSignatureModel(), t + 5.5)
    assert "CHANNEL_SPLIT" in [e.code for e in a.evidence] and a.verdict == "SUSPICIOUS"
    net2, ap2 = _net()                       # a real channel change: channel 1 stops, channel 6 starts
    t2 = ap2.last_seen
    for k in range(6):
        _esp_obs(ap2, t2 + 10 + k, 6, "esp32-b")
    a2 = d.evaluate(ap2, net2, RFSignatureModel(), t2 + 15.5)
    assert "CHANNEL_SPLIT" not in [e.code for e in a2.evidence]


def test_noisy_physical_finding_alone_does_not_alarm_a_trusted_ap():
    """RF position alone on an approved AP is a watch item (low), not an alarm."""
    import random
    net, trusted = _net()
    m = RFSignatureModel()
    m.fit(B1, [{"unoq-alfa": -40 + random.gauss(0, 1), "esp32-a": -50 + random.gauss(0, 1)} for _ in range(30)])
    t = trusted.last_seen
    for k in range(20):                      # somebody stands between the AP and both receivers: -25 dB
        trusted.add(Observation(t=t + k * 0.1, sensor="unoq-alfa", kind="beacon", bssid=B1, ssid="TwinProof-Lab",
                                channel=1, rssi=-65, count=1))
        trusted.add(Observation(t=t + k * 0.1, sensor="esp32-a", kind="beacon", bssid=B1, ssid="TwinProof-Lab",
                                channel=1, rssi=-75, count=1, duty=1.0))
    a = Detector().evaluate(trusted, net, m, t + 2.0)
    rf = [e for e in a.evidence if e.code == "RF_LOCATION"]
    assert rf and rf[0].severity == "low" and a.verdict == "NORMAL"


def test_led_relay_sends_team_states():
    import json as _j
    import socket as _s
    from twinproof.mcu import UdpRelayMCU
    r = _s.socket(_s.AF_INET, _s.SOCK_DGRAM)
    r.bind(("127.0.0.1", 0))
    r.settimeout(3)
    m = UdpRelayMCU(f"127.0.0.1:{r.getsockname()[1]}")
    m.start()
    try:
        assert _j.loads(r.recv(200))["state"] == "NORMAL"
        m.set_state("CONFIRMED_EVIL_TWIN", False, False)
        assert _j.loads(r.recv(200))["state"] == "CONFIRMED_IMPOSTOR"
        m.set_state("LEARNING", False, False)
        assert _j.loads(r.recv(200))["state"] == "NORMAL"
    finally:
        m.stop()


def test_end_to_end_simulated_scenario_d():
    os.environ["TWINPROOF_DATA"] = tempfile.mkdtemp()
    os.environ["TWINPROOF_SOURCE"] = "simulated"
    from twinproof.engine import Engine
    from twinproof.lab import LabControl, ScenarioRunner
    e = Engine()
    e.cfg["mcu"]["enabled"] = False
    e.mcu.enabled = False
    e.labctl = LabControl(e, e.cfg["_lab"], "t", 5)
    e.start()
    try:
        job = ScenarioRunner(e, e.labctl).run("D")
        t_end = time.time() + 120
        while job.status == "running" and time.time() < t_end:
            time.sleep(0.5)
        assert job.status == "done", job.error
        assert job.result["pass"], job.result
    finally:
        e.stop()
