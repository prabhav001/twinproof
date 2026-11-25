#!/usr/bin/env python3
"""Check the ESP32 frame parser (esp32/sniffer/beacon_parse.h) against Scapy.

Every management frame in the sample captures goes through the C++ parser
(compiled from parse_test.cpp) and through Scapy, and the fields are compared:
bssid, ssid, channel, seq, tsf, akm and ie_hash. Beacon-only samples hold no client
MACs, and nothing here prints any.

Usage:  python check_parser.py PARSE_TEST_EXE PCAP [PCAP ...]
"""
import hashlib
import json
import subprocess
import sys
from collections import Counter

from scapy.all import Dot11, Dot11Beacon, Dot11Elt, Dot11FCS, Raw, rdpcap

SKIP_IES = {5, 11}


def raw_frame(pkt):
    """802.11 bytes without radiotap and without FCS, as the sketch sees them."""
    if pkt.haslayer(Dot11FCS):
        return bytes(pkt[Dot11FCS])[:-4]
    return bytes(pkt[Dot11])


def ie_hash_raw(frame):
    """Reference ie_hash on the raw element bytes (what the guide's comments describe)."""
    parts, pos = [], 36
    while pos + 2 <= len(frame):
        eid, ln = frame[pos], frame[pos + 1]
        truncated = pos + 2 + ln > len(frame)       # Scapy keeps a cut-short last element
        info = frame[pos + 2:pos + 2 + ln]
        if eid == 221:
            parts.append(f"221:{info[:3].hex()}")
        elif eid == 45:
            parts.append(f"45:{info[:2].hex()}")
        elif eid not in SKIP_IES:
            parts.append(str(eid))
        if truncated:
            break
        pos += 2 + ln
    return hashlib.sha256(",".join(parts).encode()).hexdigest()[:16]


def ie_hash_guide(pkt):
    """The ie_hash from the Member 2 guide, unchanged (uses Scapy's parsed elements)."""
    parts, elt = [], pkt.getlayer(Dot11Elt)
    while elt is not None:
        if elt.ID == 221:
            parts.append(f"221:{bytes(elt.info[:3]).hex()}")
        elif elt.ID == 45:
            parts.append(f"45:{bytes(elt.info[:2]).hex()}")
        elif elt.ID not in SKIP_IES:
            parts.append(str(elt.ID))
        elt = elt.payload.getlayer(Dot11Elt)
    return hashlib.sha256(",".join(parts).encode()).hexdigest()[:16]


def akm_of(crypto):
    c = " ".join(crypto)
    return "8021X" if "802.1X" in c else "PSK" if "PSK" in c else "SAE" if "SAE" in c else "OPEN"


def rsn(akm, oui=b"\x00\x0f\xac", caps=True):
    """RSN body: version 1, CCMP group, one CCMP pairwise, the given AKM suites.
    WPA1 bodies use the same layout without the capabilities field (caps=False)."""
    return (b"\x01\x00" + oui + b"\x04" + b"\x01\x00" + oui + b"\x04"
            + len(akm).to_bytes(2, "little") + b"".join(oui + bytes([a]) for a in akm)
            + (b"\x00\x00" if caps else b""))             # RSN capabilities


def synthetic():
    """Frames the samples do not cover (lab-style SSIDs, other security types, odd names)."""
    def beacon(ssid, *elts, privacy=True):
        f = (Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2="02:00:00:00:00:01",
                   addr3="02:00:00:00:00:01", SC=0x1230)
             / Dot11Beacon(timestamp=912345678901, cap=0x0411 if privacy else 0x0401)
             / Dot11Elt(ID=0, info=ssid) / Dot11Elt(ID=3, info=b"\x06"))
        for e in elts:
            f = f / e
        return Dot11(bytes(f))                       # re-dissect so Scapy parses the elements
    wpa1 = Dot11Elt(ID=221, info=b"\x00\x50\xf2\x01" + rsn([2], b"\x00\x50\xf2", caps=False))
    return [
        beacon(b"TwinProof_Lab_Ent", Dot11Elt(ID=48, info=rsn([1]))),
        beacon(b"TwinProof_Lab_PSK", Dot11Elt(ID=48, info=rsn([2]))),
        beacon(b"TwinProof_Lab_Ent", privacy=False),                       # scenario A: open
        beacon(b"wpa3", Dot11Elt(ID=48, info=rsn([8]))),
        beacon(b"wpa3-transition", Dot11Elt(ID=48, info=rsn([2, 8]))),
        beacon(b"wpa1-only", wpa1),
        beacon(b"wpa1+wpa2", wpa1, Dot11Elt(ID=48, info=rsn([2]))),
        beacon(b'quote " and \\ backslash'),
        beacon("café ☕".encode()),                               # valid UTF-8
        beacon(b"\x00\x00\x00\x00"),                                        # hidden SSID
        Dot11(type=0, subtype=12, addr1="02:00:00:00:00:99", addr2="02:00:00:00:00:01",
              addr3="02:00:00:00:00:01") / Raw(b"\x07\x00"),                # deauth
        Dot11(type=0, subtype=10, addr1="02:00:00:00:00:99", addr2="02:00:00:00:00:01",
              addr3="02:00:00:00:00:01") / Raw(b"\x08\x00"),                # disassoc
    ]


def main():
    exe, pcaps = sys.argv[1], sys.argv[2:]
    pkts = [p for path in pcaps for p in rdpcap(path) if p.haslayer(Dot11) and p[Dot11].type == 0]
    pkts += synthetic()
    frames = [raw_frame(p) for p in pkts]
    out = subprocess.run([exe], input="\n".join(f.hex() for f in frames) + "\n",
                         capture_output=True, text=True, check=True).stdout.splitlines()
    assert len(out) == len(pkts), (len(out), len(pkts))

    ok, bad, notes = Counter(), Counter(), Counter()
    examples = {}
    for pkt, frame, line in zip(pkts, frames, out):
        got = json.loads(line)
        d = pkt[Dot11]
        if d.subtype != 8:
            field = "subtype"
            (ok if got["sub"] == d.subtype else bad)[field] += 1
            continue
        st = pkt[Dot11Beacon].network_stats()
        want = {
            "bssid": d.addr3.upper(),
            "ssid": st.get("ssid"),
            "ch": st.get("channel"),
            "seq": d.SC >> 4,
            "tsf": pkt[Dot11Beacon].timestamp,
            "akm": akm_of(st.get("crypto", [])),
            "ie_hash": ie_hash_raw(frame),
        }
        got["ie_hash"] = hashlib.sha256(got["parts"].encode()).hexdigest()[:16] if got["parts_ok"] else None
        for k, v in want.items():
            if got.get(k) == v:
                ok[k] += 1
            else:
                bad[k] += 1
                examples.setdefault(k, (got.get(k), v))
        try:
            notes["guide ie_hash matches raw" if ie_hash_guide(pkt) == want["ie_hash"]
                  else "guide ie_hash differs from raw"] += 1
        except Exception as e:  # Scapy's parsed elements may not have .info
            notes[f"guide ie_hash raised {type(e).__name__}"] += 1

    beacons = sum(1 for p in pkts if p[Dot11].subtype == 8)
    print(f"frames: {len(pkts)} management, {beacons} beacons, "
          f"{len({p[Dot11].addr3 for p in pkts})} BSSIDs")
    for k in sorted(set(ok) | set(bad)):
        print(f"  {k:8s} match {ok[k]:5d}   mismatch {bad[k]:4d}")
    for k, (g, w) in examples.items():
        print(f"  first {k} mismatch: esp32={g!r} scapy={w!r}")
    for k, v in notes.items():
        print(f"  note: {k}: {v}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
