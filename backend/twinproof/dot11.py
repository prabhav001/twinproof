"""Radiotap + IEEE 802.11 management-frame parser (pure Python, no Scapy).

Only the frames TwinProof needs are decoded: beacons, deauthentication and disassociation.
Everything else is rejected early (the capture filter already drops it in the kernel).

References: radiotap.org field list; IEEE 802.11-2020 clauses 9.3.3.3 (Beacon), 9.4.2 (elements),
9.4.2.24 (RSNE), 9.4.2.24.3 (AKM suites).
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

# --------------------------------------------------------------------------- radiotap
# (alignment, size) of the radiotap fields in the default namespace that precede the ones we need.
_RT_FIELDS = {
    0: (8, 8),    # TSFT u64 (microseconds, receiver MAC clock)
    1: (1, 1),    # Flags
    2: (1, 1),    # Rate
    3: (2, 4),    # Channel: u16 freq, u16 flags
    4: (1, 2),    # FHSS
    5: (1, 1),    # dBm antenna signal (s8)
    6: (1, 1),    # dBm antenna noise
    7: (2, 2),    # lock quality
    8: (2, 2),    # TX attenuation
    9: (2, 2),    # dB TX attenuation
    10: (1, 1),   # dBm TX power
    11: (1, 1),   # antenna
    12: (1, 1),   # dB antenna signal
    13: (1, 1),   # dB antenna noise
    14: (2, 2),   # RX flags
}
RT_FLAG_FCS = 0x10
RT_FLAG_BADFCS = 0x40


@dataclass
class Radiotap:
    length: int
    tsft: Optional[int] = None
    flags: int = 0
    freq: Optional[int] = None
    signal: Optional[int] = None


def parse_radiotap(buf: bytes) -> Radiotap:
    if len(buf) < 8:
        raise ValueError("short radiotap header")
    ver, _pad, length = struct.unpack_from("<BBH", buf, 0)
    if ver != 0 or length > len(buf) or length < 8:
        raise ValueError("bad radiotap header")
    # collect all present words (bit 31 = another word follows)
    words = []
    off = 4
    while True:
        (w,) = struct.unpack_from("<I", buf, off)
        words.append(w)
        off += 4
        if not (w & 0x80000000):
            break
        if off + 4 > length:
            raise ValueError("truncated radiotap present words")
    rt = Radiotap(length=length)
    present = words[0]
    pos = off
    for bit in range(0, 15):
        if not (present & (1 << bit)):
            continue
        align, size = _RT_FIELDS[bit]
        if pos % align:
            pos += align - (pos % align)
        if pos + size > length:
            break
        if bit == 0:
            (rt.tsft,) = struct.unpack_from("<Q", buf, pos)
        elif bit == 1:
            rt.flags = buf[pos]
        elif bit == 3:
            (rt.freq,) = struct.unpack_from("<H", buf, pos)
        elif bit == 5:
            (rt.signal,) = struct.unpack_from("<b", buf, pos)
        pos += size
    # Some drivers put the per-antenna signal only in an extended namespace and leave bit 5 of the
    # first word clear; the combined value is what we want, so a missing value stays None.
    return rt


def freq_to_channel(freq: Optional[int]) -> Optional[int]:
    if not freq:
        return None
    if freq == 2484:
        return 14
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if 5000 <= freq <= 5900:
        return (freq - 5000) // 5
    if 5955 <= freq <= 7115:
        return (freq - 5950) // 5
    return None


def channel_to_freq(ch: int) -> int:
    if ch == 14:
        return 2484
    if 1 <= ch <= 13:
        return 2407 + 5 * ch
    return 5000 + 5 * ch


# --------------------------------------------------------------------------- security
CIPHERS = {0: "USE-GROUP", 1: "WEP-40", 2: "TKIP", 4: "CCMP-128", 5: "WEP-104", 6: "BIP-CMAC-128",
           8: "GCMP-128", 9: "GCMP-256", 10: "CCMP-256", 11: "BIP-GMAC-128", 12: "BIP-GMAC-256"}
AKMS = {1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK", 5: "802.1X-SHA256", 6: "PSK-SHA256",
        8: "SAE", 9: "FT-SAE", 11: "802.1X-SuiteB", 12: "802.1X-SuiteB-192", 13: "FT-802.1X-SHA384",
        18: "OWE", 24: "SAE-EXT-KEY"}
ENTERPRISE_AKMS = {1, 3, 5, 11, 12, 13}
PSK_AKMS = {2, 4, 6}
SAE_AKMS = {8, 9, 24}

# Ordering used for "downgrade": a lower rank is weaker.  Enterprise and personal are different
# authentication models, so a change between them is reported as a mismatch in any case.
SECURITY_RANK = {"OPEN": 0, "WEP": 1, "OWE": 2, "WPA-PSK": 2, "WPA-ENT": 3, "WPA2-PSK": 3,
                 "WPA2/WPA3-PSK": 4, "WPA3-SAE": 5, "WPA2-ENT": 5, "WPA3-ENT": 6}


@dataclass
class RSNInfo:
    version: int = 1
    group: str = ""
    pairwise: list[str] = field(default_factory=list)
    akms: list[str] = field(default_factory=list)
    akm_ids: list[int] = field(default_factory=list)
    mfp_capable: bool = False
    mfp_required: bool = False
    raw: bytes = b""

    def public(self) -> dict:
        return {"group": self.group, "pairwise": self.pairwise, "akms": self.akms,
                "mfp_capable": self.mfp_capable, "mfp_required": self.mfp_required}


def _suite(b: bytes, table: dict[int, str]) -> tuple[str, int]:
    oui, t = b[:3], b[3]
    if oui == b"\x00\x0f\xac" or oui == b"\x00\x50\xf2":
        return table.get(t, f"type-{t}"), t
    return f"{oui.hex(':')}/{t}", -1


def parse_rsn(body: bytes, wpa1: bool = False) -> RSNInfo:
    """Parse an RSNE (element 48) body or a WPA1 vendor element body (after OUI+type)."""
    info = RSNInfo(raw=bytes(body))
    try:
        p = 0
        (info.version,) = struct.unpack_from("<H", body, p); p += 2
        if p + 4 <= len(body):
            info.group, _ = _suite(body[p:p + 4], CIPHERS); p += 4
        if p + 2 <= len(body):
            (n,) = struct.unpack_from("<H", body, p); p += 2
            for _ in range(n):
                info.pairwise.append(_suite(body[p:p + 4], CIPHERS)[0]); p += 4
        if p + 2 <= len(body):
            (n,) = struct.unpack_from("<H", body, p); p += 2
            for _ in range(n):
                name, t = _suite(body[p:p + 4], AKMS); p += 4
                info.akms.append(name)
                info.akm_ids.append(t)
        if not wpa1 and p + 2 <= len(body):
            (caps,) = struct.unpack_from("<H", body, p)
            info.mfp_required = bool(caps & 0x40)
            info.mfp_capable = bool(caps & 0x80)
    except (struct.error, IndexError):
        pass
    return info


def classify_security(privacy: bool, rsn: Optional[RSNInfo], wpa: Optional[RSNInfo]) -> str:
    if rsn is not None:
        ids = set(rsn.akm_ids)
        if ids & ENTERPRISE_AKMS:
            if rsn.mfp_required and (ids & {5, 11, 12, 13}):
                return "WPA3-ENT"
            return "WPA2-ENT"
        if ids & SAE_AKMS:
            return "WPA2/WPA3-PSK" if ids & PSK_AKMS else "WPA3-SAE"
        if 18 in ids:
            return "OWE"
        if ids & PSK_AKMS:
            return "WPA2-PSK"
        return "WPA2-OTHER"
    if wpa is not None:
        return "WPA-ENT" if set(wpa.akm_ids) & ENTERPRISE_AKMS else "WPA-PSK"
    return "WEP" if privacy else "OPEN"


# --------------------------------------------------------------------------- 802.11 frames
FT_MGMT = 0
ST_BEACON = 8
ST_DISASSOC = 10
ST_DEAUTH = 12

VENDOR_NAMES = {
    (b"\x00\x50\xf2", 1): "WPA", (b"\x00\x50\xf2", 2): "WMM", (b"\x00\x50\xf2", 4): "WPS",
    (b"\x50\x6f\x9a", 9): "P2P", (b"\x50\x6f\x9a", 16): "HS2.0", (b"\x00\x10\x18", 2): "Broadcom",
    (b"\x00\x0c\x43", 3): "Ralink", (b"\x00\x03\x7f", 1): "Atheros", (b"\x00\x0b\x86", 1): "Aruba",
    (b"\x00\x40\x96", 3): "Cisco-CCX", (b"\x8c\xfd\xf0", 1): "Qualcomm", (b"\x00\x13\x92", 1): "Ruckus",
}

# Elements whose *content* is not part of the identity fingerprint: SSID (compared separately),
# DS parameter (channel, compared separately), TIM (changes every beacon), Quiet, CSA, BSS load.
_VOLATILE_IES = {0, 3, 5, 11, 37, 40, 60}


def fnv1a32(data: bytes) -> str:
    h = 0x811C9DC5
    for b in data:
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return f"{h:08x}"


@dataclass
class Frame:
    kind: str                       # beacon | deauth | disassoc
    bssid: str
    src: str
    dst: str
    seq: int
    rssi: Optional[int]
    freq: Optional[int]
    rx_tsft: Optional[int]
    ssid: Optional[str] = None
    hidden: bool = False
    channel: Optional[int] = None
    tsf: Optional[int] = None
    beacon_interval: Optional[int] = None
    capability: int = 0
    privacy: bool = False
    rates: list[float] = field(default_factory=list)
    security: str = ""
    rsn: Optional[RSNInfo] = None
    wpa: Optional[RSNInfo] = None
    vendor: list[str] = field(default_factory=list)
    ie_ids: list[int] = field(default_factory=list)
    ht: bool = False
    vht: bool = False
    he: bool = False
    country: Optional[str] = None
    reason: Optional[int] = None
    ie_sig: str = ""                # hash of the identity-relevant element layout
    rsn_hash: str = ""              # hash of the raw RSNE body (same algorithm as the ESP32 firmware)

    def security_detail(self) -> dict:
        return {"class": self.security, "privacy": self.privacy,
                "rsn": self.rsn.public() if self.rsn else None, "wpa": self.wpa.public() if self.wpa else None}


def _mac(b: bytes) -> str:
    return b.hex(":")


def parse_80211(buf: bytes, rt: Optional[Radiotap] = None) -> Optional[Frame]:
    """Parse an 802.11 frame (without radiotap).  Returns None for frames TwinProof does not use."""
    if len(buf) < 24:
        return None
    fc = buf[0]
    ftype = (fc >> 2) & 0x3
    stype = (fc >> 4) & 0xF
    if ftype != FT_MGMT or stype not in (ST_BEACON, ST_DEAUTH, ST_DISASSOC):
        return None
    dst, src, bssid = _mac(buf[4:10]), _mac(buf[10:16]), _mac(buf[16:22])
    (seqctl,) = struct.unpack_from("<H", buf, 22)
    seq = seqctl >> 4
    common = dict(bssid=bssid, src=src, dst=dst, seq=seq,
                  rssi=rt.signal if rt else None, freq=rt.freq if rt else None, rx_tsft=rt.tsft if rt else None)
    if stype in (ST_DEAUTH, ST_DISASSOC):
        reason = struct.unpack_from("<H", buf, 24)[0] if len(buf) >= 26 else None
        return Frame(kind="deauth" if stype == ST_DEAUTH else "disassoc", reason=reason,
                     channel=freq_to_channel(common["freq"]), **common)

    if len(buf) < 36:
        return None
    tsf, interval, cap = struct.unpack_from("<QHH", buf, 24)
    f = Frame(kind="beacon", tsf=tsf, beacon_interval=interval, capability=cap,
              privacy=bool(cap & 0x10), **common)
    p = 36
    sig = bytearray()
    sig += struct.pack("<HH", interval, cap & 0x0431)    # ESS, privacy, short preamble, short slot
    rsn_body = None
    while p + 2 <= len(buf):
        eid, ln = buf[p], buf[p + 1]
        body = buf[p + 2:p + 2 + ln]
        if len(body) < ln:
            break
        f.ie_ids.append(eid)
        if eid == 0:
            raw = bytes(body)
            if ln == 0 or raw.strip(b"\x00") == b"":
                f.hidden = True
                f.ssid = ""
            else:
                f.ssid = raw.decode("utf-8", errors="replace")
        elif eid in (1, 50):
            f.rates.extend(round((r & 0x7F) * 0.5, 1) for r in body)
        elif eid == 3 and ln >= 1:
            f.channel = body[0]
        elif eid == 7 and ln >= 2:
            f.country = bytes(body[:2]).decode("ascii", errors="replace")
        elif eid == 48:
            rsn_body = bytes(body)
            f.rsn = parse_rsn(rsn_body)
        elif eid == 45:
            f.ht = True
        elif eid == 191:
            f.vht = True
        elif eid == 255 and ln >= 1 and body[0] == 35:
            f.he = True
        elif eid == 221 and ln >= 4:
            oui, vtype = bytes(body[:3]), body[3]
            name = VENDOR_NAMES.get((oui, vtype), f"{oui.hex(':')}/{vtype}")
            f.vendor.append(name)
            if oui == b"\x00\x50\xf2" and vtype == 1:
                f.wpa = parse_rsn(bytes(body[4:]), wpa1=True)
        # identity signature: element ids in order, vendor OUI/type, and the content of stable elements
        if eid not in _VOLATILE_IES:
            sig.append(eid)
            if eid == 221 and ln >= 4:
                sig += bytes(body[:4])
            elif eid in (1, 50, 48, 45, 191, 7):
                sig += bytes(body)
        p += 2 + ln
    if f.channel is None:
        f.channel = freq_to_channel(f.freq)
    f.security = classify_security(f.privacy, f.rsn, f.wpa)
    f.ie_sig = fnv1a32(bytes(sig))
    f.rsn_hash = fnv1a32(rsn_body) if rsn_body is not None else "00000000"
    return f


def parse_radiotap_frame(pkt: bytes) -> Optional[Frame]:
    rt = parse_radiotap(pkt)
    body = pkt[rt.length:]
    if rt.flags & RT_FLAG_BADFCS:
        return None
    if rt.flags & RT_FLAG_FCS and len(body) >= 4:
        body = body[:-4]
    return parse_80211(body, rt)


def is_locally_administered(mac: str) -> bool:
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except ValueError:
        return False


def oui_of(mac: str) -> str:
    return mac.upper()[:8]


# --------------------------------------------------------------------------- frame builder
# Used by the simulator and the tests.  It produces byte-exact radiotap + beacon frames that go
# through the same parser as live captures.

def build_radiotap(signal: int, freq: int, tsft: Optional[int] = None) -> bytes:
    """Radiotap header with [TSFT], Flags, Channel and dBm signal (alignment relative to header start)."""
    present = (1 << 1) | (1 << 3) | (1 << 5) | (1 if tsft is not None else 0)
    pos = 8                               # version, pad, length, one present word
    out = bytearray()
    if tsft is not None:
        while (pos + len(out)) % 8:
            out += b"\x00"
        out += struct.pack("<Q", tsft)
    out += b"\x00"                        # flags
    while (pos + len(out)) % 2:
        out += b"\x00"
    out += struct.pack("<HH", freq, 0x00A0 if freq < 3000 else 0x0140)
    out += struct.pack("<b", signal)
    return struct.pack("<BBHI", 0, 0, pos + len(out), present) + bytes(out)


def _ie(eid: int, body: bytes) -> bytes:
    return bytes([eid, len(body)]) + body


def rsn_body(akm: str = "802.1X", pairwise: str = "CCMP-128", mfp_capable: bool = False,
             mfp_required: bool = False) -> bytes:
    akm_t = {v: k for k, v in AKMS.items()}[akm]
    ci = {v: k for k, v in CIPHERS.items()}[pairwise]
    caps = (0x80 if mfp_capable else 0) | (0x40 if mfp_required else 0)
    return (struct.pack("<H", 1) + b"\x00\x0f\xac" + bytes([ci]) + struct.pack("<H", 1) + b"\x00\x0f\xac"
            + bytes([ci]) + struct.pack("<H", 1) + b"\x00\x0f\xac" + bytes([akm_t]) + struct.pack("<H", caps))


def build_beacon(bssid: str, ssid: str, channel: int, tsf: int, seq: int, *, interval: int = 100,
                 security: str = "WPA2-ENT", rates: bytes = b"\x82\x84\x8b\x96\x0c\x12\x18\x24",
                 ext_rates: bytes = b"\x30\x48\x60\x6c", vendor: list[tuple[bytes, int]] | None = None,
                 ht: bool = True, country: str = "IN", mfp_capable: bool = False) -> bytes:
    mac = bytes.fromhex(bssid.replace(":", ""))
    privacy = security != "OPEN"
    cap = 0x0001 | (0x0010 if privacy else 0) | 0x0400
    hdr = struct.pack("<BBH", 0x80, 0x00, 0) + b"\xff" * 6 + mac + mac + struct.pack("<H", (seq & 0xFFF) << 4)
    body = struct.pack("<QHH", tsf, interval, cap)
    body += _ie(0, ssid.encode())
    body += _ie(1, rates)
    body += _ie(3, bytes([channel]))
    body += _ie(5, b"\x00\x01\x00\x00")
    body += _ie(7, country.encode()[:2] + b" " + bytes([1, 13, 20]))
    if security == "WPA2-ENT":
        body += _ie(48, rsn_body("802.1X", mfp_capable=mfp_capable))
    elif security == "WPA2-PSK":
        body += _ie(48, rsn_body("PSK", mfp_capable=mfp_capable))
    elif security == "WPA3-SAE":
        body += _ie(48, rsn_body("SAE", mfp_capable=True, mfp_required=True))
    if ext_rates:
        body += _ie(50, ext_rates)
    if ht:
        body += _ie(45, b"\x2c\x01\x1b\xff\xff\x00" + b"\x00" * 20)
        body += _ie(61, bytes([channel]) + b"\x00" * 21)
    for oui, vt in (vendor or [(b"\x00\x50\xf2", 2)]):
        body += _ie(221, oui + bytes([vt]) + b"\x01\x00")
    return hdr + body


def build_deauth(bssid: str, dst: str = "ff:ff:ff:ff:ff:ff", seq: int = 0, reason: int = 7) -> bytes:
    mac = bytes.fromhex(bssid.replace(":", ""))
    d = bytes.fromhex(dst.replace(":", ""))
    return struct.pack("<BBH", 0xC0, 0, 0) + d + mac + mac + struct.pack("<H", (seq & 0xFFF) << 4) + struct.pack("<H", reason)
