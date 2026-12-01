"""Minimal libpcap stream reader/writer (classic pcap, linktype 127 = IEEE802_11_RADIO).

The live capture reads `tcpdump -w -` from a pipe; replay reads a file; evidence records are
written as small .pcap files that open directly in Wireshark.
"""
from __future__ import annotations

import struct
from typing import BinaryIO, Iterator

LINKTYPE_RADIOTAP = 127


def _read_exact(f: BinaryIO, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = f.read(n - len(buf))
        if not chunk:
            return buf
        buf += chunk
    return buf


def read_pcap(f: BinaryIO) -> Iterator[tuple[float, bytes]]:
    """Yield (timestamp_seconds, packet_bytes).  Stops cleanly at EOF or on a truncated record."""
    hdr = _read_exact(f, 24)
    if len(hdr) < 24:
        return
    magic = hdr[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, nano = "<", False
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, nano = ">", False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, nano = "<", True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, nano = ">", True
    else:
        raise ValueError("not a pcap stream (pcapng is not supported; use tcpdump -w)")
    linktype = struct.unpack(endian + "I", hdr[20:24])[0]
    if linktype != LINKTYPE_RADIOTAP:
        raise ValueError(f"link type {linktype} is not radiotap (127); is the interface in monitor mode?")
    div = 1e9 if nano else 1e6
    while True:
        rec = _read_exact(f, 16)
        if len(rec) < 16:
            return
        sec, frac, incl, _orig = struct.unpack(endian + "IIII", rec)
        if incl > 262144:
            raise ValueError("corrupt pcap record")
        data = _read_exact(f, incl)
        if len(data) < incl:
            return
        yield sec + frac / div, data


class PcapWriter:
    def __init__(self, f: BinaryIO):
        self.f = f
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, LINKTYPE_RADIOTAP))

    def write(self, ts: float, pkt: bytes) -> None:
        sec = int(ts)
        usec = int(round((ts - sec) * 1e6))
        if usec >= 1_000_000:
            sec, usec = sec + 1, usec - 1_000_000
        self.f.write(struct.pack("<IIII", sec, usec, len(pkt), len(pkt)) + pkt)


def write_pcap(path, packets: list[tuple[float, bytes]]) -> None:
    with open(path, "wb") as f:
        w = PcapWriter(f)
        for ts, pkt in packets:
            w.write(ts, pkt)
