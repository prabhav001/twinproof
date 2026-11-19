#!/usr/bin/env python3
"""TwinProof capture slice: read Wi-Fi beacons from the AWUS1900 and summarise them.

What it does
  * finds the AWUS1900 by its driver (rtw88_8814au), or uses --iface
  * every --interval seconds prints one line per access point heard:
        SSID, BSSID, channel, signal (dBm), beacons heard, security, deauth count
  * optionally (--pcap FILE) saves ONLY beacon, deauth and disassoc frames

What it deliberately does not do
  * it never stores data frames or probe requests (they belong to other people)
  * it never prints client MAC addresses

Usage on the board (monitor mode must already be on, the boot service does that):
    sudo python3 capture_beacons.py
    sudo python3 capture_beacons.py --pcap ~/captures/beacons_ch1.pcap --duration 60
    python3 capture_beacons.py --read some.pcap        # replay a saved capture
    python3 capture_beacons.py --selftest              # no radio needed
"""
import argparse
import os
import sys
import threading
import time

from scapy.all import (AsyncSniffer, Dot11, Dot11Beacon, Dot11Deauth, Dot11Disas,
                       Dot11Elt, PcapWriter, RadioTap, sniff)

DRIVER = "rtw88_8814au"


# ---------------------------------------------------------------- helpers ---
def find_iface():
    """Return the interface bound to the AWUS1900 driver, or None."""
    base = "/sys/class/net"
    if not os.path.isdir(base):
        return None
    for name in sorted(os.listdir(base)):
        drv = os.path.join(base, name, "device", "driver")
        if os.path.exists(drv) and os.path.basename(os.path.realpath(drv)) == DRIVER:
            return name
    return None


def iter_ies(pkt):
    """Yield every information element (Dot11Elt) in a frame."""
    elt = pkt.getlayer(Dot11Elt)
    while elt is not None:
        yield elt
        elt = elt.payload.getlayer(Dot11Elt)


def freq_to_channel(freq):
    if freq is None:
        return None
    if freq == 2484:
        return 14
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if 5000 <= freq <= 5900:
        return (freq - 5000) // 5
    return None


def parse_beacon(pkt):
    """Turn one beacon frame into a plain dict (the fields Member 2's parser needs)."""
    ssid, channel = "", None
    for ie in iter_ies(pkt):
        if ie.ID == 0:
            raw = bytes(ie.info)
            ssid = "" if (not raw or set(raw) == {0}) else raw.decode("utf-8", "replace")
        elif ie.ID == 3 and len(ie.info) >= 1:
            channel = bytes(ie.info)[0]

    rt = pkt.getlayer(RadioTap)
    rssi = getattr(rt, "dBm_AntSignal", None) if rt is not None else None
    if channel is None and rt is not None:
        channel = freq_to_channel(getattr(rt, "ChannelFrequency", None))

    try:
        crypto = sorted(pkt[Dot11Beacon].network_stats().get("crypto", []))
    except Exception:
        crypto = []
    security = "+".join(crypto) if crypto else "?"

    return {
        "bssid": pkt[Dot11].addr3,
        "ssid": ssid,
        "channel": channel,
        "rssi": rssi,
        "seq": pkt[Dot11].SC >> 4,
        "tsf": int(pkt[Dot11Beacon].timestamp),
        "security": security,
    }


# ------------------------------------------------------------- collector ---
class Collector:
    """Counts what was heard since the last summary. Thread safe."""

    def __init__(self, pcap_path=None):
        self.lock = threading.Lock()
        self.aps = {}           # bssid -> info
        self.deauth = {}        # source bssid -> count in this interval
        self.total = {"beacon": 0, "deauth": 0, "disassoc": 0, "other": 0}
        self.writer = PcapWriter(pcap_path, append=False, sync=True) if pcap_path else None

    def handle(self, pkt):
        if not pkt.haslayer(Dot11):
            return
        with self.lock:
            if pkt.haslayer(Dot11Beacon):
                self.total["beacon"] += 1
                info = parse_beacon(pkt)
                ap = self.aps.setdefault(info["bssid"], {"count": 0, "rssi_sum": 0, "rssi_n": 0})
                ap.update(ssid=info["ssid"], channel=info["channel"], security=info["security"],
                          seq=info["seq"], tsf=info["tsf"])
                ap["count"] += 1
                if info["rssi"] is not None:
                    ap["rssi_sum"] += info["rssi"]
                    ap["rssi_n"] += 1
                self._save(pkt)
            elif pkt.haslayer(Dot11Deauth) or pkt.haslayer(Dot11Disas):
                kind = "deauth" if pkt.haslayer(Dot11Deauth) else "disassoc"
                self.total[kind] += 1
                src = pkt[Dot11].addr2
                self.deauth[src] = self.deauth.get(src, 0) + 1
                self._save(pkt)
            else:
                self.total["other"] += 1

    def _save(self, pkt):
        if self.writer is not None:
            self.writer.write(pkt)

    def summary_lines(self):
        """Return printable lines for the interval just ended, then reset counters."""
        with self.lock:
            rows = []
            for bssid, ap in self.aps.items():
                rssi = "%d" % (ap["rssi_sum"] / ap["rssi_n"]) if ap["rssi_n"] else "?"
                rows.append((ap.get("channel") or 0, ap.get("ssid") or "<hidden>", bssid, rssi,
                             ap["count"], ap.get("security", "?"), self.deauth.get(bssid, 0)))
            rows.sort()
            extra = {k: v for k, v in self.deauth.items() if k not in self.aps}
            self.aps = {}
            self.deauth = {}
        lines = ["%-3s %-24s %-17s %5s %5s  %-14s %s" %
                 ("CH", "SSID", "BSSID", "dBm", "BCNS", "SECURITY", "DEAUTH")]
        for ch, ssid, bssid, rssi, count, sec, deauth in rows:
            lines.append("%-3s %-24.24s %-17s %5s %5d  %-14.14s %d" %
                         (ch or "?", ssid, bssid, rssi, count, sec, deauth))
        if extra:
            lines.append("deauth/disassoc from sources with no beacon this interval: " +
                         ", ".join("%s x%d" % kv for kv in extra.items()))
        if not rows and not extra:
            lines.append("(nothing heard this interval)")
        return lines

    def close(self):
        if self.writer is not None:
            self.writer.close()


# ----------------------------------------------------------------- modes ---
def run_live(args):
    iface = args.iface or find_iface()
    if not iface:
        sys.exit("AWUS1900 interface not found. Is the driver loaded? (lsmod | grep rtw88)")
    if os.geteuid() != 0:
        sys.exit("Run with sudo (raw capture needs root).")
    if args.pcap:
        os.makedirs(os.path.dirname(os.path.abspath(args.pcap)), exist_ok=True)
    col = Collector(args.pcap)
    print("Listening on %s. Ctrl-C to stop.%s" %
          (iface, " Saving beacons/deauth to %s" % args.pcap if args.pcap else ""))
    sniffer = AsyncSniffer(iface=iface, prn=col.handle, store=False)
    sniffer.start()
    t_end = time.time() + args.duration if args.duration else None
    try:
        while t_end is None or time.time() < t_end:
            time.sleep(min(args.interval, max(0.1, (t_end - time.time()) if t_end else args.interval)))
            print("\n--- %s ---" % time.strftime("%H:%M:%S"))
            print("\n".join(col.summary_lines()))
    except KeyboardInterrupt:
        pass
    finally:
        sniffer.stop()
        col.close()
    t = col.total
    print("\nTotals: %d beacons, %d deauth, %d disassoc (other frames ignored: %d)" %
          (t["beacon"], t["deauth"], t["disassoc"], t["other"]))


def run_read(args):
    col = Collector(args.pcap)
    sniff(offline=args.read, prn=col.handle, store=False)
    print("\n".join(col.summary_lines()))
    col.close()
    t = col.total
    print("\nTotals: %d beacons, %d deauth, %d disassoc (other frames ignored: %d)" %
          (t["beacon"], t["deauth"], t["disassoc"], t["other"]))


def run_selftest():
    """Build fake frames and check the parser. Needs no radio."""
    from scapy.layers.dot11 import AKMSuite, Dot11EltRSN

    def beacon(ssid, bssid, chan, seq, akm=None):
        cap = "ESS+privacy" if akm else "ESS"
        frame = (RadioTap(present="Flags+Rate+Channel+dBm_AntSignal", Flags=0, Rate=2,
                          ChannelFrequency=2437, ChannelFlags=0x0080, dBm_AntSignal=-60) /
                 Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=bssid, addr3=bssid, SC=seq << 4) /
                 Dot11Beacon(timestamp=123456, cap=cap) /
                 Dot11Elt(ID=0, info=ssid) / Dot11Elt(ID=3, info=bytes([chan])))
        if akm:
            frame = frame / Dot11EltRSN(nb_akm_suites=1, akm_suites=[AKMSuite(suite=akm)])
        # re-parse from bytes, the way a real capture arrives
        return RadioTap(bytes(frame))

    b1 = beacon(b"TwinProof_Lab_Ent", "02:00:00:00:00:01", 6, 100, akm=1)   # 802.1X (enterprise)
    b2 = beacon(b"", "02:00:00:00:00:02", 1, 7)                             # open, hidden SSID
    b3 = beacon(b"TwinProof_Lab_PSK", "02:00:00:00:00:03", 6, 9, akm=2)     # PSK
    deauth = RadioTap(bytes(RadioTap() / Dot11(type=0, subtype=12, addr1="ff:ff:ff:ff:ff:ff",
                                               addr2="02:00:00:00:00:01", addr3="02:00:00:00:00:01") /
                            Dot11Deauth(reason=7)))
    p = parse_beacon(b1)
    assert p["ssid"] == "TwinProof_Lab_Ent" and p["channel"] == 6 and p["rssi"] == -60, p
    assert p["seq"] == 100 and p["tsf"] == 123456 and "802.1X" in p["security"], p
    q = parse_beacon(b2)
    assert q["ssid"] == "" and q["channel"] == 1 and q["security"] in ("OPN", "?"), q
    assert "PSK" in parse_beacon(b3)["security"], parse_beacon(b3)
    col = Collector()
    for pkt in (b1, b1, b2, b3, deauth, deauth, deauth):
        col.handle(pkt)
    out = "\n".join(col.summary_lines())
    print(out)
    assert col.total == {"beacon": 4, "deauth": 3, "disassoc": 0, "other": 0}, col.total
    assert "<hidden>" in out and "TwinProof_Lab_Ent" in out
    print("\nselftest OK")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--iface", help="monitor-mode interface (default: auto-detect AWUS1900)")
    ap.add_argument("--interval", type=float, default=5.0, help="seconds between summaries")
    ap.add_argument("--duration", type=float, default=0, help="stop after N seconds (0 = until Ctrl-C)")
    ap.add_argument("--pcap", help="save beacon/deauth/disassoc frames to this file")
    ap.add_argument("--read", help="read an existing pcap instead of the radio")
    ap.add_argument("--selftest", action="store_true", help="test the parser with fake frames")
    args = ap.parse_args()
    if args.selftest:
        run_selftest()
    elif args.read:
        run_read(args)
    else:
        run_live(args)


if __name__ == "__main__":
    main()
