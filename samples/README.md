# Sample captures

Beacon-only captures taken 2026-11-23 with the AWUS1900 on the UNO Q, for building
and testing the parser. Capture command (monitor mode, fixed channel):

    sudo timeout 60 tcpdump -i wlx00c0cab6988c -w beacons_chN.pcap 'type mgt subtype beacon'

| File | Channel | Beacons | APs heard | Deauth / disassoc |
| --- | --- | --- | --- | --- |
| `beacons_ch1.pcap` | 1 | 798 | 5 | 0 |
| `beacons_ch6.pcap` | 6 | 1198 | 4 | 0 |
| `beacons_ch11.pcap` | 11 | 470 | 5 | 0 |

Checked: every frame is a beacon sent to broadcast (`ff:ff:ff:ff:ff:ff`), so there are no
client MAC addresses, no data frames and no probe requests.

Things to know:

- These are campus and neighbourhood networks, not our lab. They include other people's
  phone hotspots, a TV and a printer. Keep this repo private. Do not copy these files out.
- Link type is `IEEE802_11_RADIO` (802.11 with a radiotap header). Scapy reads it as `RadioTap`.
- Do not use the radiotap `tsft` field: it is the same value (19789) on every frame.
  Use the timestamp inside each beacon (`Dot11Beacon.timestamp`).
- Security: all 14 BSSIDs are WPA2 with PSK (read from the RSN element). There is no
  enterprise (802.1X) and no open network and no deauth here. Those cases need lab captures.
- `BITS-WIFI` appears with different BSSIDs on channels 1, 6 and 11 (two on channel 11).
  These are legitimate campus APs, so the baseline has to learn all of them.
- Quick look: `python capture/capture_beacons.py --read samples/beacons_ch6.pcap`
