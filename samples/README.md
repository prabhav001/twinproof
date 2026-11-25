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

## 2026-11-25: all channels, 2.4 and 5 GHz, plus an ESP32 log (`samples/2026-11-25/`)

AWUS1900 on the UNO Q, **20 s per channel** on 28 channels (2.4 GHz 1, 6, 11 and every 5 GHz
channel 36-165), beacons only, using `capture/capture_channels.sh`. Board on campus Wi-Fi, so
again these are campus and neighbourhood networks, not our lab. Channels with no beacons are
not kept; `summary.csv` lists all 28.

| File | Channel | Beacons (20 s) | BSSIDs | Security |
| --- | --- | --- | --- | --- |
| `beacons_ch1.pcap` | 1 | 412 | 5 | all PSK |
| `beacons_ch6.pcap` | 6 | 517 | 4 | all PSK |
| `beacons_ch11.pcap` | 11 | 100 | 2 | all PSK |
| `beacons_ch36.pcap` | 36 | 297 | 2 | all PSK |
| `beacons_ch44.pcap` | 44 | 108 | 1 | all PSK |
| `beacons_ch149.pcap` | 149 | 338 | 2 | all PSK |

No beacons on 40, 48, 52-64, 100-144 and 153-165.

Checked: every frame is a beacon sent to broadcast, and every frame's radiotap frequency is
the file's own channel. No client MACs, no data frames, no probe requests.

`esp1_ch1_10min.jsonl`: ESP32-S3 node 1 on channel 1 for 600 s, logged on the board with
`esp32/tools/esp_log.py` (which adds `ts`). 1,738 lines, all valid, 6 BSSIDs. For every BSSID
the ALFA also heard, `akm` and `ie_hash` match the ALFA capture.

Things to know:

- **The 5 GHz capture works on the AWUS1900.** It tunes all 5 GHz channels, including the DFS
  ones (receive only).
- **Check the radiotap frequency, not the file name.** In the first run, another program
  (`airodump-ng -c 36`) held the adapter on channel 36 from 11:22 UTC, so the files for 132-165
  really held channel 36. `iw set channel` still reported success. Those files were deleted and
  the channels re-captured. Only one program may drive the sniffer at a time, and the engine
  should check the radiotap frequency of what it receives.
- `BITS-WILP` has 4 BSSIDs (channels 1, 6, 36, 44) and `BITS-WIFI` has 4 (1, 6, 11), so the
  baseline must learn every BSSID per SSID, on both bands.
- The ESP32 counted 102 deauth/disassoc frames on BITS-WIFI in 10 min (30 of 600 seconds, at
  most 4 in one second). That is normal campus churn, so a deauth-burst rule needs a threshold
  well above it.
- Two nearby APs announce channel 3 and are heard on channel 1 (channel overlap on 2.4 GHz).
  Use the channel from the beacon, not the channel the sniffer was on.
