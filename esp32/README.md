# ESP32 sniffer nodes (Member 1, Step 4)

Three ESP32 boards add RSSI from extra spots: **node 1 (ESP32-S3) on channel 1, node 2 (classic
ESP32) on channel 6** (the two lab AP channels) **and node 3 (ESP32-S3) on channel 11**, the
third non-overlapping 2.4 GHz channel, so a twin parked off the lab channels is still heard.
Each listens on its one channel in promiscuous mode. That is
receive only; it never transmits. Once a second it prints one JSON line per access point,
at 115200 baud.

## Output

```json
{"src":"esp1","bssid":"AA:BB:CC:00:11:22","ssid":"TwinProof_Lab_Ent","ch":1,"akm":"8021X",
 "seq":1042,"tsf":912345678901,"ie_hash":"3f9a0c1d2e4b5a69","rssi":-48,"beacons":10,"deauth":0}
```

- Same fields as the Observation in the Member 2 guide, **except `ts`**. The ESP32 has no
  clock, so the reader stamps each line when it arrives.
- `ch` is the channel the AP announces in its beacon. A channel-1 node can hear a channel-2
  AP, and the line then says `"ch":2`.
- `akm`, `ie_hash`, `ssid`, `seq` and `tsf` are computed the same way as Member 2's Scapy
  parser, so ESP32 lines and ALFA lines for the same AP agree (tested, see below).
- A line for a BSSID heard only through deauth/disassoc that second has `"rssi":null` and
  `"beacons":0`. If no beacon has ever been heard from it, the line has no ssid, ch or akm.
- Lines starting with `#` are status messages, not JSON. Skip them, and skip any line that
  does not parse, such as boot noise.
- **Data handling:** only beacons are parsed. Deauth and disassoc frames are only counted per
  BSSID; the client address is never read, stored or printed. Data frames and probe requests
  are filtered out by the radio.
- **Limits:** up to 48 BSSIDs at once; a BSSID not heard for 30 s is forgotten. If the table
  fills, a `# table full` line is printed.

## Files

- `sniffer/sniffer.ino`: the sketch. Set `NODE` and `CHANNEL` at the top for each board.
- `sniffer/beacon_parse.h`: frame parsing (plain C++, also used by the laptop test).
- `test/parse_test.cpp`, `test/check_parser.py`: laptop test of the parser against Scapy.
- `tools/esp_log.py`: board-side reader, sends Observations to UDP 5005 and/or a file.
- `tools/twinproof-esp@.service`: boot service, one copy per node.
- `tools/udp_count.py`: test listener for UDP 5005.
- `tools/esp_serial_out.ps1` + `tools/esp_stdin_udp.py`: bridge for a node plugged into the
  Windows laptop (COM port → ssh → UDP 5005 on the board). See "Node on the laptop" below.

## Laptop test of the parser (no board needed)

```powershell
g++ -std=c++17 -O1 -Wall -o parse_test.exe esp32/test/parse_test.cpp
```
```powershell
.venv\Scripts\python esp32/test/check_parser.py .\parse_test.exe samples/beacons_ch1.pcap samples/beacons_ch6.pcap samples/beacons_ch11.pcap
```

Result on 2026-11-25: all 2,466 beacons in the three samples, plus 10 synthetic beacons
(802.1X, open, WPA1, SAE, transition mode, odd SSIDs) and a deauth and a disassoc frame,
gave the same bssid, ssid, ch, seq, tsf, akm and ie_hash as Scapy. The guide's own Scapy
`ie_hash` gives the same hashes too.

Finding: 23 beacons from two phone-hotspot BSSIDs have a cut-short last element. Scapy still
counts that element in the ie_hash, so the sketch does too.

## Build and flash (laptop builds, board flashes)

The ESP32 stays plugged into the UNO Q hub, where Linux sees node 1 as `/dev/ttyACM0` and node 2
as `/dev/ttyUSB0`. The laptop compiles; the board flashes and reads it. That way no cables move.

**Laptop tools:** `arduino-cli` 1.6.0 in `%LOCALAPPDATA%\Programs\arduino-cli` and the ESP32
board package `esp32:esp32` 4.0.0 (about 2.3 GB of downloads, all checked against their published
SHA-256). Node 1 is on the ESP32-S3's native USB port, which is why its build needs **USB CDC On
Boot enabled**; without it nothing appears on `/dev/ttyACM0`. Node 2's CP2102 needs no such option.

| | Node 1 | Node 2 | Node 3 |
| --- | --- | --- | --- |
| Chip | ESP32-S3 (rev v0.2), 16 MB flash, 8 MB PSRAM | classic ESP32 (ESP32-D0WD-V3, rev v3.1), 16 MB flash | ESP32-S3 (rev v0.2), 16 MB flash, 8 MB PSRAM |
| MAC | `cc:8d:a2:0c:9e:28` | (CP210x serial `02D734E9`) | `cc:8d:a2:0c:65:b4` |
| USB on the board | native USB, `/dev/ttyACM0` | CP2102 USB-serial chip, `/dev/ttyUSB0` | native USB, `/dev/ttyACM*` (number depends on plug order) |
| FQBN | `esp32:esp32:esp32s3:USBMode=hwcdc,CDCOnBoot=cdc` | `esp32:esp32:esp32` | same as node 1 |
| Build flags | none (defaults NODE 1, CHANNEL 1) | `--build-property "compiler.cpp.extra_flags=-DNODE=2 -DCHANNEL=6"` | `--build-property "compiler.cpp.extra_flags=-DNODE=3 -DCHANNEL=11"` |
| esptool | `--chip esp32s3 -p /dev/ttyACM0` | `--chip esp32 -p /dev/ttyUSB0 -b 460800` | `--chip esp32s3` |
| Serial1 to UNO Q D0 (optional) | TX GPIO 17, RX GPIO 18 | TX GPIO 17, RX GPIO 16 | TX GPIO 17, RX GPIO 18 |

Two ESP32-S3 nodes both appear as `ttyACM*` on the board, and the number follows plug order.
Tell them apart by USB serial number (the MAC above), for example with stable names from
`/dev/serial/by-id/`.

**Flashing from the laptop also works** (2026-12-01, node 3): the `esptool` 5.3.1 in
`%LOCALAPPDATA%\Arduino15\packages\esp32\tools\esptool_py\5.3.1\` needs no `--no-stub`.
`write-flash 0x0 build\node3\sniffer.ino.merged.bin` took 17 s, hash verified. Large
`read-flash` transfers over the S3's native USB failed every time (`No more data to read`),
while short commands worked.

1. Compile on the laptop (node 1 shown; for node 2 use the FQBN and build flags from the table):

```powershell
& "$env:LOCALAPPDATA\Programs\arduino-cli\arduino-cli.exe" compile --fqbn esp32:esp32:esp32s3:USBMode=hwcdc,CDCOnBoot=cdc --output-dir build\node1 esp32/sniffer
```

2. Copy the merged image to the board and flash it. `--no-stub` is needed because Debian's
   `esptool` 4.7.0 package leaves out the stub flasher. It takes about 1 minute:

```powershell
scp build\node1\sniffer.ino.merged.bin arduino@<board-ip>:/tmp/sniffer.bin
```
```powershell
ssh arduino@<board-ip> "esptool --chip esp32s3 -p /dev/ttyACM0 --no-stub write_flash 0x0 /tmp/sniffer.bin"
```

3. Watch the output on the board:

```bash
stty -F /dev/ttyACM0 115200 raw -echo -hupcl
cat /dev/ttyACM0
```

Core 4.x note: `mbedtls/sha256.h` no longer exists there, so the sketch hashes with the core's
`SHA256Builder` (Hash library).

## Results (2026-11-25, node 1 on channel 1, board on campus Wi-Fi)

- Flashed from the board: 4 MB image written and hash-verified in 52 s.
- 12 s of output: 36 lines, all valid JSON, 3 BSSIDs per second (BITS-WILP, BITS-WIFI x2), 7-10
  beacons per AP per second, no client MACs.
- Compared with the ALFA sample capture from 2026-11-23 (parsed by Scapy), the two BSSIDs present
  in both gave the same `ssid`, `ch`, `akm` and `ie_hash`. The third BSSID was not in that sample.
- 10-minute log (`samples/2026-11-25/esp1_ch1_10min.jsonl`, logged with `tools/esp_log.py`):
  1,738 lines in 600 s, all valid JSON, 6 BSSIDs, `akm`/`ie_hash` equal to the ALFA for every
  BSSID both heard, 102 deauth/disassoc counted on BITS-WIFI (normal churn, at most 4 a second).
- Node 2 (2026-11-26): classic ESP32 on `/dev/ttyUSB0`, compiled for channel 6 (952 KB, no
  warnings) and flashed from the board (4 MB at 460800 baud in 130 s, hash verified). **It does
  not run on hub power:** it resets about 4 times a second with `Brownout detector was triggered`
  as soon as its Wi-Fi radio starts. The UNO Q's one USB-C port feeds the AWUS1900, the Ethernet
  adapter and both ESP32s; node 1 (S3) copes, node 2 does not. Fix with power, not code: a
  separate USB charger (5 V, 1 A or more) or a powered hub, and a short, thick USB cable. Do not
  disable the brownout detector.
- Both nodes plugged in together (2026-11-26): node 1 kept working (45 lines in 15 s) while node 2
  was browning out.
- Node 2 on laptop USB power (2026-11-26, COM6): 37 valid lines in 12 s, no brownouts, `ch` 6,
  3 BSSIDs, and `akm`/`ie_hash` equal to the ALFA channel-6 capture for all three. So the firmware
  is fine and the hub's power is the problem. On Windows the CP2104 needs the Silicon Labs CP210x
  Universal Windows Driver (11.6.0, WHQL-signed); Linux has the driver built in.
- Not done yet: both nodes running together on the UNO Q (node 2 needs its own power), and a run
  in the lab.

## Sending the lines to the engine (UDP 5005)

`tools/esp_log.py` (stdlib only) reads one node's serial port, adds `ts` on arrival, skips `#`
lines and anything that is not a JSON object with a `bssid`, and passes each Observation on:

- `--udp 127.0.0.1:5005`: one UDP datagram per Observation (JSON, UTF-8). This is how Member 2's
  engine gets ESP32 data live. `--udp` can be given more than once, for example to also send to
  a laptop running the engine during development.
- `--out FILE`: appends one Observation per line (JSON Lines), as for the sample logs.
- If the port is missing, unplugged or the ESP32 resets, it waits and reopens it (every 2 s).
  It warns once if an open port goes quiet for 10 s, prints a status line every 60 s, and
  prints its totals when stopped.

```bash
python3 esp_log.py --port /dev/ttyACM0 --udp 127.0.0.1:5005                 # live
python3 esp_log.py --port /dev/ttyACM0 --out esp1_ch1.jsonl --duration 600  # a log file
```

**Hardware:** each node plugged into the UNO Q by USB with a data link (node 1 `/dev/ttyACM0`,
node 2 `/dev/ttyUSB0`). A node on a plain USB charger has no data link to the board, so for
node 2 use a powered USB hub with its own adapter (power and data), or the GPIO 17 → D0 wire
(that path needs MCU-side code, not written yet).

**Boot service** (`tools/twinproof-esp@.service`): one copy per node, named after the device.
Install once (needs sudo), from the laptop:

```powershell
scp esp32/tools/esp_log.py esp32/tools/udp_count.py esp32/tools/twinproof-esp@.service arduino@<board-ip>:~/
```
```powershell
ssh -t arduino@<board-ip> "sudo install -m 755 ~/esp_log.py /usr/local/bin/ && sudo install -m 644 ~/twinproof-esp@.service /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now twinproof-esp@ttyACM0.service && systemctl status --no-pager twinproof-esp@ttyACM0.service"
```

Node 2, once it has proper power: `sudo systemctl enable --now twinproof-esp@ttyUSB0.service`.
Logs: `journalctl -u 'twinproof-esp@*' -f`.

**Only one program can read a serial port.** Stop the node's service before flashing it or
reading it by hand (`sudo systemctl stop twinproof-esp@ttyACM0`), and start it again after.

**Test listener** (`tools/udp_count.py`) stands in for the engine and counts what arrives per
`src`. Run it on the board while the engine is not running: `python3 ~/udp_count.py --seconds 20`.

Tested 2026-11-27 in WSL with a fake serial port fed 200 lines of node 1's 10-minute log plus
boot noise, a status line and a half line: all 200 arrived over UDP in order with `ts`, the 4 bad
lines were dropped, a missing port was waited for, and after an "unplug" it reopened the port and
carried on. Not yet tested on the board.

### Node on the laptop (bridge over ssh)

When a node is plugged into the Windows laptop instead of the board or a Pi, pipe its lines to the
board. `esp_serial_out.ps1` reads the COM port (no pyserial needed). `esp_stdin_udp.py` runs on the
board, adds `ts` on the board's clock, drops junk lines and sends each Observation to UDP
127.0.0.1:5005. It works over any ssh link, including IPv6 link-local `twinproof.local`.

```powershell
[System.IO.Ports.SerialPort]::GetPortNames()          # find the port (close the serial monitor first)
pwsh -NoProfile -File esp32\tools\esp_serial_out.ps1 -Port COM7 -Dtr | ssh arduino@twinproof.local "python3 -u ~/twinproof/esp32/tools/esp_stdin_udp.py"
```

Use `-Dtr` for an ESP32-S3 on native USB (nodes 1 and 3). Leave it off for node 2 (CP210x). The
board prints `sent N to 127.0.0.1:5005 ... src ['esp3']` every 10 s, and the node's sensor turns
green on the dashboard's Hardware page. It stops when the laptop sleeps, the node is unplugged or
ssh drops. It is for bench tests; in the demo the nodes sit on a Pi or the board.

Tested 2026-12-01: node 3 on the laptop (COM7), engine on the board in live mode. Sensor C showed
Working (connected via UDP). If a sensor stays "searching" while the bridge reports lines sent,
check that the engine listens: `ss -uln | grep 5005` on the board. Once, after a mode switch, it did
not; switching to simulated and back to live fixed it.

Node 2: the hub has few ports, so node 2 is flashed by unplugging node 1 and plugging node 2 in
(node 2 then shows up as `/dev/ttyUSB0`). In the final setup both must run at once: either two hub
ports, or power one node from a USB charger and wire its TX (GPIO 17) to the UNO Q's D0.
