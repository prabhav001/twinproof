# Member 1 work log

Running notes, newest at the bottom. The team doc's Progress tab gets the short version;
this file keeps the step-by-step detail. Times are local (IST) unless marked UTC.

## 2026-11-25

- **Alert relay (task 1).** Found the App Lab alert test (`board/alert_test/`, untracked). Board
  copy `~/ArduinoApps/blink-led-3-stated` is the verified small-LED version; the laptop copy had
  the untested matrix sketch. Wrote the UDP 5006 relay (`python/main.py`): JSON
  `{"state": ...}` -> `Bridge.call("set_state", 0|1|2)`, drops anything else, re-sends every 5 s.
- App Lab runs the Python side in Docker and `app.yaml ports:` only publishes TCP, so UDP never
  arrived. Added `board/forwarder/` (host systemd service, UDP 5006 -> container IP).
  Installed by the user (sudo). Tested from laptop and 127.0.0.1: all states relayed, bad
  packets dropped. Matrix icons confirmed by eye.
- **ESP32 sniffer (task 3).** Wrote `esp32/sniffer/` with the parser in `beacon_parse.h`; checked
  against Scapy on 2,466 sample beacons + 10 synthetic: all fields identical.
- Toolchain: arduino-cli 1.6.0 (checksum verified) + ESP32 core 4.0.0 on the laptop (2.3 GB;
  campus Wi-Fi kept resetting GitHub, finished with resumable curl + dl.espressif.com mirror,
  all SHA-256 checked). Core 4.x has no `mbedtls/sha256.h` -> used `SHA256Builder`.
- Board: Debian `esptool` 4.7.0 installed by the user; needs `--no-stub`.
- Node 1 (ESP32-S3, `/dev/ttyACM0`) flashed from the board; output matches the ALFA.
- **Captures.** AWUS1900 20 s on 28 channels (2.4 + 5 GHz) with `capture/capture_channels.sh`,
  ESP32 node 1 logged 10 min on ch 1. A stray `airodump-ng -c 36` (someone else's, on a campus
  BSSID) held the ALFA on ch 36 from 11:22 UTC; 132-165 re-captured after it was stopped.
  Results in `samples/2026-11-25/`. 5 GHz test passed.

## 2026-11-26

- Second sniffer board is a **classic ESP32** (ESP32-D0WD-V3) behind a CP2104, seen as
  `/dev/ttyUSB0`. Sketch now builds for both chips. Node 2 compiled for ch 6.
- Board went offline (power cycle; laptop and board both changed addresses). Not at .243 or
  192.168.50.20; 172.16.63.119 turned out to be an Ubuntu 22.04 machine (different host key), not
  the board. The board password was typed into it by mistake -> change it (`passwd`).
- Subnet sweep of 172.16.63.0/24 (on the user's word that it is the lab): 44 hosts, 12 with SSH,
  none the board. It looks like a shared campus network (managed switches at .1-.3, servers, a
  Windows PC). Stopped sweeping until the lab subnet is confirmed.
- Board found on the lab cable via `twinproof.local` (Windows' own ssh resolves it; Git Bash does
  not). It is `192.168.50.20`.
- Reboot check: forwarder came back; alert app did not (no App Lab default app). Set it:
  `arduino-app-cli properties set default ~/ArduinoApps/twinproof-alert`. Relay works.
- Node 2 flashed from the board (130 s, verified) but **browns out on hub power**
  (`Brownout detector was triggered`, ~4 resets/s when Wi-Fi starts). Kernel also logged the
  ALFA briefly disconnecting at boot, so the hub's power is tight. Node 1 is fine.
- Laptop power test for node 2: Windows sees the CP2104 but has no driver (status Error, no COM
  port). Tried to download the Silicon Labs CP210x Universal Windows Driver (v11.6.0) for the
  user: the silabs.com CDN answers scripted downloads with "Access Denied" (bot protection, not
  bypassed), and the app's built-in browser cannot save files. The user downloads it in their own
  browser from silabs.com > CP210x USB to UART Bridge VCP Drivers > Downloads, or gets it from
  Windows Update > Optional updates.
- User downloaded `CP210x_Universal_Windows_Driver.zip` (0.28 MB, SHA-256 6d925947...). Checked:
  every `silabser.sys` is validly signed by Silicon Laboratories Inc., and `silabser.cat` by
  Microsoft Windows Hardware Compatibility Publisher (WHQL). The .inf lists `VID_10C4&PID_EA60`
  (our CP2104). Install = `pnputil /add-driver ...\silabser.inf /install` in an admin PowerShell.
- User installed it; node 2 appeared as **COM6** ("Silicon Labs CP210x USB to UART Bridge").
- **Node 2 on laptop USB power works:** 37 valid JSON lines in 12 s, 0 brownout resets, `src` esp2,
  `ch` 6, 3 BSSIDs (BITS-WILP, Smart TV, DIRECT-96-HP). `akm` and `ie_hash` match the ALFA
  channel-6 capture from 2026-11-25 for all three. **Conclusion: the brownout is the hub's power,
  not the board or the firmware.** On the UNO Q, node 2 needs its own 5 V supply (or a stronger
  powered hub); if powered separately without a data link, use GPIO 17 -> D0.

## 2026-11-27

- Checked Member 1's work against the guide's "Done when" list. Open: node 2 on the UNO Q (power),
  ESP32 lines to UDP 5005 (only logged to file so far), wiring photo / Serial1 bench test, and the
  commits were only local.
- Merged the team branch `origin/main-mu3x13` (Team workflow section in CLAUDE.md, `hardware/`
  pin list and the `pin_check` bench-test sketch) into `alert-relay`. README conflict: kept the
  newer hardware rows. Updated the README status table and tree, and `hardware/README.md` for the
  classic ESP32 on `/dev/ttyUSB0` and the hub power result.
- Pushed everything to GitHub on `main-mu3x13`, the team's shared branch, and `alert-relay` as a
  backup. Then, on the user's request, fast-forwarded GitHub's `main` to the same commit, so
  `main` and `main-mu3x13` now match.
- Lab plan (from the user, not yet confirmed with Member 3): 2 Raspberry Pi 5 as the real APs and
  1 as the evil twin, instead of the lab routers in the docs. Open points: where FreeRADIUS and
  DHCP run, an Ethernet switch, and whether the Pi's onboard Wi-Fi can clone a BSSID (D1/D2).
- **ESP32 lines to UDP 5005.** `esp32/tools/esp_log.py` can now send each Observation to
  `--udp HOST:PORT` (repeatable) as well as `--out`; it waits for a missing port, reopens after an
  unplug or reset, warns when a port goes quiet, and logs totals on SIGTERM. `--out` now appends.
  Added `twinproof-esp@.service` (one per node: `@ttyACM0`, `@ttyUSB0`) and `udp_count.py` (test
  listener). WSL test with a pty fed 200 lines of the node 1 log + noise + an unplug/replug: 200/200
  arrived in order with `ts`, 4 bad lines dropped, reconnect worked.
- Board unreachable at the time (twinproof.local did not resolve, 192.168.50.20 timed out; laptop
  on campus Wi-Fi only), so the board test and service install wait for it.

## 2026-12-01

- Board located without scanning. Its Ethernet cable is plugged into the network, not the laptop.
  The laptop is on BITS-WILP Wi-Fi (172.16.63.118). `twinproof.local` resolves only to an IPv6
  link-local address (fe80::cba0:9a0c:5e92:8a09), and SSH over it works with the known host key.
  The board's only IPv4 is still the static 192.168.50.20 on `enx...`. `wlan0` has no IPv4
  address. Declined a sweep of 172.16.63.0/24 (campus network, see guardrails).
- Reboot check for the alert app passed: board up 34 min, `twinproof-alert` container up 33 min,
  default app = TwinProof Alert, matrix showed the NORMAL tick by itself. (Board clock still says
  2026-11-26: no NTP while offline.)
- Node 1 plugged into the UNO Q hub: red LED on but no USB device at all (`lsusb`, no
  `/dev/ttyACM0`, no kernel message). Suspect a charge-only cable or hub port. Checked on the
  laptop instead (pyserial in `.venv`, DTR+RTS on, 10 s read; esptool 5.3.1 from the Arduino15
  ESP32 package for chip info). Three boards:
  - ESP32-S3, MAC cc:8d:a2:0c:9e:28, COM8: **node 1**, 39 valid lines in 10 s, esp1, ch 1. OK.
  - Classic ESP32 behind CP210x, COM6: **node 2**, 14 valid lines after the port open reset it,
    esp2, ch 6, no brownout on laptop power. OK.
  - ESP32-S3 (rev v0.2, 16 MB flash, 8 MB PSRAM), MAC cc:8d:a2:0c:65:b4, COM7: **spare**. Silent
    even after a reset; app at 0x10000 is an Arduino build but `verify-flash` against node 1's
    image fails. Not running our sniffer. Not flashed.
- **Three ESP32 nodes** (user's decision): the spare S3 (MAC ...65:b4) is now **node 3, channel
  11**, `esp3`. Built on the laptop (`-DNODE=3 -DCHANNEL=11`, `build\node3`) and flashed from the
  laptop with esptool 5.3.1 (write-flash 0x0 merged image, 17 s, hash verified). Output after
  flashing: 14 valid lines in 12 s, src esp3, ch 11, 2 BSSIDs. No backup of the spare's old
  program: every large `read-flash` over its native USB failed (`No more data to read`), short
  commands worked. The first replacement cable was charge-only (no USB device at all).
- Docs updated for three nodes: `esp32/README.md` (node table with MACs, laptop flashing),
  `CLAUDE.md` (sniffing split, ESP32 nodes). To do: two S3s both show as `ttyACM*` on the board,
  so the boot service should use `/dev/serial/by-id/` names; the hub needs room and power for
  three nodes (node 2 still browns out on hub power).

## 2026-12-01 (afternoon): TwinProof installed on the UNO Q

- Board online over the phone hotspot: `wlan0` on "vivo T1 5G", 10.103.0.2/24, default route via
  wlan0; `lab-eth` still 192.168.50.20. `curl -I https://deb.debian.org` = HTTP/2 200 (a first
  run printed nothing; the rerun worked). Host key matched, no prompt.
- `~/twinproof` on the board = git checkout of GitHub `main` at `aa31b36` (first copied with
  `git archive`, then `git init` + fetch + checkout in place; generated certs and secrets are
  git-ignored and stayed). Laptop `main` fast-forwarded to `aa31b36` too.
- `bash lab/make_lab_bundle.sh`: exit 0, certs + `lab-secrets.env` + `lab/bundle`.
- `sudo bash deploy/unoq/install.sh` (via `~/tp-board-setup.sh`, log in `~/tp-board-setup.log`):
  exit 0. 20 packages (starlette, uvicorn, numpy and deps). `twinproof` enabled/active, live mode,
  port 8080, `/api/health` ok, tcpdump on `wlx00c0cab6988c`. `twinproof-monitor` and
  `twinproof-udp-forward` enabled/active. App Lab default: TwinProof Alert.
- ESP32: `esp_log.py` -> `/usr/local/bin`, `twinproof-esp@.service` -> `/etc/systemd/system`.
  No instance enabled: no ESP32 plugged in (no ttyACM/ttyUSB, nothing in lsusb).
- Node 3 added by hand to `/etc/twinproof/twinproof.yaml` (esp32-c, esp3, ch 11, [1.5, 2.6]),
  `twinproof` restarted and healthy.
- Only line-ending differences between `/opt/twinproof` and the checkout (`pytest.ini`,
  `requirements.txt`, CRLF from the Windows archive; not used at runtime).
- Not on GitHub: the cloud session's node 3 / dashboard / buzzer edits, and local commit
  `86cdf5e` on `alert-relay`. After they are pushed: `git pull` and re-run install.sh on the board.
- Not run: `lab-network.sh`.
