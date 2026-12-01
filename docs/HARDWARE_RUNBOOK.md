# TwinProof hardware runbook

Repo copy of the Claude Docs runbook (https://claude.ai/artifact/1D3utuS1ANf1mS1JALF487), for offline use
and for Claude Code sessions, which cannot read Claude Docs. The repo copy and the doc say the same thing;
if they ever differ, check the code.

## Handoff for Claude Code (state on 2026-12-01)

- **Done (cloud session, pushed to `main` in `ad9ebf6` and the commit after it):** the app (`backend/`,
  `frontend/`, `lab/`, `deploy/`, `android/`, `start-twinproof.bat`). 42 backend tests pass
  (`cd backend && python -m pytest -q`). Scenarios A, B, C, D, E, F, H, I pass in simulation with no
  alarm on a trusted AP.
- **Not done:** nothing has run on the real board or the Pis yet. Start at setup step 1 below.
- **How Claude Code should work here:** from PowerShell on the Windows laptop, `ssh` resolves
  `twinproof.local` (Git Bash and WSL do not: use `192.168.50.20` there once step 6 is done).
  Never put the board password in a command, file, commit or chat. Ask the user to set up an SSH key once
  (`ssh-keygen -t ed25519`, then
  `type $env:USERPROFILE\.ssh\id_ed25519.pub | ssh arduino@twinproof.local "mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys"`)
  and to type the password themselves at any `sudo` prompt on the board. Raspberry Pi OS gives user `pi`
  passwordless sudo.
- **Steps that need the user's hands:** hotspot, flashing SD cards, cabling, plugging ESP32s and the
  webcam, the Windows UAC prompt in step 7, the phone (step 10), the power-cycle in step 13.
- **Steps that are proven only on hardware** (do these carefully and report real results): hostapd's
  built-in EAP server on Pi OS, MAC cloning on the Pi Wi-Fi chip (profiles `twin-clone`,
  `twin-clone-ch6`), the canary on the UNO Q's `wlan0` (a Pi fallback exists), the phone app on the
  user's phone, and all real detection and confirmation times.
- **Guardrails (CLAUDE.md):** own isolated lab SSIDs only, no deauthentication on hardware (scenario G
  stays simulated), canary uses only `canary_test_user`, generated secrets and certificates never go into
  git (`lab/certs/out`, `lab/bundle` are ignored).
- At the end of each session add a dated line to the team doc's Progress tab or `notes/`.

## What you are building

Every scenario runs on real radios: the Raspberry Pis broadcast the trusted network and the impostors,
and the UNO Q catches them with the AWUS1900 and two ESP32 receivers. The only exception is scenario G
(deauthentication flood), which the lab safety rule keeps in simulation.

No router and no internet are needed at the demo. One Ethernet switch links everything, and every device
has a fixed address on 192.168.50.0/24.

| Part | Job in the demo | Lab address |
| --- | --- | --- |
| Arduino UNO Q | Runs TwinProof: capture, detection, canary, dashboard server, LED matrix | 192.168.50.20 |
| ALFA AWUS1900 (on the UNO Q hub) | Main sniffer, hops channels 1 and 6 every 350 ms | - |
| UNO Q onboard Wi-Fi (wlan0) | Canary: connects to a suspect AP to read its RADIUS certificate | - |
| Pi 5 #1 (`tp-pi1`) | Trusted AP 1: TwinProof_Lab_Ent, WPA2-Enterprise, channel 1, on from boot | 192.168.50.11 |
| Pi 5 #2 (`tp-pi2`) | Impostor: runs every attack profile on command | 192.168.50.12 |
| Pi 5 #3 (`tp-pi3`) | Trusted AP 2 (scenario E), carries ESP32 node 2, spare canary radio | 192.168.50.13 |
| Pi 4 (`tp-pi4`) | Spare impostor (takes over by itself), carries ESP32-S3 node 1 and the webcam, spare canary radio | 192.168.50.14 |
| ESP32-S3 node 1 | Fixed on channel 1: signal strength, beacon count | USB on the Pi 4 |
| ESP32 node 2 (classic) | Fixed on channel 6: signal strength, beacon count | USB on Pi 5 #3 |
| USB webcam | Live view of the bench; still photo saved with each confirmed incident | USB on the Pi 4 |
| Laptop | Dashboard, siren and voice on its speakers, USB link to the phone | 192.168.50.5 |
| Android phone | TwinProof Alarm app: full-screen red alarm, siren, vibration, torch | USB to the laptop |
| Ethernet switch | Links all wired devices | - |

**The camera** plays no part in detection. It shows the bench next to the verdict, and saves a still of
the bench with each confirmed evil twin (shown on the incident page). The Pi 4 streams it over Ethernet
(`http://192.168.50.14:8781/bench.mjpg`, one viewer only: the UNO Q). Without a webcam the Hardware page
shows one yellow line and nothing else changes.

## Things to have on the bench

| Item | Qty | Why |
| --- | --- | --- |
| Unmanaged Ethernet switch, 8 ports, with its adapter | 1 | Links the UNO Q, four Pis and the laptop (6 cables) |
| Ethernet cables, 1 to 2 m | 6 | One per wired device |
| USB-C to Ethernet adapter for the laptop | 0 or 1 | Only if the laptop has no Ethernet port |
| Powered USB-C hub for the UNO Q, with Ethernet | 1 | Carries the AWUS1900 and the board's lab Ethernet |
| USB-C PD charger, 45 W or more, into the hub | 1 | The AWUS1900 draws more than the UNO Q's port gives |
| Official Raspberry Pi 27 W USB-C supply | 3 | Pi 5 boards; weaker supplies limit USB to 600 mA total |
| Raspberry Pi 15 W USB-C supply | 1 | Pi 4 (also powers an ESP32 and the webcam) |
| microSD card, 16 GB or more | 4 | Raspberry Pi OS Lite, 64-bit |
| USB data cables for the ESP32 nodes | 2 | Data cables, short and thick |
| USB data cable, phone to laptop | 1 | The phone's link to the dashboard |
| Power strip | 1 | 8 sockets |

A router is optional: plug its LAN port into the switch, keep its Wi-Fi on channel 11 with another name
(for example TwinProof-Ops); the phone can then join that instead of using USB.

## How everything connects

```
                 [Ethernet switch]
   |        |         |         |         |          |
 UNO Q    Pi5 #1    Pi5 #2    Pi5 #3     Pi 4      Laptop ---USB--- phone
 (.20)    (.11)     (.12)     (.13)      (.14)      (.5)
 hub:               impostor  ESP32 n2   ESP32-S3 n1
 AWUS1900                     (ch 6)     (ch 1), webcam
```

The phone uses its own `127.0.0.1:8080`; `adb reverse` carries that over USB, and the "TwinProof link"
window on the laptop (`deploy/laptop/relay.py`) passes it to 192.168.50.20:8080.

**Bench layout:** Pi 5 #1 (trusted) at the left end, Pi 5 #2 (impostor) at the right end, about 1.5 m
apart, UNO Q and AWUS1900 in the middle. Pi 4 (node 1) near the left, Pi 5 #3 (node 2) near the right.
Webcam points at the impostor. Keep the AWUS1900 at least 30 cm from any Pi antenna.

## One-time setup

About two hours, in this order; each step needs the one before it.

### 1. Internet for setup
Phone hotspot (any name). The laptop and the UNO Q join it now; the Pis from step 2.

### 2. Flash the four Pis
Raspberry Pi Imager, **Raspberry Pi OS Lite (64-bit)**. Settings: hostname `tp-pi1`, `tp-pi2`, `tp-pi3`
(Pi 5s), `tp-pi4` (Pi 4); user `pi` with a password shared in person; Wi-Fi = the hotspot, country
**IN**; SSH enabled. Label each Pi with name, role and address. Boot them.

### 3. Copy TwinProof onto the UNO Q
Laptop: `start-twinproof.bat`, option **6**, enter `twinproof.local`. It packs the backend, dashboard and
lab files and unpacks them in `~/twinproof` on the board. (Alternatively `git clone` this repo on the board.)

### 4. Install on the UNO Q
```bash
ssh arduino@twinproof.local
cd ~/twinproof
bash lab/make_lab_bundle.sh
sudo bash deploy/unoq/install.sh
```
- `make_lab_bundle.sh`: lab certificates (real RADIUS and rogue, same names), random agent token and
  dummy canary password, and `lab/bundle` for the Pis. Never committed.
- `install.sh`: packages, copies to `/opt/twinproof`, writes secrets and the certificate pin into
  `/etc/twinproof/twinproof.yaml`, starts the `twinproof` service, then prints the team services.
  **twinproof-monitor** and **twinproof-udp-forward** must say enabled, and the LED relay app must be the
  App Lab default. If not: `arduino-app-cli properties set default ~/ArduinoApps/twinproof-alert`.

Do not run `lab-network.sh` yet: the Pis copy the bundle from the board over the hotspot first.

### 5. Install each Pi
On every Pi (`ssh pi@tp-pi1.local`, and so on):
```bash
scp -r arduino@twinproof.local:twinproof/lab/bundle ~/lab-bundle
sudo bash ~/lab-bundle/install.sh --packages
```
Then the line for that Pi:

| Pi | Command |
| --- | --- |
| tp-pi1 (Pi 5 #1) | `sudo bash ~/lab-bundle/install.sh --role trusted --ip 192.168.50.11 --default trusted-ent` |
| tp-pi2 (Pi 5 #2) | `sudo bash ~/lab-bundle/install.sh --role twin --ip 192.168.50.12` |
| tp-pi3 (Pi 5 #3) | `sudo bash ~/lab-bundle/install.sh --role trusted2 --ip 192.168.50.13 --esp` |
| tp-pi4 (Pi 4) | `sudo bash ~/lab-bundle/install.sh --role twin --ip 192.168.50.14 --esp --camera` |

Five seconds after it finishes the Pi moves to its fixed Ethernet address and hands its Wi-Fi to the lab
agent, so the SSH session drops (expected). Pi 5 #1 broadcasts TwinProof_Lab_Ent from then on.

### 6. Move the UNO Q to the lab network
```bash
sudo bash ~/twinproof/deploy/unoq/lab-network.sh
```
Hub Ethernet becomes 192.168.50.20, saved Wi-Fi stops auto-joining, wlan0 is freed for the canary.
The session drops after 5 s.

### 7. Wire the bench, connect the laptop
Cable as above, laptop into the switch, `start-twinproof.bat` option **2**: it offers the address
192.168.50.5 for the laptop's Ethernet (approve the Windows prompt), checks the board and the four Pis,
opens the **TwinProof link** window (keep it open) and the dashboard at `http://127.0.0.1:8080`.
SSH from now on: `ssh arduino@192.168.50.20`, `ssh pi@192.168.50.11` to `.14`.

### 8. ESP32 nodes
No reflashing. Node 1 (ESP32-S3) into the Pi 4, node 2 (classic) into Pi 5 #3 (ends its brownouts).
On each Pi: `systemctl status twinproof-esp-forward` shows forwarding to `192.168.50.20:5005`.
Sensor A turns green within seconds; Sensor B (channel 6) only once something broadcasts on channel 6.
Node 1 also works on the UNO Q hub; if the team's `twinproof-esp@ttyACM0` service holds the port, the
engine leaves it alone and reads that node from UDP 5005.

### 9. Webcam
Into the Pi 4. Within about 10 s the Operations page camera panel shows the bench. Do not open the
camera's own address in a browser during the demo.

### 10. Alarm phone
Install `android/TwinProof-Alarm.apk` (1.2). USB debugging on. Laptop needs `adb` (Google SDK
Platform-Tools on PATH). Plug in, run `start-twinproof.bat` option **2** again (it runs `adb reverse`).
In the app, every **Ready to alarm** item must say Done. Tap **Red, from the server**: the phone goes red
and shows the round trip in ms.

### 11. Self-tests
- Each Pi: `sudo python3 /opt/twinproof-lab/twinproof_lab_agent.py --selftest` ends with
  SELFTEST PASSED (run before learning the baseline; Trusted AP 1 restarts during it).
- Board: `python3 /opt/twinproof/deploy/unoq/preflight.py` ends with READY.
- LED matrix: Live demo page > **Test alert**: the matrix shows ! for 4 seconds, then the tick again.

### 12. Learn the baseline
Live demo page: **Reset lab**, then **Learn baseline (25 s)** with only Trusted AP 1 on. Then run A once.

### 13. Reboot test
Everything off at the wall and back on. After about two minutes the preflight must say READY again with
no touching. Proves services, fixed addresses and the LED relay come back by themselves.

## How a scenario runs

1. **Reset (about 5 s):** impostor and Trusted AP 2 stop on every Pi, Trusted AP 1 restarts, 3 s for old
   beacons to die out; live state cleared, baseline kept.
2. **Baseline:** learned for 25 s if Trusted AP 1 is not in it yet.
3. **Inject:** the impostor Pi starts the scenario's AP profile (hostapd needs 2 to 5 s). If it cannot,
   the Pi 4 takes over and the dashboard says so.
4. **Detect:** verdict usually within a second of the first beacon.
5. **Verify (D):** the canary compares the suspect's RADIUS certificate with the pinned one.
6. **Score:** pass or fail with measured times goes to the Validation page.

| Level | Dashboard | LED matrix | Laptop speakers | Phone |
| --- | --- | --- | --- | --- |
| Normal | Green, VERIFIED | Tick | Silent | Verified |
| Suspicious | Blue, SUSPECT, evidence | !, slow blink | Two tones, then a spoken warning | Blue full screen, short double tone |
| Confirmed evil twin | Red, EVIL TWIN | X, fast blink | 4 s siren, then spoken alert | Full-screen red, siren, vibration, torch until acknowledged |
| Acknowledged | Who acknowledged | Keeps the level | "Alert acknowledged." | Siren stops |
| Resolved (gone 30 s) | Green | Tick | "Incident resolved" | "Back to normal" |

Laptop sound: press **Voice on**, then click the page once (browsers need a click).

## Every scenario

| ID | Team plan | What the Pis do | Expected verdict | Time in simulation |
| --- | --- | --- | --- | --- |
| A | - | Trusted AP 1 only | Normal for 20 s | 20 s watch |
| B | C (part 1) | Same name and security, own BSSID, rogue certificate | Suspicious (canary then confirms) | under 1 s |
| C | A | Same name, open network | Suspicious (security downgrade) | under 1 s |
| D | C | As B; the canary checks it | Confirmed (certificate mismatch) | under 1 s, confirmed 3 s later |
| I | B | Same name, WPA2-Personal | Suspicious (different trust model) | under 1 s |
| E | - | Trusted AP 2 joins on channel 6 | Both normal | 20 s watch |
| F | D2 | Clone of Trusted AP 1's BSSID, same channel | Confirmed (two clocks) | 9 to 15 s |
| H | D1 | Clone of the BSSID, channel 6 | Suspicious at once, then confirmed | about 9 to 16 s |
| G | - | Simulated deauthentication flood | Suspicious | simulation only |

G on hardware is refused: switch the Live demo page to **Simulated RF**, run G, switch back.

If a scenario fails:
- Impostor not heard within 45 s: check the Test lab rows on the Hardware page; the spare should have
  taken over.
- D stays Suspicious: the canary row says which radio it used and why. If wlan0 misbehaves, set
  `canary: backend: pi` in `/etc/twinproof/twinproof.yaml` and restart `twinproof`.
- F or H not confirmed in 60 s: make sure nothing else uses the AWUS1900 and its channel changes on the
  Hardware page.

## Demo day

60 minutes before: power on switch, Pis, UNO Q hub charger, laptop. Laptop on mains, no sleep, Do not
disturb on, updates paused. `start-twinproof.bat` option 2. Hardware page all green (grey = not used).
Phone on USB, battery over 60%, Ready to alarm all Done. Voice on + one click. Nothing else on the
AWUS1900 (no `capture_beacons.py`, `airodump-ng`, tcpdump). Rehearse A and D, then **Reset lab**.

Run order: A, B, D (acknowledge on the phone), C, I, E, F, H, then the Validation page.

During the demo: do not touch the UNO Q hub. A failed Pi is replaced automatically. "Reconnecting"
recovers within seconds. If hardware cannot be recovered, switch to **Simulated RF** and say so plainly.

## Troubleshooting

| Symptom | Check | Fix |
| --- | --- | --- |
| Dashboard does not open | Link window open? `curl http://192.168.50.20:8080/api/health` | Option 2 again. Board: `sudo systemctl restart twinproof`, `journalctl -u twinproof -n 80` |
| AWUS1900 missing | `lsusb` shows 0bda:8813, `lsmod \| grep rtw88` | Re-seat, check the hub charger; rebuild rtw88 after a kernel update (team doc) |
| No protected beacons | Test lab row for Trusted AP 1; channel changing on Hardware page | `sudo systemctl restart twinproof-lab-agent` on Pi 5 #1; stop other capture programs |
| Test lab row red | `ping 192.168.50.1x` | Power and cable; `systemctl status twinproof-lab-agent` |
| Profile fails to start | `--selftest` on that Pi | Read hostapd's error; `sudo rfkill unblock wlan`; reinstall from the bundle |
| Sensor searching | `systemctl status twinproof-esp-forward` on its Pi | Re-plug; Sensor B waits for channel 6 traffic |
| Canary: no radio | Hardware page canary row | `lab-network.sh` again on the board; free Pi 5 #3 or the Pi 4 |
| LED matrix unchanged | `systemctl status twinproof-udp-forward`; `arduino-app-cli app ps` | `arduino-app-cli app start ~/ArduinoApps/twinproof-alert` |
| No camera frames | `systemctl status twinproof-camera`, `ls /dev/v4l/by-id/` on the Pi 4 | Re-plug; close any tab on the camera address |
| Phone not connected | App top bar; `adb devices` | Re-plug, accept the prompt, option 2 again |
| Laptop silent | Button reads "Voice on: click anywhere" | Click the page; volume up |
