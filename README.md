<div align="center">

# 🛰️ TwinProof

### An edge Wi-Fi *evil twin* guard that doesn't just spot the clone, it **tests** it.

![status](https://img.shields.io/badge/status-prototype%20in%20progress-orange?style=for-the-badge)
![board](https://img.shields.io/badge/board-Arduino%20UNO%20Q-00979D?style=for-the-badge&logo=arduino&logoColor=white)
![python](https://img.shields.io/badge/python-3-3776AB?style=for-the-badge&logo=python&logoColor=white)
![scope](https://img.shields.io/badge/testing-isolated%20lab%20only-critical?style=for-the-badge)

**IIITB COMET Foundation × Qualcomm Hackathon 2026** · Problem Statement 02, Wi-Fi Security
**WILP PTC Lab, BITS Pilani**

</div>

---

## 💡 The idea

An **evil twin** is a rogue access point that copies the name of a real one so devices connect to it and hand over passwords or traffic. Most tools either *watch* for duplicate names (and cry wolf on every campus with several real APs) or *check certificates* (which only helps on Enterprise networks, and only once you already know which AP to check).

TwinProof does both halves, on one cheap board:

> **Learn what's real → watch for what deviates → safely test the suspect → explain the verdict with evidence.**

| | Typical monitor | Typical cert check | **TwinProof** |
|---|:---:|:---:|:---:|
| Finds suspects | name-based, noisy | ❌ | ✅ against a **learned baseline** |
| Proves a suspect is fake | ❌ | ✅ Enterprise only | ✅ active **canary** test |
| Handles open / shared-password networks | ❌ | ❌ | ✅ handshake and fingerprint checks |
| Explains *why* | rule code | pass/fail | ✅ plain-English evidence per verdict |
| Runs on | vendor controller | client | **one edge board** |

---

## 🔄 How it works

```mermaid
flowchart LR
    subgraph SENSE["📡 Sense"]
        A["AWUS1900<br/>main sniffer"]
        E1["ESP32-S3 node 1<br/>channel 1"]
        E2["ESP32 node 2<br/>channel 6"]
    end

    subgraph BRAIN["🧠 UNO Q (Linux)"]
        P["Capture parser"]
        L["LEARN<br/>baseline of real APs"]
        W["WATCH<br/>rules, flag under 10 s"]
        C["VERIFY<br/>canary client<br/>(onboard Wi-Fi)"]
        V["EXPLAIN<br/>verdict + evidence"]
    end

    subgraph ALERT["🚨 Alert"]
        M["LED matrix"]
        S["Spoken alert"]
        D["Wall dashboard"]
    end

    A --> P
    E1 --> P
    E2 --> P
    P --> L
    P --> W
    L -. baseline .-> W
    W -->|suspect BSSID| C
    C -->|canary result| V
    W --> V
    V --> M
    V --> S
    V --> D
```

### The four stages

| Stage | What happens |
|---|---|
| **LEARN** | Record each approved AP: BSSID, security (AKM), beacon IE fingerprint, clock skew, per-sensor signal profile, pinned RADIUS certificate hash. |
| **WATCH** | Compare live frames to the baseline. Flag `SUSPICIOUS` on an unknown BSSID, security downgrade, IE mismatch, wrong channel, TSF clock jump, RSSI anomaly or a deauth burst. Target: under 10 s. |
| **VERIFY** | A **canary client** with a dummy account tests only the suspect BSSID for at most 20 s. The real RADIUS certificate hash is pinned, so a fake server never even receives the test password. |
| **EXPLAIN** | Merge the passive and active evidence into one verdict: `NORMAL`, `SUSPICIOUS` or `CONFIRMED_IMPOSTOR`, shown on the LED matrix, spoken aloud and on a live dashboard. |

---

## 🧰 Hardware

| Part | Role |
|---|---|
| **Arduino UNO Q** (Qualcomm QRB2210 Linux + STM32U585 MCU) | The brain, the canary radio (onboard Wi-Fi) and the alert outputs |
| **ALFA AWUS1900** (Realtek RTL8814AU, dual-band) | Main monitor-mode sniffer (driver built from Arduino's kernel source) |
| **ESP32-S3 + classic ESP32** | Extra on-channel sensors (channels 1 and 6), so signal strength is seen from different spots |
| **Raspberry Pis** | A FreeRADIUS server and the authorized evil-twin test rigs |
| **Lab Wi-Fi routers** | The "real" Enterprise and Personal networks we protect |
| LED matrix (built into the UNO Q) | Physical alert: tick, `!` or `X` |
| Speaker, display | Spoken alert and wall view (separate dashboard plan) |

### 🧪 Test scenarios (Raspberry Pi twins)

| ID | Twin does | Should trip |
|---|---|---|
| **A** | Same Enterprise SSID, no encryption | Security downgrade |
| **B** | Same PSK SSID, wrong passphrase | Unknown BSSID, IE mismatch |
| **C** | Same Enterprise SSID with its own fake certificate | Unknown BSSID, then canary `CERT_MISMATCH` |
| **D1** | Clones a real BSSID on another channel | Wrong channel, TSF jump |
| **D2** | Clones a real BSSID on the same channel | TSF jump, IE mismatch |

---

## 📍 Status

| Area | State |
|---|---|
| Board setup, AWUS1900 driver, monitor mode, boot persistence | ✅ Working |
| Beacon capture slice (`capture/capture_beacons.py`) | ✅ Written, self-test included |
| Sample captures, 2.4 and 5 GHz (`samples/`) | ✅ Beacon-only, campus traffic, for parser work |
| Alert relay: UDP 5006 → MCU → LED matrix icons (`board/`) | ✅ Working on the board, forwarder survives reboot |
| ESP32 sniffer nodes (`esp32/`) | ✅ Firmware matches the ALFA on both nodes. Node 1 runs on the board (10-min log). Node 2 works on laptop power but browns out on the UNO Q hub, so it needs its own 5 V supply |
| ESP32 lines to the engine (UDP 5005) | 🚧 Forwarder and boot service written (`esp32/tools/`), tested with a fake serial port; board test pending. The engine reads these lines (and the same lines forwarded from a Pi by `lab/pi-agent/esp_forward.py`) |
| Wiring and pin list (`hardware/`) | 📝 Desk-checked; Serial1 bench test and wiring photo pending |
| Learn / Watch / Explain software (`backend/`, dashboard `frontend/`) | 🧪 Written; 42 tests and all scenarios pass in simulation. Not yet run on the board |
| Lab APs, Pi twins, canary (`lab/`), alarm phone app (`android/`) | 🧪 Written and tested with stand-ins; first hardware run pending (see the hardware runbook) |
| Measured results (detection rate, latency, false alarms) | ⏳ Pending the 20-trial run and 24 h soak |

> **No performance numbers are claimed yet.** Targets (≥ 95 % detection, < 10 s to flag, < 60 s to confirm, ≤ 1 false alarm per day) will be reported only as *measured* results, including misses.

---

## 🚀 Quick start: try the capture slice

Reads Wi-Fi beacons from the AWUS1900 and prints a live table of access points: SSID, BSSID, channel, signal, security and deauth count.

```bash
pip install scapy

python3 capture/capture_beacons.py --selftest          # no radio needed
sudo python3 capture/capture_beacons.py                # live (monitor mode must be on)
sudo python3 capture/capture_beacons.py --pcap ~/captures/beacons_ch1.pcap --duration 60
python3 capture/capture_beacons.py --read some.pcap    # replay a saved capture
```

On the board, monitor mode is switched on at boot by `twinproof-monitor.service`.

---

## 🛡️ Safety and ethics

- **Lab only.** Everything runs on our own isolated SSIDs and our own gear. Never deauthenticate, probe or attack campus, production or third-party networks.
- **Dummy credentials only.** The canary uses a throwaway test account. No real or production credentials, ever.
- **Privacy by design.** The capture tools keep only beacon, deauth and disassoc frames. They never store data frames or probe requests and never print client MAC addresses.
- **No secrets in git.** Passwords and keys live in an untracked `.env`. `.gitignore` also blocks `.pcap` files.

---

## 📂 Repository

```text
.
├── android/                     # TwinProof Alarm phone app (APK + source)
├── backend/                     # detection engine: Learn, Watch, Verify, Explain + API (Python, FastAPI)
├── board/alert_test/            # App Lab app: UDP 5006 relay + LED matrix sketch
├── board/forwarder/             # host service that forwards UDP 5006 into the App Lab container
├── capture/                     # beacon capture slice (Scapy) and multi-channel capture script
├── config/                      # engine config for the board (secrets filled in by the installer)
├── deploy/                      # board installer, lab network step, preflight check, laptop relay
├── docs/                        # app docs (APP.md), architecture, API, demo and testing notes
├── esp32/                       # ESP32 sniffer sketch, parser test, board-side logger
├── frontend/                    # dashboard (React); built copy in frontend/dist
├── hardware/                    # pin list and the Serial1 bench-test sketch
├── lab/                         # Pi lab agent, AP profiles, scenario certificates script
├── notes/                       # running work logs (Member 1)
├── samples/                     # beacon-only sample captures and an ESP32 log
├── start-twinproof.bat          # laptop launcher: dashboard, phone link, copy to board
├── CLAUDE.md                    # project context for Claude Code chats
├── TwinProof_..._Proposal_v2.pptx   # hackathon proposal deck
├── TwinProof Presentation Script(1).docx
└── TwinProof - Step-by-Step Setup & Implementation Guide.docx   # early draft, partly outdated
```

The three-person work plan, step-by-step guides and live progress log are kept in a shared team document. Setting up the app on the real bench (UNO Q, four Pis, ESP32 nodes, webcam, phone) and running every scenario is covered in the **TwinProof hardware runbook**: [`docs/HARDWARE_RUNBOOK.md`](docs/HARDWARE_RUNBOOK.md) (also in Claude Docs: https://claude.ai/artifact/1D3utuS1ANf1mS1JALF487). App overview and local run: [`docs/APP.md`](docs/APP.md).

---

## 👥 Team

| Member | Owns |
|---|---|
| **1** | Hardware, sensing and alert outputs |
| **2** | Detection software on Linux (Learn, Watch, Explain) |
| **3** | Lab testbed, canary (Verify) and testing |

<div align="center">

<sub>Built for the IIITB COMET Foundation × Qualcomm Hackathon 2026 · WILP PTC Lab, BITS Pilani</sub>

</div>
