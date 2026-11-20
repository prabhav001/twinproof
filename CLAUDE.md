# TwinProof: project context for Claude

TwinProof is an edge Wi-Fi "evil twin" guard for the IIITB COMET Foundation x Qualcomm Hackathon 2026 (PS 02, Wi-Fi Security). It runs on an Arduino UNO Q and follows four stages: **Learn** (baseline the real APs), **Watch** (flag suspects in under 10 s), **Verify** (a safe canary client tests the suspect), **Explain** (verdict with plain-English evidence, plus LED, buzzer, voice and a wall dashboard).

This is a prototype built by a team of three (WILP PTC Lab, BITS Pilani). Read this file first in every new chat, then read the team doc for the current status.

## Source of truth

- **Team doc (Claude Docs): "TwinProof Prototype – Team Work Split"** at https://claude.ai/artifact/C2DymTdGzvaeBH4aaDyt2y. Tabs: main plan, Member 1 guide, Member 2 guide, Member 3 guide, Progress & shared info. It is a Claude Docs document, so read it with the Claude Docs connector, not by fetching the URL.
- Chats are disposable. **Anything that matters goes into the doc's "Progress & shared info" tab (or this repo), not only into a chat.** At the end of a working session, add a dated line to its Progress log.
- Files in this folder: the proposal deck (`TwinProof_COMET_Qualcomm_Hackathon_2026_Proposal_v2.pptx`), a presentation script, and an older Gemini-written setup guide (`TwinProof - Step-by-Step Setup & Implementation Guide.docx`), plus `capture/capture_beacons.py`.
- **The older setup guide is outdated and partly wrong.** It names the wrong adapter driver (`ath9k_htc`) and has broken command formatting. Its "Verified Target" numbers (100% detection, about 3.4 s flag time, and so on) were **never measured**. Never quote them. The team doc wins on any conflict. Only Member 3's measured trial results go on the final slides.

## Team split

| Member | Owns | Main tools |
|---|---|---|
| 1 | Hardware, sensing, alert outputs | UNO Q, STM32 MCU (Zephyr), 2x ESP32-S3, AWUS1900, LED matrix, speaker, display |
| 2 | Detection software on Linux (Learn, Watch, Explain) | Debian on the QRB2210, Python, Scapy, SQLite, FastAPI |
| 3 | Lab testbed, canary (Verify), testing | Lab APs, FreeRADIUS, Raspberry Pi twin rigs, wpa_supplicant |

Ask which member the user is working as if it is not obvious from the task.

## Team workflow

- All three members share one Claude account, so **every chat must start by saying which member you are (1, 2 or 3)**. If the first message does not say, ask before doing anything.
- Chats are disposable and are not shared between members. Anything that matters goes into the team doc's "Progress & shared info" tab or this repo. Each member logs dated lines under their own name (e.g. `2026-11-20, Member 2: ...`).
- Work moves between cloud and laptop through git, on branch `main-mu3x13`. Pull before starting and only commit or push when the user asks.
- Secrets stay in a `.env` file that is never committed.

## Hardware and network facts

- **Board:** hostname `twinproof`, Debian 13 (trixie), kernel `7.0.0-g122c2c22d838` (Arduino branch `qcom-v7.0.0-unoq`). SSH: `ssh arduino@twinproof.local`. WSL cannot resolve `.local`, so use the board's IP from WSL. `iw` lives in `/usr/sbin`, so use `sudo iw`.
- **Interfaces:** `wlan0` is the onboard Wi-Fi, reserved for the **canary**. `wlx00c0cab6988c` is the ALFA **AWUS1900** (RTL8814AU, USB ID `0bda:8813`), used as the **sniffer**. `enx...` is the USB Ethernet on the hub.
- **AWUS1900 driver:** it is not in the stock kernel. The four `rtw88` modules were built from Arduino's kernel source on a laptop (WSL) and installed in `/lib/modules/$(uname -r)/extra/`. They fit only this exact kernel and must be rebuilt if a board update changes it. `twinproof-monitor.service` runs `/usr/local/bin/twinproof-monitor.sh <channel>` at boot (monitor mode, default channel 1). The detection software hops channels itself and must not call that script while running. The full rebuild recipe is in the team doc's Progress tab.
- **Lab network (isolated, never connected to campus):** subnet `192.168.50.0/24`, **2.4 GHz only**, channels 1 and 6. SSIDs `TwinProof_Lab_Ent` (WPA2-Enterprise) and `TwinProof_Lab_PSK` (WPA2-Personal). Lab AP 1 `.1` (channel 1, DHCP), Lab AP 2 `.2` (channel 6), RADIUS Pi `.10` (static), UNO Q `.20` (reservation). Twin Pis get DHCP.
- **Sniffing split:** AWUS1900 = main sniffer, onboard `wlan0` = canary, ESP32-S3 nodes = extra RSSI vantage points. Node 1 is fixed on channel 1 and node 2 on channel 6. They send one JSON summary line per AP per second at 115200 baud.
- **Evil-twin scenarios (Raspberry Pis, plain `hostapd`):** A open downgrade, B PSK impostor, C rogue RADIUS (hostapd's own EAP server with a fake certificate), D1 cloned BSSID on another channel, D2 cloned BSSID on the same channel. Scenarios are started over SSH from the UNO Q so `t0` shares the engine's clock.
- **Shared formats (UDP):** frames go to port 5005, MCU state to 5006, verdict JSON to 5007. The Observation, canary job/result and Verdict JSON formats are defined in the Member 2 guide, Step 2.

## Open items (check the doc's Progress tab for the live state)

- Move the board's SSH and internet to Ethernet so `wlan0` is free for the canary.
- Two ESP32s but the sketch reads one UART (`Serial1`, D0). Either find a second UART pin or use the USB fallback (`/dev/ttyACM0` and `/dev/ttyACM1`).
- Not started: MCU sketch and Python relay, ESP32 sniffers, alerts, Member 2's software, Member 3's lab.
- Optional: 5 GHz capture test on the AWUS1900.

## Guardrails (always follow)

- Test only on our own isolated lab SSIDs and our own gear. Never deauthenticate, probe or attack campus, production or third-party networks.
- The canary uses only the dummy account `canary_test_user`. Never use real or production credentials anywhere.
- **Data handling:** keep only beacon, deauth and disassoc frames. Do not save data frames, probe requests or full captures of campus traffic, and never print or store client MAC addresses. `capture/capture_beacons.py` is written to follow this.
- **Secrets:** passwords, shared secrets and keys live in a `.env` file that is never committed, and never in chat, the doc or the repo. Do not write the board password anywhere.
- Report measured numbers honestly, including misses.

## Working conventions

- Prefer small, testable steps. Hardware commands run on the board over SSH. Python for the engine is developed and tested on a laptop against saved pcaps first.
- Windows host, PowerShell primary, WSL available. Python scripts use a virtual environment.
- Do not commit, push or create remotes unless the user asks. The user's GitHub account is `prabhav001`.
- When unsure whether something is done, check the team doc or the board instead of assuming.
