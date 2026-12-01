# Implementation plan (25 → 27 Nov 2026)

The official timeline puts **physical validation and demonstration on 27 Nov 2026**; the team's internal
plan targeted 7 Dec. This plan assumes 27 Nov. If the date moved, the same order holds with more soak time.

## Done in this build (25 Nov)

| Item | Status |
|---|---|
| 802.11/radiotap parser, capture pipeline, hopper, privacy filter | implemented, unit-tested; [UNTESTED-HW] on the UNO Q |
| Fingerprints, TSF/seq tracks, skew, RF model, rules, verdicts, incidents | implemented, tested (sim + unit) |
| Canary (probe + PEAP + PSK) | implemented; decision logic tested; [UNTESTED-HW] wpa_supplicant run |
| Event bus + SSE resume, SQLite, evidence .pcap, camera, voice, ntfy | implemented; [UNTESTED-HW] devices |
| MCU sketch + Bridge client | implemented; codec tested; [UNTESTED-HW] |
| ESP32-S3 firmware + ingest | implemented; ingest tested; [UNTESTED-HW] flash |
| Pi agent, hostapd profiles, lab/rogue certs | implemented; certs verified with openssl; [UNTESTED-HW] |
| Dashboard (8 pages) + phone PWA | built, type-checked, exercised against the backend |
| Simulated RF + scenario runner + metrics | 13/13 sim runs pass |

## Remaining work, in dependency order

| # | Task | Owner | Time | Depends | Risk | Demo value |
|---|---|---|---|---|---|---|
| 1 | Inventory tick-list (HARDWARE_UTILISATION) — confirm Pis, ESP32s, AWUS036NHA, speaker, camera, LEDs | M3 | 30 min | — | low | gate |
| 2 | **Management on Ethernet**, wlan0 free (`deploy/unoq/network.md`), reboot check | M1 | 45 min | router/switch | medium | **Tier 1** |
| 3 | `sudo ./deploy/unoq/install.sh`; open dashboard; switch source to Simulated, run A–F | M1 | 30 min | 2 | low | Tier 1 (fallback ready) |
| 4 | `lab/certs/make_certs.sh`; Pi agents: trusted (default `trusted-ent`), twin (AWUS036NHA as `wlan1`) | M3 | 1.5 h | 1 | **medium** (hostapd EAP on brcmfmac) | **Tier 1** |
| 5 | Live: LEARN, scenario A, B — check AWUS1900 sees both channels | M2 | 45 min | 3, 4 | medium | **Tier 1** |
| 6 | Canary live: scenario D; check `cert_mismatch` + Trusted 1 `cert_pinned_ok` | M2 | 1 h | 2, 4 | **medium** | **Tier 2 (key differentiator)** |
| 7 | Flash MCU sketch (App Lab), wire lamps/buzzer/button | M1 | 1 h | — | low | Tier 2 |
| 8 | Flash 2× ESP32-S3, place left/right | M1 | 45 min | — | low | Tier 2 |
| 9 | Phone: PWA + ntfy (`network.md`), Chrome secure-origin flag | M3 | 45 min | 3 | low | **Tier 1** (directive: integral) |
| 10 | Camera, speaker, monitor kiosk | M1 | 30 min | 3 | low | Tier 2 |
| 11 | Scenario E (trusted2), F (clone) on hardware | M2 | 1 h | 5 | medium (MAC change on the impostor radio) | Tier 2 |
| 12 | Live validation: 3× A–F, 30-min soak, fill TESTING_AND_VALIDATION §4.2 | M2/M3 | 2 h | all | low | **Tier 1** (numbers judges ask for) |
| 13 | Rehearse DEMO_RUNBOOK ×3, record a backup video | all | 1.5 h | 12 | — | Tier 1 |
| — | Feature freeze after #11. Only fixes after that. | | | | | |

Tier 3 (future, not attempted): 5 GHz channel plan, SDR spectrum view, UWB-based AP localisation,
GSM/5G out-of-band alerts, multi-site enterprise integration.

## Fallback decisions

| If | Then |
|---|---|
| hostapd 802.1X fails on the Pi's onboard Wi-Fi | use the AWUS036NHA for the trusted AP too, or run `trusted-ent` on the lab router with external RADIUS; last resort: scenarios B/C live + D in Simulated RF (labelled) |
| AWUS1900 unstable on the hub | ESP32 nodes still detect B/C (2.4 GHz); run D in Simulated RF |
| canary on wlan0 fails (driver/NM) | show passive detection live, D in Simulated RF (the canary decision code is the same) |
| MAC clone refused by the impostor driver | F in Simulated RF |
| no Ethernet | keep SSH on wlan0, set `canary.enabled: false` (canary shown in simulation only) |
