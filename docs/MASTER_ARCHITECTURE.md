# TwinProof — Master architecture

**Problem Statement 02 · Wi-Fi Security · Rogue Access Point & Evil-Twin Detector · Qualcomm Arduino UNO Q**

Status legend used in every document:
**[TESTED]** implemented and tested · **[UNTESTED-HW]** implemented, not yet run on the physical hardware ·
**[SIM]** exercised only in the labelled simulated RF environment · **[PLANNED]** · **[FUTURE]** future scope.

---

## 1. Positioning

> One Arduino UNO Q learns the real Wi-Fi network, watches the air with three receivers, makes a suspect
> access point prove its identity with a canary client, and explains every alert — on the board, without the cloud.

What is different from passive WIDS (Kismet, nzyme) and name-based rules:

| Typical | TwinProof |
|---|---|
| Alert on a duplicate SSID | A duplicate SSID alone is never more than SUSPICIOUS; legitimate multi-AP networks stay quiet (scenario E) |
| Flag and leave it to an analyst | The UNO Q's own radio runs a **canary** that cryptographically checks the suspect's RADIUS certificate |
| Cloned BSSID = invisible | **Physical layer**: two TSF clocks / sequence counters / doubled beacon rate / clock skew behind one BSSID |
| Rule name or opaque score | Four independent **evidence classes**, each with expected vs observed values; CONFIRMED only with proof |
| PC/server based | Everything on one low-cost board: Linux MPU decides, MCU alerts and fails safe on its own |

## 2. Three architectures considered

Scores are our own prioritisation (1–5), not hackathon weights.

| | A. Monolithic sniffer | B. Edge platform (chosen) | C. Distributed / cloud |
|---|---|---|---|
| Idea | UNO Q + AWUS1900, rules in one script, web page | UNO Q as security controller: AWUS1900 + 2 ESP32-S3 receivers, MCU alert/failsafe, canary on wlan0, Pi lab with real hostapd twins, phone app on one event stream | Pis as sensors posting to a laptop/cloud service; UNO Q only displays |
| Demo reliability | 5 | 4 | 2 |
| Hardware utilisation | 2 | 5 | 2 |
| Technical novelty | 2 | 5 | 3 |
| Problem relevance | 3 | 5 | 4 |
| Complexity (5 = simple) | 5 | 3 | 2 |
| Judge appeal | 2 | 5 | 3 |
| Time-to-completion | 5 | 3 | 2 |
| **Total** | 24 | **30** | 18 |

B wins because the judging criteria reward *hardware utilisation* and *technical execution* of a
working demo; C moves the intelligence off the UNO Q, A leaves most of the board idle. B's complexity is
contained by one process, one event stream, and a simulated RF fallback that exercises the same code.

## 3. High-level architecture

```
          RF: TwinProof-Lab (ours, isolated)            ┌──────────────── phone (PWA + ntfy)
  Pi trusted ch1 · Pi trusted2 ch6 · Pi impostor        │   same event stream, full-screen alerts
        │ beacons            ▲ canary probe             │
        ▼                    │                          │ HTTP/SSE over lab Wi-Fi "TwinProof-Ops"
 ┌──────────────┐    ┌───────┴────────────────────────────────────────────────────────────┐
 │ ESP32-S3 A/B │USB │ ARDUINO UNO Q                                                      │
 │ promiscuous  ├───►│  QRB2210 · Debian · twinproof.service (one Python process)         │
 └──────────────┘    │   capture ─► parser ─► fingerprints ─► detector ─► incidents ─► EventBus ─┬─► SSE  (dashboard, phone)
 ┌──────────────┐USB │   (tcpdump/BPF)       (TSF/seq/skew/  (4 evidence  (lifecycle,  (SQLite   ├─► voice (espeak-ng → USB audio)
 │ AWUS1900     ├───►│                        RSSI/IE/RSN)    classes, ML)  evidence)    on eMMC) ├─► ntfy (phone background)
 │ monitor mode │    │   canary (wpa_supplicant on wlan0) ◄── auto/explicit verification         └─► MCU link
 └──────────────┘    │   lab controller ─► Pi agents (Ethernet)   camera (MJPEG)                     │ msgpack-RPC
                     │  STM32U585 · LED matrix, RGB, lamps, buzzer, ACK button, heartbeat failsafe ◄─┘ /var/run/arduino-router.sock
                     └───────────────────────────────────────────────────────────────────────────┘
                        USB-C hub: power · Ethernet (management) · DP → monitor (dashboard) · camera · speaker
```

## 4. Component responsibilities

| Component | Where | Responsibility | Code |
|---|---|---|---|
| Capture | QRB2210 | `tcpdump` with a kernel BPF filter (beacon/deauth/disassoc only) → pcap pipe; channel hopper owns the AWUS1900 channel (1/6, 350 ms) | `capture.py` |
| Parser | QRB2210 | Radiotap (TSFT, flags/FCS, channel, dBm) + 802.11 mgmt + IEs, RSN/WPA, security class, element-layout hash | `dot11.py`, `pcap.py` |
| Privacy filter | QRB2210 | Keep only protected SSIDs / approved BSSIDs; other APs counted by hash, never stored | `engine._keep` |
| Sensor ingest | QRB2210 | ESP32-S3 JSON lines over USB serial (termios, no pyserial), discovery by firmware hello | `sensors.py` |
| Fingerprints | QRB2210 | Per BSSID × receiver: RSSI windows, TSF tracks, sequence counters, beacon rate, skew estimator, config variants, raw-frame ring | `fingerprint.py` |
| RF model | QRB2210 | Per-AP Gaussian RSSI-vector model fitted during LEARN; Mahalanobis + χ² p-value | `ml.py` |
| Detector | QRB2210 | Evidence rules → verdict + classification + strength | `detection.py` |
| Canary | QRB2210 + wlan0 | wpa_supplicant probe (`ca_cert="probe://"`), pinned SHA-256, then PEAP with lab CA; PSK handshake (opt-in) | `verification.py` |
| Incidents | QRB2210 | Lifecycle (open/escalate/ack/resolve), timeline, latency stamps, evidence .pcap, camera still | `engine.py` |
| Event bus | QRB2210 | Single stream with sequence numbers; SSE with resume; in-process sinks | `events.py` |
| Store | eMMC | SQLite (WAL): baseline per source, RF model, incidents, events, verifications, scenario runs | `store.py` |
| MCU link | QRB2210 ↔ STM32 | msgpack-RPC via arduino-router: state, heartbeat, ACK button | `mcu.py`, `firmware/unoq_mcu` |
| MCU sketch | STM32U585 | Matrix icons, RGB, 3 lamps, buzzer patterns, debounced ACK, **failsafe after 3 s without heartbeat** | `sketch.ino` |
| Voice / push | QRB2210 | espeak-ng + aplay; ntfy publish (self-hosted) | `alerts.py` |
| Camera | QRB2210 | UVC MJPEG copied by ffmpeg (no re-encode) → multipart stream; still on confirmation | `camera.py` |
| Lab controller | QRB2210 → Pis | Allow-listed hostapd profiles via token-authenticated HTTP agents; ground truth for scoring | `lab.py`, `lab/pi-agent` |
| Simulated RF | QRB2210 | Byte-exact synthetic frames + ESP32 summaries + canary transcript through the same pipeline | `simworld.py` |
| API + UI | QRB2210 | Starlette on :8080; React dashboard (reused UWB-lab design) + phone PWA on the same origin | `api.py`, `frontend/` |

**Why this split.** The MCU has a 256-byte/115200-baud link to Linux (arduino-router), so it is used for
what it is good at — deterministic local outputs and an independent watchdog — not as a data path.
The ESP32-S3s are 2.4 GHz-only, so they summarise per second at the edge (data minimisation, low USB
load). Everything that needs memory, history or crypto stays on the QRB2210.

## 5. Hardware communication

| Link | Medium | Protocol |
|---|---|---|
| AWUS1900 → Linux | USB 3 via hub | nl80211 monitor + radiotap, kernel BPF |
| ESP32-S3 A/B → Linux | USB CDC (or UART bridge) via hub | JSON lines, ≤ 230 B (`firmware/esp32s3_sensor/README.md`) |
| Linux ↔ STM32 | internal UART `/dev/ttyHS1` owned by arduino-router | MessagePack-RPC over `/var/run/arduino-router.sock` |
| STM32 → lamps/buzzer/button | JDIGITAL D2–D6 | GPIO |
| Linux → monitor | USB-C DP Alt-Mode via hub | Chromium kiosk on the board, or any browser on the LAN |
| Linux → speaker | USB audio (ALSA) | espeak-ng → aplay |
| Linux ↔ Pi agents, phone, laptop | USB Ethernet → lab switch/router | HTTP (token for agents), SSE |
| wlan0 → suspect AP | 2.4 GHz | 802.11 + EAP-PEAP probe |

## 6. Network architecture

See `deploy/unoq/network.md`. Isolated lab LAN `10.42.0.0/24`; UNO Q `10.42.0.1` on Ethernet; Pis
`.11/.12/.13`; a separate ops SSID for phone/laptop. **wlan0 never carries management**: the canary
refuses to run while wlan0 holds the default route.

## 7. Event / data flow (scenario D)

```
Pi impostor hostapd up ─► beacon on ch 6
  ├─ AWUS1900 (hopping) ─► tcpdump ─► parse ─► Observation(unoq-alfa)
  ├─ ESP32 A/B ─► 1 Hz summary ─► Observation(esp32-a/b)
  ▼
APState(00:c0:ca:…) ─► tick (1 Hz) ─► Detector: UNKNOWN_BSSID + FINGERPRINT_DEVIATION + RF_LOCATION
  ▼ verdict NORMAL→SUSPICIOUS
Incident INC-… opened ─► events: verdict_changed, evidence_added×n, alarm(alarm_id=INC:SUSPICIOUS)
  ├─ SSE ─► dashboard amber, phone BLUE + chime + vibration
  ├─ MCU tp_state(1) ─► warning icon, amber lamp, two chirps
  ├─ voice "Warning. Suspicious access point…"   ├─ ntfy priority 4
  └─ auto-verify after 6 s ─► canary probe ─► cert SHA-256 ≠ pin
          ▼ CANARY_CERT (critical, active) + passive anomaly ⇒ CONFIRMED_EVIL_TWIN
alarm(INC:CONFIRMED) ─► dashboard red, phone RED + siren, MCU X + red lamp + pulsing buzzer, voice, ntfy p5, camera still
ACK (phone / dashboard / bench button) ─► incident_acknowledged ─► every sink silences
Impostor off ─► not heard 30 s ─► incident_resolved ─► phone RESOLVED (green), MCU green
```

## 8. Failure handling

| Failure | Behaviour |
|---|---|
| AWUS1900 missing / driver | Capture error shown on Hardware page and top of Operations; ESP32 nodes keep detecting on 2.4 GHz |
| tcpdump dies | reader records the exit + stderr; status shows it (restart the service) |
| ESP32 unplugged | node → disconnected / stale; probe loop re-adopts it when it says hello again |
| Backend crash | systemd restarts in 2 s; MCU shows FAULT within 3 s on its own; phone shows OFFLINE and reconnects with `?since=` replay |
| arduino-router restart | MCU link reconnects every 5 s; failsafe covers the gap |
| wlan0 carries default route | canary returns `unavailable` with the reason; detection unaffected |
| Canary timeout | `unreachable` / `inconclusive` (info evidence); verdict stays SUSPICIOUS — never confirms on a timeout |
| Pi agent unreachable | scenario stops with a clear error; switch the source to **Simulated RF** (labelled) |
| Phone loses Wi-Fi | EventSource resumes from last `seq`; missed alarms replay, dedup by `alarm_id` |
| Power loss | SQLite WAL; baseline and incidents survive reboot |

## 9. Final implementation (what is in the repository)

```
backend/twinproof/   Python package (≈3.5 k lines)      backend/tests/   38 tests
frontend/            React 18 + TS dashboard + PWA       frontend/dist/   prebuilt (no Node on the board)
firmware/unoq_mcu/   STM32 sketch (App Lab)              firmware/esp32s3_sensor/   ESP32-S3 sketch
lab/                 profiles.yaml, Pi agent, certs      deploy/unoq/     install, systemd, kiosk, network
config/twinproof.yaml                                    docs/            this set
```
