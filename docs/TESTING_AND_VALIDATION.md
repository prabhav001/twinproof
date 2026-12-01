# Testing and validation

**Honesty rules.** Proposal targets (≥ 95 % detection, < 10 s to flag, < 60 s to confirm, ≤ 1 false alarm/day)
are targets. Results below are labelled by where they were measured. Live-RF results do not exist yet:
they are produced by running the scenarios on the bench and appear on the dashboard's **Validation** page.

## 1. Automated tests — `python3 -m pytest backend/tests -v`

38 tests, all passing on 25 Nov 2026 (development container, Python 3.13):

* parser: radiotap/beacon round-trip, FCS strip, bad-FCS drop, 4 security classes, element-layout hash
  invariance to TSF/seq, deauth parsing, pcap round-trip;
* MCU MessagePack codec (16 value types);
* physics: two transmitters → two TSF tracks; one AP with ±4 ms jitter → one track; skew estimate within 0.2 ppm;
* ML: χ² survival function vs tables (p = 0.001 at 16.266/3 dof, 13.816/2 dof; p = 0.05 at 3.841/1 dof);
  RF model accepts a trusted vector, rejects a vector from elsewhere;
* detection: trusted NORMAL; duplicate SSID SUSPICIOUS (not confirmed); open twin → downgrade;
  canary mismatch + passive anomaly → CONFIRMED; canary mismatch on a clean approved AP → NORMAL;
  canary pass on an unknown BSSID → `rogue_ap`; enterprise decision function (mismatch / pinned ok / unreachable);
* ESP32 summary line → observation;
* end-to-end: engine + simulated RF + scenario D → PASS.

## 2. Scenarios and ground truth

The scenario controller switches the lab APs and records ground truth; the detector never sees it.

| ID | Physical setup | Expected RF observations | Expected verdict | Dashboard / phone | MCU | Evidence recorded |
|---|---|---|---|---|---|---|
| A | Trusted AP 1 (ch 1, WPA2-ENT, lab cert) | one BSSID, one TSF track, RSSI vector matches profile | trusted NORMAL, 0 alarms | green | green lamp, ✓ | — |
| B | + impostor `twin-ent` (ch 6, same SSID+security, own BSSID, rogue cert) | unknown BSSID, different element layout (ath9k vs brcmfmac), vector near Sensor B | impostor SUSPICIOUS, trusted NORMAL | amber / **blue** | amber, chirps | UNKNOWN_BSSID, FINGERPRINT_DEVIATION, RF_LOCATION, OUI |
| C | impostor `twin-open` (OPEN) | as B + no RSN | SUSPICIOUS (HIGH) — canary n/a | amber / blue | amber | + SECURITY_DOWNGRADE, CANARY_NA |
| D | impostor `twin-ent`, canary probes it | cert SHA-256 ≠ pin; issuer *name* identical | CONFIRMED_EVIL_TWIN | red / **red** + siren | red, X, buzzer | + CANARY_CERT, canary transcript, camera still, .pcap |
| E | Trusted AP 2 (ch 6) registered in baseline | two approved BSSIDs, same SSID | both NORMAL, 0 alarms | green | green | — |
| F | impostor `twin-clone` (MAC = Trusted 1's BSSID, ch 1) | 2 TSF tracks, 2 seq counters, ~2× beacon rate, skew differs, RSSI shift | CONFIRMED (physical) | red | red | CLONE_TSF, BEACON_RATE, (SKEW_MISMATCH, RF_LOCATION) |
| G | **simulation only**: forged deauth flood naming Trusted 1 | ≥ 15 deauth/10 s | SUSPICIOUS (`anomalous_trusted`) | amber | amber | DEAUTH_FLOOD |

## 3. Measurement method

* **Detection latency** = time of the SUSPICIOUS alarm − time TwinProof received the impostor's first beacon.
  Also reported from the agent's "AP enabled" response (includes hostapd start and channel hopping).
* **Verification duration** = canary start → result (wpa_supplicant timestamps on the board).
* **Confirmation latency** = SUSPICIOUS → CONFIRMED.
* **False alarms** = alarms on BSSIDs labelled trusted, in scenarios A and E (and in any run).
* **Detection rate** = impostor runs (B, C, D, F) ending SUSPICIOUS or CONFIRMED / all impostor runs.
* All timestamps come from the UNO Q clock; runs are stored in SQLite and exported from the Validation page.

## 4. Results

### 4.1 Simulated RF environment — measured 25 Nov 2026 (development container, not the UNO Q)

13 runs (A×2, B×2, C×2, D×3, E×1, F×2, G×1), all PASS:

| Metric | Value |
|---|---|
| Detection rate | 9/9 impostor runs |
| False alarms on trusted APs (benign runs) | 0 in 3 runs |
| Confirmed by canary (D) | 3/3 |
| Detection latency from first beacon | median 0.53 s (0.37–0.72, n = 7) |
| From AP switch-on | median 0.83 s (0.65–1.75, n = 10) |
| Suspicious → confirmed | 3.0 s (D, auto-verify delay dominates) / ~9 s (F, clone persistence rule) |

What these numbers do **not** show: real RF loss, hostapd start-up (~1–3 s), AWUS1900 hopping on real
hardware, and canary timing — the simulated canary transcript uses fixed delays (2.5 s), so its duration
is meaningless and must not be quoted.

### 4.2 Live RF — to be measured on the bench

Procedure: rehearsal session, source **Live hardware**, run A, B, C, D, E, F three times each (order
A B D C E F), keep the page open, then export. Record here:

| Metric | Value | n | Date |
|---|---|---|---|
| Detection rate | | | |
| False alarms | | | |
| Detection latency (median, range) | | | |
| Canary duration | | | |
| Suspicious → confirmed | | | |
| Passive soak (trusted only, ≥ 30 min): alarms | | | |

## 5. Hardware verification checklist (do once on the bench)

| Check | How | Pass |
|---|---|---|
| AWUS1900 monitor + hopping 1/6 | Hardware page: type monitor, channel alternates | ☐ |
| Radiotap TSFT present | AP detail → clock skew column fills after ~20 s | ☐ |
| ESP32 A/B hello + summaries | Hardware: both "connected", protected beacons rising | ☐ |
| MCU Bridge | Hardware: MCU responding, RTT shown; stop service → "?" within 3 s | ☐ |
| ACK button | press → incident acknowledged on phone | ☐ |
| Canary probe | scenario D → `cert_mismatch` with real SHA-256 values | ☐ |
| Canary pinned pass | AP detail of Trusted 1 → Run canary → `cert_pinned_ok` | ☐ |
| Voice | Demo → Test alert speaks | ☐ |
| Camera | Operations shows the bench | ☐ |
| Phone foreground | arm → test confirmed → red + siren + vibration | ☐ |
| Phone background | ntfy app notification with screen off | ☐ |
| Reboot | power-cycle: service up, monitor mode, MCU green within 60 s | ☐ |

## 6. Safety and data handling (verified by design)

Only our own SSID `TwinProof-Lab` is processed; other APs are counted by hash; probe requests and data frames
never leave the kernel filter; canary uses a dummy lab account and sends nothing but an anonymous identity to
an AP whose certificate does not match; no deauthentication is transmitted; lab Pis are on an isolated switch.
