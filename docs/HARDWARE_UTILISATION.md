# Hardware utilisation

Status: **[TESTED-SIM]** code path exercised end-to-end in simulated RF · **[UNTESTED-HW]** implemented,
waiting for a run on the physical device · **[VERIFIED]** already proven on hardware by the team
(progress log 18 Nov) · **[NOT USED]** with the reason.

> **Inventory caveat.** `Items Info(1).xlsx` was not in the folders shared with this build, so the matrix
> below uses the inventory summary in the directive. Physical availability of every item must be ticked
> on the bench (column "On bench?"). The progress log documents an **ALFA AWUS1900 (RTL8814AU, rtw88)**;
> the spreadsheet lists an **ALFA AWUS036NHA (AR9271, ath9k_htc)**. They are different adapters: the
> AWUS1900 is the UNO Q's sniffer (driver verified); the AWUS036NHA, if present, is the ideal **impostor
> AP radio** on a Pi (ath9k_htc has robust AP mode and MAC changes).

## UNO Q capabilities

| Capability | Used for | Integration | Software | Status |
|---|---|---|---|---|
| QRB2210 4×A53, Debian | parsing, fingerprints, rules, RF model, canary, API, dashboard host | — | `backend/twinproof` | [TESTED-SIM]; driver [VERIFIED] |
| Adreno 702 GPU | **not used** — the RF model scores in ~90 µs on the CPU; a GPU would add latency and driver risk | — | — | [NOT USED], stated |
| Wi-Fi (onboard, wlan0) | canary client (probe + PEAP), never management | built-in | `verification.py` | [UNTESTED-HW] |
| Bluetooth 5.1 | no meaningful role in Wi-Fi twin detection | — | — | [NOT USED] |
| STM32U585 MCU | LED matrix, RGB, 3 lamps, buzzer, ACK button, heartbeat failsafe | Router Bridge | `sketch.ino`, `mcu.py` | [UNTESTED-HW]; codec tested |
| LED matrix 8×13 | check / warning / X / ? / scan icons | MCU | sketch | [UNTESTED-HW] |
| eMMC | SQLite baseline, RF profiles, incidents, events, runs, evidence .pcap, camera stills | — | `store.py` | [TESTED-SIM] |
| USB-C DP Alt-Mode | wall dashboard on a monitor (kiosk) | hub HDMI/DP | `deploy/unoq/kiosk.sh` | [UNTESTED-HW] |
| Camera (USB UVC) | live bench view, still on confirmation | hub USB | `camera.py` | [UNTESTED-HW] |
| Audio | spoken alerts | USB speaker/headset via hub; browser speech fallback | `alerts.py` | [UNTESTED-HW]; browser fallback [TESTED-SIM] |
| JDIGITAL GPIO | lamps, buzzer, button | jumper wires | sketch | [UNTESTED-HW] |
| Power USB-C 5V/3A | through a PD hub | — | — | — |

## Laboratory inventory

| Item | Use? | Purpose | Connects to | Controlled by | Detect/Demo | Achievable by 27 Nov | Essential? | On bench? |
|---|---|---|---|---|---|---|---|---|
| ALFA AWUS1900 | **Yes** | continuous monitor-mode capture | hub USB | `capture.py` | detection | yes (driver done) | **Essential** | ☐ |
| ALFA AWUS036NHA | Yes | impostor AP radio on the twin Pi (ath9k_htc AP + MAC change) | Pi USB | Pi agent / hostapd | demo | yes | Recommended | ☐ |
| ESP32-S3-WROOM-1 ×2 | **Yes** | receivers A/B: RSSI vector, TSF, beacon rate, deauth count | hub USB (2–3 m cables) | `sensors.py` | detection | yes (1 h flash) | High value | ☐ ☐ |
| Raspberry Pi ×4 | **Yes (3)** | trusted AP 1, trusted AP 2, impostor; #4 spare / test client | lab switch | Pi agent | demo | yes | **Essential** (≥2) | ☐☐☐☐ |
| Router(s) | Yes | ops Wi-Fi + DHCP for phone/laptop + switch for Pis | Ethernet | — | demo | yes | Essential | ☐ |
| Monitor | Yes | SOC dashboard | DP/HDMI | kiosk | demo | yes | High | ☐ |
| Logitech camera | Yes | live bench view + evidence still | hub USB | `camera.py` | demo | yes | Medium | ☐ |
| Speaker (USB) / headset | Yes, if present | voice alerts | hub USB | `alerts.py` | demo | yes | Medium (browser fallback) | ☐ |
| LEDs, buzzer, button, jumpers | Yes | physical alert tower | D2–D6 | sketch | demo | yes | High | ☐ |
| Apple/Samsung phones | Yes | phone companion (Android preferred for vibration + ntfy) | ops Wi-Fi | PWA / ntfy | demo | yes | **Essential** | ☐ |
| Desktop / laptop | Yes | rehearsal, App Lab flashing, backup screen | ops Wi-Fi | browser | demo | yes | Medium | ☐ |
| LAN adapters, cables | Yes | UNO Q Ethernet, Pi links | — | — | — | yes | Essential | ☐ |
| Tri-band antenna | Optional | swap onto the AWUS1900 only if it has compatible RP-SMA | — | — | — | yes | Optional | ☐ |
| HackRF One | **Not in the core demo** | could show 2.4 GHz spectrum occupancy, but adds nothing the detector uses; risk of distracting judges. Future: rogue small-cell (LTE/5G) identity capture | laptop | — | — | — | Future | — |
| USRP X310 | **Not used** | needs a host PC + 10 GbE; no benefit for beacon-level Wi-Fi detection | — | — | — | no | Future (private-5G phase) | — |
| GSM modem + programmable SIM | **Not used for 5G** | GSM ≠ 5G. Could deliver an out-of-band SMS alert if it works; not claimed | — | — | — | maybe | Optional | — |
| Flipper Zero, Proxmark3, BLE/NFC sniffer | **Not used** | sub-GHz / RFID / BLE tools; unrelated to 802.11 twins | — | — | — | — | — | — |
| ESP UWB DW1000 ×2 | **Not used** | UWB ranging could localise APs, but integration is a project of its own | — | — | — | no | Future | — |
| Raspberry Pi GPS module | **Not used** | single bench, location meaningless; could timestamp sensors in a campus deployment | — | — | — | — | Future | — |
| GPU workstation | **Not used** | the point is on-board inference | — | — | — | — | — | — |

## Physical bench layout (≈3 m table)

```
 ESP32 Sensor A (left, 2 m cable)                 ESP32 Sensor B (right, 3 m cable)
   [0.2, 1.8]                                         [2.8, 1.8]          Pi IMPOSTOR (AWUS036NHA) [2.6, 1.9]
                        UNO Q + hub + AWUS1900 [1.5, 1.0]   monitor behind it, camera on a clamp
 Pi TRUSTED 1 [0.4, 0.3]                            Pi TRUSTED 2 [2.7, 0.3]
 lamps + buzzer + ACK button in front of the UNO Q, facing the judges
```
Keep the impostor **near Sensor B and away from Trusted 1** so the RF-signature evidence is meaningful;
the positions are also what `sensors[].position` in the config and the bench map use.
