> **Hardware setup and every scenario on real hardware: see the TwinProof hardware runbook**
> (https://claude.ai/artifact/1D3utuS1ANf1mS1JALF487). The addresses below (10.42.0.x) are from the earlier plan;
> the lab now uses 192.168.50.x as in `deploy/unoq/network.md`.

# Demo runbook

## A. One-time preparation (day before)

1. **Certificates** (any Linux box): `bash lab/certs/make_certs.sh` → note the lab SHA-256.
2. **UNO Q**
   * Ethernet management, wlan0 free: `deploy/unoq/network.md` (reboot, `ip route show default` → `enx…`).
   * `git`/copy the repo to the board, then `sudo ./deploy/unoq/install.sh` (pins the cert, installs the service).
   * Edit `/etc/twinproof/twinproof.yaml`: `agent_token`, `public_url` (`http://10.42.0.1:8080`). `sudo systemctl restart twinproof`.
   * ntfy server (`network.md`). Monitor: `./deploy/unoq/kiosk.sh` from the board desktop (or a laptop browser).
3. **MCU**: flash `firmware/unoq_mcu` with App Lab; wire D2 green, D3 amber, D4 red, D5 buzzer, D6 button.
4. **ESP32-S3 ×2**: flash `firmware/esp32s3_sensor`; plug into the hub with long cables, left and right.
5. **Pis** (static IPs on the lab switch):
   * Trusted 1 `10.42.0.11`: `sudo lab/pi-agent/install.sh trusted <token> wlan0 trusted-ent`
   * Impostor `10.42.0.12` (AWUS036NHA = `wlan1`): `sudo lab/pi-agent/install.sh twin <token> wlan1`
   * Trusted 2 `10.42.0.13`: `sudo lab/pi-agent/install.sh trusted2 <token> wlan0`
6. **Phone** (Android, on `TwinProof-Ops`): Chrome → `chrome://flags` → *Insecure origins treated as secure* →
   `http://10.42.0.1:8080` → relaunch. Open `http://10.42.0.1:8080/#/m` → *Add to Home screen*. Install the
   ntfy app → subscribe `twinproof` on `http://10.42.0.1:2586`, instant delivery on, alarm sound for priority 5.
7. **Baseline**: Demo page → source *Live hardware* → *Reset lab* → *Learn baseline (25 s)*.
8. **Rehearse** scenarios A, B, D, C, E, F live; then fill the live column of TESTING_AND_VALIDATION.

## B. Bring-up on demo day (15 min before)

| Step | Check |
|---|---|
| Power hub → UNO Q, Pis, router | — |
| Monitor shows Operations (kiosk) | green hero "All protected networks normal" |
| Hardware page | AWUS1900 ok · MCU responding · Sensor A/B connected · camera · audio · ntfy · 3 lab agents |
| Demo page → *Reset lab* | Trusted 1 on, impostor off |
| Phone: open app → **Tap to arm alerts** → Settings → *Test confirmed* | red + siren + vibration, then back to green |
| Bench | lamps green, matrix ✓ |
| Browser fallback | 🔊 in the top bar on if the board speaker is missing |

## C. Live demonstration script (≈ 4 min)

| Time | Say | Do | Expected |
|---|---|---|---|
| 0:00 | "Campus Wi-Fi names can be borrowed by anyone. TwinProof runs on one Arduino UNO Q and catches the impostor before users connect." | point at bench: UNO Q, 2 sensors, trusted Pi, impostor Pi, lamps, phone | everything green |
| 0:20 | "It learned our real network: these BSSIDs, their security, their element layout, their clock skew and where they sit in the room." | Operations → click the trusted AP → fingerprint + RSSI by receiver | detail page, NORMAL |
| 0:45 | "Now an attacker switches on an AP with exactly our name and security." | Demo → **Run B** | ~1–5 s: phone **blue** + chime, lamps amber + chirps, voice "Suspicious access point…", dashboard amber |
| 1:15 | "Notice: suspicious, not guilty. A duplicate name is normal on campus. The evidence: unregistered BSSID, different chipset fingerprint, and the three receivers place it where no trusted AP stands." | phone → Evidence; dashboard evidence panel | 3 evidence classes listed |
| 1:45 | "Passive tools stop here. TwinProof makes the suspect prove itself: the UNO Q's own Wi-Fi probes its RADIUS certificate." | **Run D** (or wait: auto-verify) | phone **red** + siren, lamps red + buzzer, matrix X, voice "Confirmed evil twin" |
| 2:15 | "It copied every name in our certificate — but not the key. Hash mismatch. And no credentials were ever sent." | Incident page → canary card (expected vs observed SHA-256) | cert_mismatch, timings |
| 2:45 | "One alarm, everywhere. I acknowledge on the phone…" | phone **ACKNOWLEDGE** (or press the bench button) | buzzer, siren and phone silence together; dashboard shows "acknowledged · phone" |
| 3:05 | "Two legitimate APs with one name stay green." | **Run E** (optional if time) | both NORMAL, 0 alarms |
| 3:20 | "Even if it clones our BSSID, it cannot clone our clock." | **Run F** (if time) or Walkthrough step "Clone" | Confirmed by physical proof |
| 3:40 | "Every number you see on the Validation page is measured, live and simulated kept apart. Next: a USB 5G modem as an independent alert path, and the same method for rogue private-5G cells." | Validation page | — |
| 4:00 | Reset | Demo → **Reset lab** | phone RESOLVED → green |

## D. Reset between judges

Demo → **Reset lab** (stops impostor/AP2, starts Trusted 1, resolves incidents, clears canary results) →
phone shows RESOLVED, tap OK → ready in ~5 s. The baseline stays.

## E. Fallback plan

| Problem during the demo | Action (say it plainly) |
|---|---|
| Impostor Pi does not start | Demo → source **Simulated RF** → run B/D. "This is our labelled simulation: synthetic frames through the same detector." Everything is stamped SIMULATED; MCU shows a dot in the matrix corner. |
| Canary fails on hardware | stay live for B/C; run D in Simulated RF |
| AWUS1900 drops | ESP32s still detect B/C; Hardware page shows the fault honestly |
| Phone offline | it reconnects and replays missed alerts; otherwise show the dashboard + bench lamps |
| Backend crash | systemd restarts in 2 s; point out the MCU FAULT pattern (independent failsafe) |
| Total failure | backup video + Walkthrough page (works with the last stored incident) |

## F. Shutdown

`sudo systemctl stop twinproof` · Pis: `sudo systemctl stop twinproof-lab-agent` · power off.
