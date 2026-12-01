# Pitch and presentation

## One line

**TwinProof catches Wi-Fi evil twins on a single Arduino UNO Q — it doesn't just notice a duplicate name, it
makes the suspect prove its identity, and explains every alert.**

## Story (Problem → Impact, matching the submission format)

1. **Problem.** Anyone can broadcast a campus SSID. Devices that remember the name join the strongest AP; on
   WPA2-Enterprise without certificate validation users hand over their login (a 2021 ACM CCS study found most
   institutions it measured exposed on at least one OS). Existing options: expensive vendor WIPS, or passive tools
   and name rules that alert on every legitimate multi-AP network until people ignore them.
2. **Insight.** Names are copyable. Clocks, crystals, positions and private keys are not.
3. **Solution.** Learn → Watch → Verify → Explain, all on the UNO Q:
   three receivers, four evidence classes, a canary that checks the RADIUS key, CONFIRMED only with proof.
4. **Physical response.** MCU lamps/buzzer/matrix with its own failsafe, voice, wall dashboard, phone —
   one event, one acknowledgement.
5. **Impact.** A low-cost sensor a campus or small office can deploy per building; IT gets a short list of
   *proven* fakes with evidence, not a stream of duplicate-SSID warnings.
6. **5G path.** Modular alert sinks → USB 5G modem as an independent uplink; same learn/watch/verify for rogue
   private-5G small cells (SDR receiver + network certificate checks). Roadmap, not claimed today.

## Slide outline (5 slides + live demo)

| # | Title | Content |
|---|---|---|
| 1 | Evil twins hide behind trusted names | attack in one picture (Overview Fig. 0) + why duplicate SSIDs are normal |
| 2 | What can be copied, what can't | IdentityAnatomy table: SSID/BSSID/security copyable; TSF clock, skew, position, cert key not |
| 3 | One UNO Q, every capability with a job | wiring diagram (Hardware page) + capability map with live lamps |
| 4 | Suspicion, then proof | 4 evidence classes → verdict rules; canary flow (probe, hash, no credentials) |
| 5 | Measured | Validation page (live column filled at rehearsal; simulated kept separate) + limits + 5G roadmap |
| — | Live demo | DEMO_RUNBOOK §C |

## Mapping to judging criteria

| Criterion | What judges see |
|---|---|
| Innovation & track relevance | Active cryptographic verification + physical-layer clone detection; rogue-AP vs evil-twin classification — exactly PS 02 |
| Hardware utilisation | MPU (all analysis, ML, canary, API), MCU (alerts + failsafe + button), dual Wi-Fi roles, eMMC evidence, DP dashboard, camera, audio, GPIO — each with a live lamp |
| Technical execution | Real hostapd twins, real 802.11 parsing, 38 tests, scenario runner scoring against ground truth |
| Real-world impact | Low-cost per-building sensor, explained alerts, no cloud, data minimisation, 5G-ready alert architecture |
| Presentation clarity | Phone/lamps/dashboard change together; Walkthrough page tells the story with live data |

## Likely questions and answers

**Isn't a duplicate SSID enough to call it an evil twin?** No — enterprise networks run hundreds of APs per SSID.
That is why scenario E exists: two legitimate APs, zero alarms. A new BSSID is only SUSPICIOUS.

**What if the attacker clones the BSSID too?** Then identity fields are identical. We use the physics: each beacon
carries the transmitter's TSF clock; two radios produce two timelines, two sequence counters and twice the beacon rate.
We also measure clock skew. Persisting for 15 s → CONFIRMED (physical).

**Couldn't an attacker fake the TSF?** Some drivers allow setting TSF. Then skew (crystal error) and RF position
still differ, and the canary still fails. We never claim any single signal is unforgeable.

**Is your canary sending credentials to the attacker?** No. Phase 1 is wpa_supplicant's certificate *probe*: only an
anonymous outer identity, the exchange stops after the server certificate. Credentials (a dummy lab account) are used
only when the certificate hash equals our pinned certificate.

**What about WPA2-Personal networks?** Weaker: a completed handshake only proves the AP knows the key, which may be
public. It is opt-in, because the handshake also leaks material for an offline guess of the key. WPA3-SAE fixes that.
Open networks cannot be verified at all, and we say so (scenario C).

**Where is the AI?** On-device, unsupervised RF-signature model: per trusted AP a Gaussian over the RSSI vector of three
receivers, learned during LEARN; new BSSIDs get a χ² p-value. It runs in ~90 µs on the A53 CPU. We did not use the GPU
because it isn't needed, and we didn't train a classifier because a new site has no labelled attacks.

**Why do you need the MCU?** It drives the physical alerts deterministically and watches Linux: if heartbeats stop for
3 s, it shows FAULT by itself. A crashed security monitor must never look green.

**Why ESP32s if you have the ALFA?** Independent positions (RF signature), fixed-duty beacon-rate measurement and a
second clock for TSF tracks. They are 2.4 GHz-only, which we state.

**What's live and what's simulated?** Everything on the bench is live unless the source switch says *Simulated RF*;
then every screen, the phone and the LED matrix mark it. Validation keeps the two apart.

**Detection time?** Show the Validation live column (measured at rehearsal). Simulation measured ~0.5 s from the first
received beacon; on hardware add hostapd start-up and channel hopping.

**Does it capture campus traffic?** No. The kernel filter passes only beacons/deauth/disassoc; only our protected SSID is
kept; other APs are counted by hash; probe requests and data frames never reach user space.

**5G?** Not demonstrated: our GSM modem/SIM are not 5G. The architecture has modular alert sinks, so a USB 5G modem becomes
an out-of-band alert uplink, and the learn-watch-verify method maps to rogue small cells in private 5G.

**Scale?** One UNO Q per building or floor; incidents are JSON events that can be forwarded to a SIEM.
