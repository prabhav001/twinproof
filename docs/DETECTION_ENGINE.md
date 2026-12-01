# Detection engine

Source: `backend/twinproof/detection.py`, `fingerprint.py`, `ml.py`, `verification.py`.

## 1. Inputs

Only beacons, deauthentication and disassociation frames reach user space (kernel BPF in `tcpdump`).
Of those, only frames whose SSID is protected — or whose BSSID is approved — are processed and kept.
Each BSSID on a protected SSID gets an `APState` with one `SensorView` per receiver
(`unoq-alfa`, `esp32-a`, `esp32-b`).

| Signal | From | Reliability notes |
|---|---|---|
| SSID, BSSID | every receiver | trivially copied |
| Security class, RSN (ciphers, AKM, PMF) | beacon IE 48 / WPA vendor IE | copied easily, but a *downgrade* is itself suspicious |
| Element-layout hash | ordered IE ids + vendor OUI/type + content of stable IEs (rates, RSN, HT/VHT caps, country) | differs by chipset/driver/hostapd config; copyable with effort; never treated as proof |
| Beacon interval, rates, vendor IEs, PHY | beacon | as above, shown individually as diffs |
| Channel | DS parameter IE, radiotap | APs may change channel legitimately: low severity |
| TSF (64-bit µs) | beacon body | one radio = one monotonic clock; independent APs differ by their boot time |
| Sequence number | 802.11 header | one 12-bit counter per transmitter |
| Beacon rate | ESP32 summaries normalised by channel duty | a second transmitter doubles it |
| Clock skew (ppm) | regression of TSF on the receiver's µs clock (radiotap TSFT / esp_timer) | hardware crystal property (Jana & Kasera, IEEE TMC 2010); needs ≥ 15 s; temperature drift ~1 ppm |
| RSSI vector | 3 receivers at known positions | affected by people/objects; one evidence class only |
| Certificate SHA-256 / CA chain | canary on wlan0 | cryptographic: names are copyable, the key is not |

## 2. Evidence rules

| Code | Class | Severity | Fires when |
|---|---|---|---|
| `UNKNOWN_BSSID` | identity | medium | protected SSID from a BSSID not in the baseline (after ≥ 3 beacons; skipped while the baseline is empty) |
| `LAA_BSSID` | identity | low | unknown BSSID with the locally-administered bit set |
| `OUI_UNFAMILIAR` | identity | low | unknown BSSID whose OUI no approved AP uses |
| `SECURITY_DOWNGRADE` | configuration | high | security rank below the expected one (e.g. WPA2-ENT → OPEN) |
| `SECURITY_MISMATCH` | configuration | high/medium | different class, high when enterprise ↔ personal |
| `CONFIG_VARIANTS` | configuration | high | approved BSSID alternating between security configurations (> 15 % each) |
| `RSN_MISMATCH` | configuration | medium | same class, different RSN parameters |
| `FINGERPRINT_DEVIATION` | configuration | medium | element layout / rates / interval / vendor / PHY / country differ from the approved AP (or the fleet for unknown BSSIDs) |
| `UNEXPECTED_CHANNEL` | configuration | low | channel outside the network's channel plan |
| `CLONE_TSF` | physical | critical | ≥ 2 concurrent TSF tracks (each ≥ 6 beacons in 30 s, alive in last 10 s) on one receiver |
| `CLONE_SEQ` | physical | high | ≥ 2 concurrent sequence counters (only if no TSF evidence) |
| `BEACON_RATE` | physical | medium | fixed-duty receiver sees > 1.6 × 1/(interval·1.024 ms) |
| `SKEW_MISMATCH` | physical | high | |skew − baseline| > max(2 ppm, 4σ) |
| `RF_LOCATION` | physical | medium | RF-signature p-value < 0.001 against the AP's own profile (approved) or every approved profile (unknown) |
| `DEAUTH_FLOOD` | physical | medium | ≥ 15 deauth/disassoc frames in 10 s naming the BSSID |
| `CANARY_CERT` | active | critical | probe certificate SHA-256 ≠ pinned lab cert, or CA validation fails |
| `CANARY_PSK` | active | high | handshake fails with the correct key (opt-in PSK test) |
| `CANARY_PASS` / `CANARY_NA` / `CANARY_INCONCLUSIVE` | active | info | recorded, never raises severity |

## 3. Verdicts

```
NORMAL               no evidence of severity ≥ medium
SUSPICIOUS           ≥ 1 medium+ passive item
CONFIRMED_EVIL_TWIN  (critical/high ACTIVE failure  AND  ≥ 1 medium+ PASSIVE item)
                     OR  CLONE_TSF persisting ≥ 15 s (one BSSID, two clocks)
```

* A canary failure **alone** never confirms (a misconfigured probe on a clean, approved AP stays
  NORMAL — unit test `test_canary_alone_on_a_trusted_ap_does_not_confirm`).
* A timeout or unreachable AP never confirms.
* Open networks: the canary returns `not_applicable` — an open AP has no cryptographic identity. Scenario C
  therefore ends at SUSPICIOUS (HIGH), and the UI says why.

**Classification** (separates the two halves of the problem statement):
`trusted` · `suspected_twin` · `evil_twin` (proven by the canary) · `cloned_bssid` (proven by physics) ·
`rogue_ap` (unregistered BSSID that *passes* the canary: an unauthorised AP bridged into our RADIUS
infrastructure) · `anomalous_trusted` (approved BSSID behaving abnormally, e.g. deauth flood).

**Strength label instead of a fake confidence %:** number of independent evidence classes with medium+
findings → "Low suspicion from 1 independent evidence class", "Medium … 2", "High … 3+"; confirmed verdicts say
which proof ("Confirmed by cryptographic proof" / "Confirmed by physical proof"). The only probability shown is the RF model's χ² p-value, labelled as such.

## 4. Edge ML: RF-signature model

* Task: "is this signal pattern consistent with any trusted AP's position?" — unsupervised because a new
  site never has labelled attacks.
* Model per approved AP: mean vector μ and covariance Σ of 1 Hz RSSI vectors collected in LEARN;
  Σ ← 0.7·S + 0.3·diag(S) + 9 dB²·I (shrinkage + fading floor).
* Score: d² = (x−μ)ᵀΣ⁻¹(x−μ) over receivers present; p = χ²_sf(d², k). Threshold p < 0.001 (k = 3 → d² > 16.27).
* Cost: measured **~90 µs** per inference on CPU (Validation page). GPU not used, stated.
* Why not a classifier? No ground-truth attack data at deployment; a supervised model trained on our
  bench would learn the bench. Why not Isolation Forest? With 3 dimensions a Gaussian gives a calibrated,
  explainable p-value with the same detection power and no extra dependency.
* Limits: an impostor placed beside a trusted AP is not separable by RSSI → only one evidence class.

## 5. Canary verification

1. Preflight: `wpa_supplicant` present, wlan0 exists, **wlan0 is not the default route**.
2. Enterprise probe: `ca_cert="probe://"`, anonymous outer identity, pinned BSSID and frequency. wpa_supplicant
   reports `CTRL-EVENT-EAP-PEER-CERT depth=0 subject=… hash=<sha256>`; the exchange stops — no inner credentials.
3. Hash ≠ pin → `cert_mismatch` (critical). Hash = pin → PEAP/MSCHAPv2 with `ca_cert` (lab CA) + `domain_match`
   and a dummy lab account; `EAP-SUCCESS` → `cert_pinned_ok`; `TLS-CERT-ERROR` → `ca_untrusted`.
4. WPA2-PSK (opt-in): handshake ok / `WRONG_KEY`. Stated weakness: success only proves knowledge of the key;
   the handshake exposes material for an offline guess of the key, so use a lab-only key. WPA3-SAE avoids that.

## 6. Incident lifecycle

opened on first SUSPICIOUS → escalated (new `alarm_id`, previous acknowledgement cleared) → acknowledged
(phone / dashboard / bench button; all sinks silence) → resolved (operator, AP unseen 30 s, AP approved,
evidence cleared for 10 s if not confirmed, lab reset). Confirmed incidents never auto-clear while the AP is on air.

## 7. Known limitations

* 2.4 GHz channels 1 and 6 only in the committed demo; 5 GHz monitor capture is listed by `iw` but not validated.
* Channel hopping means each channel is listened to ~50 % of the time; the ESP32s also hop, so beacon-rate
  evidence relies on their duty-normalised counts.
* Radiotap TSFT behaviour of rtw88 across channel switches is unverified; TSF tracks therefore use the
  kernel capture time for the AWUS1900, and skew regression is segmented at clock jumps.
* An attacker able to set the TSF (some drivers expose it) and transmit only when the real AP is silent
  could defeat CLONE_TSF; skew and RF position remain.
* No deauthentication is ever transmitted by TwinProof; the deauth scenario is simulation-only.
