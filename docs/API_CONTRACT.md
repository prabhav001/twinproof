# API contract

Backend: Starlette on `http://<uno-q>:8080` (dashboard at `/`, phone app at `/#/m`). JSON everywhere.
Errors: `{code, message, hint}` with 409 (operation error), 423 (busy), 4xx.

## 1. Security event (one stream for every consumer)

`GET /api/stream` — Server-Sent Events. Each message: `id: <seq>` + `data: <event JSON>`. Reconnect with
`?since=<seq>` or the `Last-Event-ID` header: missed events are replayed from SQLite, then live.
Keep-alive comment every 15 s.

```json
{
  "seq": 214, "event_id": "9f1c…", "t": 1795589028.74,
  "event_type": "alarm",
  "severity": "critical",
  "verdict": "CONFIRMED_EVIL_TWIN",
  "ssid": "TwinProof-Lab", "bssid": "00:c0:ca:f9:33:45", "channel": 6, "rssi": -27.0,
  "detection_timestamp": 1795589028.74,
  "sensor_id": "esp32-a,esp32-b,unoq-alfa",
  "evidence": [{"code": "CANARY_CERT", "title": "Canary: RADIUS certificate is not ours", "severity": "critical", "category": "active", "detail": "…"}],
  "verification_status": "cert_mismatch",
  "confidence": "Confirmed by cryptographic proof",
  "acknowledgement_status": "unacknowledged",
  "incident_id": "INC-6b1d…", "alarm_id": "INC-6b1d…:CONFIRMED_EVIL_TWIN",
  "mode": "live",
  "message": "CONFIRMED EVIL TWIN: 00:c0:ca:f9:33:45 on 'TwinProof-Lab'",
  "data": {"reason_short": "Canary: RADIUS certificate is not ours. Unregistered BSSID…", "classification": "evil_twin"}
}
```

`confidence` is the evidence-strength label (never a percentage). `mode` is `live` | `simulated`.

| event_type | When | Consumers react |
|---|---|---|
| `system_started`, `mode_changed`, `state_reset` | lifecycle | UI refresh |
| `system_status` | overall level / ack state changed | top bar, MCU |
| `ap_discovered` | first beacon of a BSSID on a protected SSID | timeline |
| `verdict_changed` | per-BSSID verdict transition | AP table |
| `evidence_added` | new finding in an incident | timeline, evidence panel |
| **`alarm`** | incident escalates (NORMAL→SUSPICIOUS, →CONFIRMED). **Dedup key `alarm_id`** | phone full screen + sound, voice, ntfy, MCU |
| `verification_started` / `verification_result` | canary | phone "verification pending/result" |
| `incident_acknowledged` | ack from phone / dashboard / bench button | all sinks silence |
| `incident_resolved` | closed (`data.previous_verdict`, `data.how`) | phone RESOLVED screen |
| `sensor_status` | receiver state change | sensor views |
| `baseline_updated`, `learning` | LEARN / approve / remove | — |
| `scenario_started` / `scenario_finished` | demo runner | timeline |
| `alert_test` | test button | phone/MCU/voice test |

## 2. REST endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | liveness |
| GET | `/api/status` | level, mode, counts, sensors, latest event, `seq`, current job |
| GET | `/api/config` | public configuration (no secrets), lab roles/profiles |
| GET | `/api/aps` · `/api/aps/{bssid}` | live table · fingerprint detail (expected vs observed, RSSI history, tracks, skew, RF score, verification) |
| GET | `/api/sensors` | AWUS1900 + ESP32 nodes |
| GET | `/api/hardware` | live hardware checks (`ok/warn/fail/off/sim`) |
| GET | `/api/events?n=` · `?since=` | recent events / replay |
| GET | `/api/incidents` · `/api/incidents/{id}` | history · detail (evidence, timeline, latency, verification) |
| POST | `/api/incidents/{id}/ack` `{via}` · `/resolve` · `/api/incidents/ack-all` | lifecycle |
| GET | `/api/incidents/{id}/evidence.pcap` · `/snapshot.jpg` | Wireshark capture of the suspect's beacons · camera still |
| GET/POST | `/api/baseline` · `/learn {seconds}` · `/approve {bssid,label}` · `/clear` · DELETE `/api/baseline/{bssid}` | baseline |
| POST | `/api/verify/{bssid}` | canary |
| GET | `/api/verifications` | canary history |
| GET/POST | `/api/scenarios` · `/api/scenarios/{A..G}/run` | demo scenarios (job) |
| GET/POST | `/api/lab` · `/api/lab/reset` · `/api/lab/profile {role, profile|null}` | test APs |
| GET/POST | `/api/runs` · `/api/runs/clear {mode}` · `/api/metrics` | measured validation |
| GET | `/api/jobs/{id}` · `/api/jobs/{id}/events` (SSE, `event: end`) · POST `/api/jobs/cancel` | jobs |
| POST | `/api/mode {live|simulated}` · GET/POST `/api/settings {auto_verify}` | source, settings |
| POST | `/api/alerts/test {verdict, via}` | end-to-end alert test |
| GET | `/api/camera.mjpg` · `/api/camera/snapshot.jpg` · `/api/mcu` | camera, MCU status |

## 3. MCU (Router Bridge, MessagePack-RPC)

| Dir | Method | Params | Result |
|---|---|---|---|
| Linux→MCU | `tp_hb` | `[seq]` | `millis()` (RTT shown on Hardware page) |
| Linux→MCU | `tp_state` | `[level 0-4, silenced, simulated]` | `true` |
| MCU→Linux | `tp_button` | notify | → acknowledge all open incidents (`via: "UNO Q button"`) |
| MCU→Linux | `tp_boot` | notify `[version]` | — |

## 4. ESP32-S3 line protocol

See `firmware/esp32s3_sensor/README.md` (`hello`, `obs`, `da`, `hb`; host commands `?`, `P`, `C`, `H`).

## 5. Lab agent (Raspberry Pi)

Header `X-Lab-Token`. `GET /status` → `{role, profile, running, bssid, channel, security, log_tail, profiles}`;
`POST /profile {profile, mac?}` (allow-listed names from `lab/profiles.yaml`; `mac` only for clone profiles);
`POST /stop`. Returns 409 with hostapd's last log lines when the AP fails to start.

## 6. ntfy (phone background)

`POST http://127.0.0.1:2586` `{topic:"twinproof", title, message, priority (5 confirmed, 4 suspicious, 3 resolved), tags, click:"<public_url>/#/m/incident/<id>"}`.
