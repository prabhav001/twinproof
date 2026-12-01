# TwinProof — Wi-Fi evil-twin detector on the Arduino UNO Q

IIITB COMET Foundation × Qualcomm Hackathon 2026 · Problem Statement 02 (Wi-Fi Security).

Learn the real network → watch the air with three receivers → make a suspect prove its identity with a
canary client → explain every alert. Everything runs on the UNO Q.

| Read first | |
|---|---|
| [docs/DEMO_RUNBOOK.md](docs/DEMO_RUNBOOK.md) | setup, bring-up, 4-minute script, fallbacks |
| [docs/MASTER_ARCHITECTURE.md](docs/MASTER_ARCHITECTURE.md) | architecture, alternatives, data flow, failure handling |
| [docs/DETECTION_ENGINE.md](docs/DETECTION_ENGINE.md) | evidence rules, verdicts, ML, canary, limits |
| [docs/HARDWARE_UTILISATION.md](docs/HARDWARE_UTILISATION.md) | every board capability and lab item |
| [docs/API_CONTRACT.md](docs/API_CONTRACT.md) | event schema, REST, MCU, ESP32, lab agent |
| [docs/TESTING_AND_VALIDATION.md](docs/TESTING_AND_VALIDATION.md) | tests, scenarios, measured results |
| [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) | remaining steps to the 27 Nov demo |
| [docs/PITCH_AND_PRESENTATION.md](docs/PITCH_AND_PRESENTATION.md) | story, slides, judge Q&A |

## Run it

On the real hardware (UNO Q, four Raspberry Pis, ESP32 nodes, webcam, phone): follow the **TwinProof hardware runbook** (https://claude.ai/artifact/1D3utuS1ANf1mS1JALF487). In short: `start-twinproof.bat` option 6 copies TwinProof to the board, then `bash lab/make_lab_bundle.sh`, `sudo bash deploy/unoq/install.sh`, one `lab/pi-agent/install.sh` line per Pi, `sudo bash deploy/unoq/lab-network.sh`, and `start-twinproof.bat` option 2 on the laptop.

On a Windows laptop: double-click **`start-twinproof.bat`**. Option 1 runs the backend, dashboard and
phone app in simulated RF; option 2 starts the service on the UNO Q over SSH, checks the three Pi lab
agents and opens the board's dashboard. It creates `backend\.venv` and installs packages on first run.

Anywhere, without hardware (labelled simulation):
```bash
pip install starlette uvicorn numpy pyyaml
TWINPROOF_SOURCE=simulated TWINPROOF_DATA=/tmp/tp python3 backend/run.py   # http://localhost:8080
python3 -m pytest backend/tests -q
```

Frontend: `frontend/dist` is prebuilt. To rebuild: `cd frontend && npm install && npm run build`
(same toolchain as the UWB Security Lab, whose design system the dashboard reuses).

## Layout

```
backend/twinproof   capture, parser, fingerprints, detection, ML, canary, events, store, MCU, sensors, lab, API
backend/tests       38 tests
frontend            React dashboard (Overview, Operations, Live demo, AP, Incident, Hardware, Validation, Walkthrough) + phone PWA
firmware            unoq_mcu (STM32 sketch), esp32s3_sensor
lab                 profiles.yaml, Pi agent, certificate script
deploy/unoq         install.sh, systemd unit, kiosk, network notes
config              twinproof.yaml
```

Safety: own isolated lab network only, dummy credentials, no deauthentication transmitted, only the protected
SSID is stored.
