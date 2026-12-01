"""Configuration: built-in defaults, overridden by a YAML file.

Search order: $TWINPROOF_CONFIG, /etc/twinproof/twinproof.yaml, <repo>/config/twinproof.yaml.
"""
from __future__ import annotations

import copy
import os
from pathlib import Path

import yaml

PKG = Path(__file__).resolve().parent
BACKEND = PKG.parent
REPO = BACKEND.parent

DEFAULTS: dict = {
    "site": {"name": "TwinProof Lab", "location": "Demo bench", "public_url": "http://twinproof.local:8080"},
    "server": {"host": "0.0.0.0", "port": 8080},
    "data_dir": "/var/lib/twinproof",
    "source": "live",                          # live | simulated  (switchable at run time)
    "protected_networks": [
        {"ssid": "TwinProof_Lab_Ent", "expected_security": "WPA2-ENT", "expected_channels": [1, 6],
         "verify": {"enterprise": {"server_cert_sha256": "", "ca_cert": "/etc/twinproof/certs/lab-ca.pem",
                                   "ca_subject": "TwinProof Lab CA", "domain_match": "radius.twinproof.lab",
                                   "identity": "canary_test_user@twinproof.lab", "anonymous_identity": "anonymous@twinproof.lab",
                                   "password": ""},
                    "psk": {"passphrase": "", "allow_handshake_test": False}}},
    ],
    "capture": {"interface": "wlx00c0cab6988c", "channels": [1, 6], "dwell_ms": 350, "sensor_id": "unoq-alfa"},
    "sensors": [
        {"id": "esp32-a", "hw_id": "esp1", "label": "Sensor A (ESP32-S3, channel 1)", "port": "auto", "position": [0.2, 1.8]},
        {"id": "esp32-b", "hw_id": "esp2", "label": "Sensor B (ESP32, channel 6)", "port": "auto", "position": [2.8, 1.8]},
    ],
    "sensor_channels": {"esp32-a": 1, "esp32-b": 6},
    "unoq_position": [1.5, 1.0],
    "canary": {"interface": "wlan0", "enabled": True, "timeout_s": 25, "allow_default_route": False, "run_dir": "/run/twinproof",
               "backend": "auto", "fallback_agents": []},
    "detection": {"auto_verify": True, "auto_verify_delay_s": 6, "resolve_after_s": 30, "clone_confirm_s": 15,
                  "rf_p_threshold": 0.001, "min_beacons_unknown": 3},
    # LED matrix: "udp-relay" = the team's App Lab relay on UDP 5006 (board/alert_test, verified on the board);
    # "router" = firmware/unoq_mcu over arduino-router (needs that sketch flashed instead).
    "mcu": {"enabled": True, "driver": "udp-relay", "udp": "127.0.0.1:5006", "socket": "/var/run/arduino-router.sock"},
    "voice": {"enabled": False, "alsa_device": "", "voice": "en-us+f3", "speed": 150},
    "ntfy": {"enabled": False, "url": "http://127.0.0.1:2586", "topic": "twinproof"},
    "discovery": {"enabled": True},              # UDP 38080 beacon so the phone app finds this server
    "camera": {"enabled": True, "device": "auto", "width": 640, "height": 480, "fps": 15},
    "lab": {"profiles": str(REPO / "lab" / "profiles.yaml"), "agent_token": "", "timeout_s": 8},
}


def _merge(a: dict, b: dict) -> dict:
    out = copy.deepcopy(a)
    for k, v in (b or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def config_path() -> Path | None:
    for p in (os.getenv("TWINPROOF_CONFIG"), "/etc/twinproof/twinproof.yaml", str(REPO / "config" / "twinproof.yaml")):
        if p and Path(p).is_file():
            return Path(p)
    return None


def load() -> dict:
    p = config_path()
    user = yaml.safe_load(p.read_text()) if p else {}
    cfg = _merge(DEFAULTS, user or {})
    cfg["_path"] = str(p) if p else None
    if os.getenv("TWINPROOF_DATA"):
        cfg["data_dir"] = os.environ["TWINPROOF_DATA"]
    if os.getenv("TWINPROOF_SOURCE"):
        cfg["source"] = os.environ["TWINPROOF_SOURCE"]
    if os.getenv("TWINPROOF_PORT"):
        cfg["server"]["port"] = int(os.environ["TWINPROOF_PORT"])
    lab_path = Path(cfg["lab"]["profiles"])
    if not lab_path.is_absolute():
        lab_path = REPO / lab_path
    cfg["_lab"] = yaml.safe_load(lab_path.read_text()) if lab_path.is_file() else {"profiles": {}, "roles": {}}
    return cfg


def public(cfg: dict) -> dict:
    """Configuration as shown in the UI (no passwords)."""
    safe = copy.deepcopy({k: v for k, v in cfg.items() if not k.startswith("_")})
    for n in safe.get("protected_networks", []):
        ent = n.get("verify", {}).get("enterprise", {})
        if ent.get("password"):
            ent["password"] = "•••• (dummy lab account)"
        psk = n.get("verify", {}).get("psk", {})
        if psk.get("passphrase"):
            psk["passphrase"] = "••••"
    safe.get("lab", {}).pop("agent_token", None)
    return safe
