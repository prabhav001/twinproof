"""Start TwinProof (backend + dashboard + mobile app on one port).

    sudo python3 backend/run.py                       # live: AWUS1900 + ESP32 nodes + canary
    TWINPROOF_SOURCE=simulated python3 backend/run.py # simulated RF environment (labelled)

Root is needed in live mode (monitor capture, channel hopping, wpa_supplicant on wlan0).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from twinproof.api import run  # noqa: E402

if __name__ == "__main__":
    run()
