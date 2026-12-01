#!/usr/bin/env python3
"""Pre-demo check: one line per part, from the running TwinProof server.

    python3 /opt/twinproof/deploy/unoq/preflight.py            # on the board
    python deploy/unoq/preflight.py http://192.168.50.20:8080  # from the laptop
"""
import json
import sys
import urllib.request

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080").rstrip("/")
MARK = {"ok": "PASS", "sim": "SIM ", "warn": "WARN", "fail": "FAIL", "off": "off "}


def get(path, method="GET"):
    req = urllib.request.Request(BASE + path, data=b"{}" if method == "POST" else None, method=method,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=40) as r:
        return json.loads(r.read())


try:
    st = get("/api/status")
except Exception as exc:                                  # noqa: BLE001
    sys.exit(f"FAIL  TwinProof server at {BASE} is not answering: {exc}")
print(f"TwinProof at {BASE}: source {st.get('mode')}, level {st.get('level')}, "
      f"{st.get('approved_total')} approved BSSID(s), receivers {st.get('sensors_active')}/{st.get('sensors_total')}")
hw = get("/api/hardware")
checks = hw.get("checks", hw) if isinstance(hw, dict) else hw
bad = 0
for c in checks:
    m = MARK.get(c.get("status"), c.get("status", "?"))
    bad += c.get("status") == "fail"
    print(f"{m}  {c.get('group', ''):8s} {c.get('label', '')[:52]:52s} {str(c.get('detail', ''))[:70]}")
    if c.get("status") in ("fail", "warn") and c.get("hint"):
        print(f"      -> {c['hint'][:150]}")
print()
print("READY" if bad == 0 else f"NOT READY: {bad} failing check(s)")
sys.exit(1 if bad else 0)
