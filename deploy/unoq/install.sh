#!/usr/bin/env bash
# Install TwinProof on the Arduino UNO Q (Debian 13).  From the repository root on the board:
#   bash lab/make_lab_bundle.sh                # once: lab certificates + secrets + the Pi bundle
#   sudo bash deploy/unoq/install.sh           # packages (needs internet once), code, config, service
#   sudo bash deploy/unoq/lab-network.sh       # then: fixed lab IP on Ethernet, wlan0 freed for the canary
# Safe to run again; it never touches the network (that is lab-network.sh).
set -euo pipefail
REPO=$(cd "$(dirname "$0")/../.." && pwd)
DEST=/opt/twinproof
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }

PKGS="python3-starlette python3-uvicorn python3-numpy python3-yaml tcpdump iw wpasupplicant curl openssl"
MISSING=$(for p in $PKGS; do dpkg -s "$p" >/dev/null 2>&1 || echo -n "$p "; done)
if [ -n "$MISSING" ]; then
  echo "== packages: $MISSING"
  apt-get update && apt-get install -y $MISSING
fi

echo "== code -> $DEST"
install -d "$DEST"
rm -rf "$DEST/backend" "$DEST/config" "$DEST/lab" "$DEST/deploy"
cp -r "$REPO/backend" "$REPO/config" "$REPO/deploy" "$DEST/"
install -d "$DEST/lab" && cp -r "$REPO/lab/profiles.yaml" "$REPO/lab/pi-agent" "$DEST/lab/"
rm -rf "$DEST/backend/.venv" "$DEST/backend/tests/__pycache__"
if [ -d "$REPO/frontend/dist" ]; then install -d "$DEST/frontend"; rm -rf "$DEST/frontend/dist"; cp -r "$REPO/frontend/dist" "$DEST/frontend/"; fi

echo "== configuration"
install -d /etc/twinproof /etc/twinproof/certs /var/lib/twinproof
[ -f /etc/twinproof/twinproof.yaml ] || cp "$REPO/config/twinproof.yaml" /etc/twinproof/twinproof.yaml
OUT="$REPO/lab/certs/out"
if [ -f "$OUT/lab-secrets.env" ] && [ -f "$OUT/lab-ca.pem" ]; then
  install -m 644 "$OUT/lab-ca.pem" /etc/twinproof/certs/lab-ca.pem
  # shellcheck disable=SC1091
  . "$OUT/lab-secrets.env"
  PIN=$(cat "$OUT/lab-radius.sha256") TOKEN="$AGENT_TOKEN" PW="$CANARY_PASSWORD" python3 - <<'PY'
import os, yaml
p = "/etc/twinproof/twinproof.yaml"
c = yaml.safe_load(open(p)) or {}
c.setdefault("lab", {})["agent_token"] = os.environ["TOKEN"]
c["lab"]["profiles"] = "/opt/twinproof/lab/profiles.yaml"
for n in c.get("protected_networks", []):
    ent = n.setdefault("verify", {}).setdefault("enterprise", {})
    ent["server_cert_sha256"] = os.environ["PIN"]
    ent["password"] = os.environ["PW"]
with open(p, "w") as f:
    yaml.safe_dump(c, f, sort_keys=False)
print("   secrets and pinned certificate written to", p)
PY
  chmod 600 /etc/twinproof/twinproof.yaml
else
  echo "   !! lab/certs/out/lab-secrets.env missing: run 'bash lab/make_lab_bundle.sh' first, then this again"
fi

echo "== keep ModemManager off the ESP32 serial ports"
cat > /etc/udev/rules.d/90-twinproof-esp32.rules <<'R'
# ESP32-S3 native USB and CP210x bridges: never probed as modems
ATTRS{idVendor}=="303a", ENV{ID_MM_DEVICE_IGNORE}="1"
ATTRS{idVendor}=="10c4", ATTRS{idProduct}=="ea60", ENV{ID_MM_DEVICE_IGNORE}="1"
R
udevadm control --reload-rules || true

echo "== service"
install -m 644 "$REPO/deploy/unoq/twinproof.service" /etc/systemd/system/twinproof.service
systemctl daemon-reload
systemctl enable twinproof.service
systemctl restart twinproof.service
sleep 4
systemctl --no-pager --lines=3 status twinproof.service || true

echo "== team services this depends on"
for s in twinproof-monitor.service twinproof-udp-forward.service; do
  printf '   %-32s %s\n' "$s" "$(systemctl is-enabled "$s" 2>/dev/null || echo missing)/$(systemctl is-active "$s" 2>/dev/null || true)"
done
echo "   LED relay app (App Lab default):  $(sudo -u arduino arduino-app-cli properties get default 2>/dev/null || echo 'unknown - check arduino-app-cli')"
echo
echo "Next: sudo bash deploy/unoq/lab-network.sh   (run it over the Ethernet cable, not over Wi-Fi)"
