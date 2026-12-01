#!/usr/bin/env bash
# Install the TwinProof lab agent on a Raspberry Pi (Pi 5 or Pi 4, Raspberry Pi OS Bookworm/Trixie).
#
# Step 1, while the Pi still has internet (home Wi-Fi or a phone hotspot):
#   sudo ./install.sh --packages
# Step 2, on the lab Ethernet, from the bundle copied off the UNO Q (lab/make_lab_bundle.sh):
#   sudo ./install.sh --role trusted  --ip 192.168.50.11 --default trusted-ent            # Pi 5 #1
#   sudo ./install.sh --role twin     --ip 192.168.50.12                                  # Pi 5 #2
#   sudo ./install.sh --role trusted2 --ip 192.168.50.13 --esp                            # Pi 5 #3 (+ ESP32 node 2)
#   sudo ./install.sh --role twin     --ip 192.168.50.14 --esp --camera                   # Pi 4 spare (+ node 1, webcam)
# Options: --board 192.168.50.20 (UNO Q address for the ESP forwarder), --iface wlan0, --keep-wifi (do not
# take wlan0 away from NetworkManager; only for testing).  Safe to run again.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROLE=""; IP=""; DEFAULT=""; ESP=0; CAM=0; BOARD=192.168.50.20; IFACE=wlan0; PKG_ONLY=0; KEEP_WIFI=0
while [ $# -gt 0 ]; do
  case "$1" in
    --packages) PKG_ONLY=1 ;;
    --role) ROLE=$2; shift ;;
    --ip) IP=$2; shift ;;
    --default) DEFAULT=$2; shift ;;
    --esp) ESP=1 ;;
    --camera) CAM=1 ;;
    --board) BOARD=$2; shift ;;
    --iface) IFACE=$2; shift ;;
    --keep-wifi) KEEP_WIFI=1 ;;
    *) echo "unknown option $1"; exit 2 ;;
  esac
  shift
done
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }

PKGS="hostapd python3-yaml iw rfkill wpasupplicant curl ffmpeg"
missing() { for p in $PKGS; do dpkg -s "$p" >/dev/null 2>&1 || echo "$p"; done; }
if [ "$PKG_ONLY" = 1 ]; then
  apt-get update && apt-get install -y $PKGS
  systemctl disable --now hostapd 2>/dev/null || true; systemctl mask hostapd 2>/dev/null || true
  echo "Packages installed. Now connect this Pi to the lab switch and run step 2."
  exit 0
fi
[ -n "$ROLE" ] && [ -n "$IP" ] || { echo "need --role and --ip (or --packages first)"; exit 2; }
case "$ROLE" in trusted|trusted2|twin) ;; *) echo "role must be trusted, trusted2 or twin"; exit 2 ;; esac
M=$(missing | tr '\n' ' ')
[ -z "$M" ] || { echo "missing packages: $M -> run 'sudo ./install.sh --packages' with internet first"; exit 1; }
for f in certs/lab-secrets.env profiles.yaml twinproof_lab_agent.py twinproof/verification.py; do
  [ -f "$HERE/$f" ] || { echo "missing $f: copy the whole bundle from the UNO Q (lab/make_lab_bundle.sh)"; exit 1; }
done
# shellcheck disable=SC1091
. "$HERE/certs/lab-secrets.env"

echo "== Wi-Fi country and radio"
if command -v raspi-config >/dev/null; then raspi-config nonint do_wifi_country IN || true; fi
iw reg set IN || true
rfkill unblock wlan || true
systemctl disable --now hostapd 2>/dev/null || true; systemctl mask hostapd 2>/dev/null || true

echo "== agent files"
install -d /opt/twinproof-lab/twinproof /etc/twinproof-lab/certs /run/twinproof-lab
install -m 755 "$HERE/twinproof_lab_agent.py" "$HERE/esp_forward.py" /opt/twinproof-lab/
install -m 644 "$HERE/profiles.yaml" /opt/twinproof-lab/profiles.yaml
install -m 644 "$HERE/twinproof/"*.py /opt/twinproof-lab/twinproof/
if [ -f "$HERE/cam_stream.sh" ]; then install -m 755 "$HERE/cam_stream.sh" /opt/twinproof-lab/; fi
# the trusted APs get only the lab cert, the impostor only the rogue cert
if [ "$ROLE" = "twin" ]; then P=rogue; else P=lab; fi
rm -f /etc/twinproof-lab/certs/*
install -m 644 "$HERE/certs/$P-ca.pem" "$HERE/certs/$P-radius.pem" /etc/twinproof-lab/certs/
install -m 600 "$HERE/certs/$P-radius.key" /etc/twinproof-lab/certs/
# the lab CA where the canary expects it, for a canary run on this Pi (fallback radio)
install -d /etc/twinproof/certs && install -m 644 "$HERE/certs/lab-ca.pem" /etc/twinproof/certs/lab-ca.pem
umask 077
cat > /etc/twinproof-lab/agent.yaml <<EOF
role: $ROLE
token: "$AGENT_TOKEN"
iface: $IFACE
port: 8780
profiles: /opt/twinproof-lab/profiles.yaml
certs: /etc/twinproof-lab/certs
default_profile: "$DEFAULT"
radius_identity: "canary_test_user@twinproof.lab"
radius_password: "$CANARY_PASSWORD"
EOF
umask 022

echo "== services"
cat > /etc/systemd/system/twinproof-lab-agent.service <<EOF
[Unit]
Description=TwinProof lab agent ($ROLE)
After=network.target

[Service]
ExecStartPre=-/usr/sbin/rfkill unblock wlan
ExecStart=/usr/bin/python3 /opt/twinproof-lab/twinproof_lab_agent.py
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
if [ "$ESP" = 1 ]; then
  cat > /etc/systemd/system/twinproof-esp-forward.service <<EOF
[Unit]
Description=TwinProof ESP32 sniffer -> UNO Q (UDP 5005)
After=network.target

[Service]
ExecStart=/usr/bin/python3 /opt/twinproof-lab/esp_forward.py --board $BOARD
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
  systemctl enable twinproof-esp-forward
fi
if [ "$CAM" = 1 ]; then
  cat > /etc/systemd/system/twinproof-camera.service <<EOF
[Unit]
Description=TwinProof bench camera (MJPEG on port 8781)
After=network.target

[Service]
ExecStart=/opt/twinproof-lab/cam_stream.sh
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
  systemctl enable twinproof-camera
fi
systemctl daemon-reload
systemctl enable twinproof-lab-agent

echo "== network: eth0 = $IP/24 (no gateway), $IFACE left to the agent"
if [ "$KEEP_WIFI" = 0 ]; then
  install -d /etc/NetworkManager/conf.d
  printf '[keyfile]\nunmanaged-devices=interface-name:%s\n' "$IFACE" > /etc/NetworkManager/conf.d/99-twinproof-lab.conf
fi
nmcli -t -f NAME,TYPE connection show | awk -F: '$2 ~ /ethernet/ {print $1}' | while read -r c; do
  if [ "$c" != "twinproof-lab" ]; then nmcli connection modify "$c" connection.autoconnect no || true; fi
done
nmcli connection delete twinproof-lab >/dev/null 2>&1 || true
nmcli connection add type ethernet ifname eth0 con-name twinproof-lab ipv4.method manual ipv4.addresses "$IP/24" \
  ipv4.never-default yes ipv6.method disabled connection.autoconnect yes connection.autoconnect-priority 100 >/dev/null
SVCS="twinproof-lab-agent"
if [ "$ESP" = 1 ]; then SVCS="$SVCS twinproof-esp-forward"; fi
if [ "$CAM" = 1 ]; then SVCS="$SVCS twinproof-camera"; fi
# The switch to the lab network takes Wi-Fi away (the access point needs the radio). Run it a few seconds
# after this script ends, so an SSH session over Wi-Fi does not cut the installer off halfway.
systemctl stop twinproof-lab-net 2>/dev/null || true
systemd-run --unit=twinproof-lab-net --on-active=5 /bin/sh -c \
  "systemctl reload NetworkManager || systemctl restart NetworkManager; nmcli connection up twinproof-lab; systemctl restart $SVCS" >/dev/null
echo
echo "Installed role '$ROLE'. In 5 seconds this Pi moves to the lab network: eth0 = $IP, Wi-Fi given to the agent."
echo "If you are connected over Wi-Fi, this session will now drop. Reconnect over the lab switch:"
echo "    ssh <user>@$IP"
echo "then check:  sudo python3 /opt/twinproof-lab/twinproof_lab_agent.py --selftest"
