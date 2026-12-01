#!/usr/bin/env bash
# Put the UNO Q on the lab Ethernet with a fixed address and free wlan0 for the canary.
#   sudo bash deploy/unoq/lab-network.sh [192.168.50.20]
# Over Wi-Fi it finishes first and disconnects wlan0 5 s later (your session then drops; reconnect over the cable).
set -euo pipefail
IP=${1:-192.168.50.20}
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
ETH=$(ls /sys/class/net | grep -E '^(enx|eth|end)' | head -n1 || true)
[ -n "$ETH" ] || { echo "no USB Ethernet adapter found: plug the hub's Ethernet in"; exit 1; }
LOCAL_SSH=$(echo "${SSH_CONNECTION:-}" | awk '{print $3}')
OVER_WIFI=0
if [ -n "$LOCAL_SSH" ] && ip -4 addr show wlan0 2>/dev/null | grep -q "inet $LOCAL_SSH/"; then OVER_WIFI=1; fi
echo "== $ETH -> $IP/24 (fixed, no gateway)"
nmcli connection delete twinproof-lab >/dev/null 2>&1 || true
nmcli connection add type ethernet ifname "$ETH" con-name twinproof-lab ipv4.method manual ipv4.addresses "$IP/24" \
  ipv4.never-default yes ipv6.method disabled connection.autoconnect yes connection.autoconnect-priority 100 >/dev/null
nmcli connection up twinproof-lab >/dev/null
echo "== wlan0: no saved Wi-Fi may auto-join (the canary owns this radio)"
nmcli -t -f NAME,TYPE connection show | awk -F: '$2 ~ /wireless/ {print $1}' | while read -r c; do
  nmcli connection modify "$c" connection.autoconnect no && echo "   autoconnect off: $c"
done
ip -4 addr show "$ETH" | grep inet || true
if [ "$OVER_WIFI" = 1 ]; then
  systemctl stop twinproof-wlan-free 2>/dev/null || true
  systemd-run --unit=twinproof-wlan-free --on-active=5 /bin/sh -c "nmcli device disconnect wlan0" >/dev/null
  echo
  echo "You are connected over Wi-Fi: in 5 seconds wlan0 disconnects and this session drops."
  echo "Reconnect over the lab switch:   ssh arduino@$IP"
  exit 0
fi
nmcli device disconnect wlan0 >/dev/null 2>&1 || true
if ip route show default | grep -q 'dev wlan0'; then echo "   !! wlan0 still has the default route"; else echo "   ok: wlan0 carries no default route"; fi
