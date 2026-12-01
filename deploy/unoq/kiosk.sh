#!/usr/bin/env bash
# Show the TwinProof operations dashboard full-screen on the monitor attached to the UNO Q
# (USB-C DisplayPort Alt-Mode through the hub).  Run from the board's desktop session.
#   ./deploy/unoq/kiosk.sh            -> operations view
#   ./deploy/unoq/kiosk.sh demo       -> demo-control view
VIEW=${1:-ops}
URL="http://127.0.0.1:8080/#/${VIEW}"
BROWSER=$(command -v chromium || command -v chromium-browser || command -v firefox-esr || true)
if [ -z "$BROWSER" ]; then
  echo "No browser found: sudo apt install chromium   (or open $URL from a laptop on the lab network)"; exit 1
fi
if [[ "$BROWSER" == *firefox* ]]; then
  exec "$BROWSER" --kiosk "$URL"
fi
exec "$BROWSER" --kiosk --noerrdialogs --disable-infobars --autoplay-policy=no-user-gesture-required \
     --check-for-update-interval=31536000 "$URL"
