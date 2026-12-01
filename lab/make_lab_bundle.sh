#!/usr/bin/env bash
# Make everything the lab needs, once, on the UNO Q (or any Linux box with openssl):
#   lab certificates (trusted + rogue), a random agent token and a random dummy canary password,
# and pack what the Raspberry Pis need into lab/bundle/ (the Pis copy it with scp).
#   ./lab/make_lab_bundle.sh            # keeps existing certs/secrets if present
#   ./lab/make_lab_bundle.sh --new      # make new ones (then reinstall every Pi and the board)
# Nothing made here may be committed: lab/certs/out and lab/bundle are in .gitignore.
set -euo pipefail
LAB=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$LAB/.." && pwd)
OUT="$LAB/certs/out"
if [ "${1:-}" = "--new" ]; then rm -rf "$OUT" "$LAB/bundle"; fi
if [ ! -f "$OUT/lab-radius.pem" ]; then
  bash "$LAB/certs/make_certs.sh"
fi
if [ ! -f "$OUT/lab-secrets.env" ]; then
  rnd() { head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c "$1"; }
  umask 077
  cat > "$OUT/lab-secrets.env" <<EOT
# TwinProof lab secrets (made by make_lab_bundle.sh $(date -I)). Lab-only dummy values. Never commit.
AGENT_TOKEN=$(rnd 32)
CANARY_PASSWORD=$(rnd 20)
EOT
  echo "made $OUT/lab-secrets.env"
fi
B="$LAB/bundle"
rm -rf "$B"; mkdir -p "$B/twinproof" "$B/certs"
cp "$LAB/pi-agent/"*.py "$LAB/pi-agent/"*.sh "$B/"
cp "$LAB/profiles.yaml" "$B/"
cp "$REPO/backend/twinproof/verification.py" "$REPO/backend/twinproof/dot11.py" "$REPO/backend/twinproof/models.py" "$B/twinproof/"
: > "$B/twinproof/__init__.py"
cp "$OUT"/lab-ca.pem "$OUT"/lab-radius.pem "$OUT"/lab-radius.key "$OUT"/rogue-ca.pem "$OUT"/rogue-radius.pem "$OUT"/rogue-radius.key \
   "$OUT/lab-secrets.env" "$B/certs/"
chmod 600 "$B/certs/"*.key "$B/certs/lab-secrets.env"
chmod 755 "$B/"*.sh
echo
echo "Bundle ready: $B"
echo "Pinned lab RADIUS certificate: $(cat "$OUT/lab-radius.sha256")"
echo "On each Pi:  scp -r arduino@192.168.50.20:$B ~/lab-bundle   then   sudo bash ~/lab-bundle/install.sh ..."
