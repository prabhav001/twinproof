#!/bin/bash
# TwinProof multi-channel beacon capture with the AWUS1900 (Member 1).
#
# Tunes the sniffer to each channel in turn and saves SECS seconds of BEACONS ONLY
# per channel. Deauth/disassoc frames are not saved here: on campus they carry
# other people's client MACs (CLAUDE.md data-handling rule). Data frames and probe
# requests are never captured. Receive only; nothing is transmitted.
#
# Run as root. The capture is long, so start it detached, for example:
#   sudo systemd-run --unit=twinproof-capture /bin/bash /home/arduino/capture_channels.sh
#   journalctl -u twinproof-capture -f
# Settings via environment: IF, SECS (default 20), CHANNELS, OUT.
# Writes OUT/beacons_ch<N>.pcap (channels with no beacons are not kept) and OUT/summary.csv,
# then puts the interface back on the channel it was on.

set -u
IF=${IF:-wlx00c0cab6988c}
SECS=${SECS:-20}
OUT=${OUT:-/home/arduino/captures/$(date -u +%F)}
CHANNELS=${CHANNELS:-"1 6 11 36 40 44 48 52 56 60 64 100 104 108 112 116 120 124 128 132 136 140 144 149 153 157 161 165"}
IW=/usr/sbin/iw

[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 1; }
[ "$($IW dev "$IF" info 2>/dev/null | awk '/type/{print $2}')" = monitor ] || { echo "$IF is not in monitor mode"; exit 1; }
ORIG=$($IW dev "$IF" info | awk '/channel/{print $2; exit}')

mkdir -p "$OUT"
echo "channel,seconds,beacons,file" > "$OUT/summary.csv"
echo "capturing $SECS s per channel on $IF into $OUT (was on channel ${ORIG:-?})"
for ch in $CHANNELS; do
    if ! $IW dev "$IF" set channel "$ch" 2>/dev/null; then
        echo "ch $ch: could not tune, skipped"
        echo "$ch,0,skipped," >> "$OUT/summary.csv"
        continue
    fi
    f="$OUT/beacons_ch$ch.pcap"
    timeout "$SECS" tcpdump -i "$IF" -Z root -U -w "$f" 'type mgt subtype beacon' 2>/dev/null
    n=$(tcpdump -r "$f" 2>/dev/null | wc -l)
    echo "ch $ch: $n beacons in ${SECS}s"
    if [ "$n" -gt 0 ]; then
        echo "$ch,$SECS,$n,$(basename "$f")" >> "$OUT/summary.csv"
    else
        echo "$ch,$SECS,0," >> "$OUT/summary.csv"
        rm -f "$f"
    fi
done

[ -n "$ORIG" ] && $IW dev "$IF" set channel "$ORIG"
chown -R arduino:arduino "$OUT"
echo "done; $IF back on channel ${ORIG:-?}"
