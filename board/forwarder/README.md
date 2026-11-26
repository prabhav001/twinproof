# UDP 5006 forwarder (board host)

App Lab runs the alert relay (`board/alert_test`) in a Docker container and can only
publish **TCP** ports (`app.yaml` `ports:` takes integers only). This small host service
listens on **UDP 5006** on the board and passes every datagram, unchanged, to the relay
container (`twinproof-alert-main-1`) on port 5006. The relay does all the validation.

```
engine (127.0.0.1) or laptop ──UDP 5006──> forwarder (host) ──UDP──> relay container ──Bridge.call──> MCU
```

- It finds the container IP with `docker inspect` and re-checks it at most every 5 s.
  The IP can change when the app restarts.
- If the app is not running, packets are dropped and a line is logged.
- Stdlib Python only. It runs as `arduino`, which is in the `docker` group.

## Install (needs sudo, run once)

From the laptop, with both files in the board's home folder (`scp` them there first):

```powershell
ssh -t arduino@<board-ip> "sudo install -m 755 ~/twinproof-udp-forward.py /usr/local/bin/ && sudo install -m 644 ~/twinproof-udp-forward.service /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now twinproof-udp-forward.service && systemctl status --no-pager twinproof-udp-forward.service"
```

Check it: `systemctl status twinproof-udp-forward.service` and `journalctl -u twinproof-udp-forward -f`.
Turn it off: `sudo systemctl disable --now twinproof-udp-forward.service`.

## Tested (2026-11-25, board on Wi-Fi)

- Laptop to board over UDP: NORMAL, CONFIRMED_IMPOSTOR and SUSPICIOUS were relayed.
  `not json` and an unknown state were dropped by the relay.
- On the board, sending to `127.0.0.1:5006` (the engine's path) worked.
- App stopped: the packet was dropped with a log line. App restarted (about 18 s):
  the next packet got through.
- Installed as `twinproof-udp-forward.service` (enabled, runs as `arduino`). Through the
  service, all three states from the laptop and from `127.0.0.1` were relayed, the two bad
  packets were dropped, extra JSON keys were ignored, and there were 0 `Bridge.call` failures.
- Reboot (power cycle on 2026-11-26): the service came back by itself and was active 8 minutes
  after boot. The relay app it forwards to did not, because no App Lab default app was set (fixed,
  see `board/alert_test/README.md`).
