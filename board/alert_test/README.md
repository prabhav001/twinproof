# alert_test: UDP 5006 relay and alert sketch (Member 1)

An App Lab app for the UNO Q. The Python side listens on **UDP 5006** for the
engine's alert state and passes it to the MCU over the Bridge. The sketch shows
it on the small red LED and the 8x13 LED matrix.

| State (JSON `state`) | Code | Small LED | Matrix |
|---|---|---|---|
| `NORMAL` | 0 | off | tick, steady |
| `SUSPICIOUS` | 1 | slow blink (1 s) | `!`, slow blink |
| `CONFIRMED_IMPOSTOR` | 2 | fast blink (150 ms) | `X`, fast blink |

## Files

- `python/main.py`: the relay. It accepts `{"state": "NORMAL" | "SUSPICIOUS" | "CONFIRMED_IMPOSTOR"}`
  and calls `Bridge.call("set_state", 0|1|2)`. It drops anything that is not a JSON object
  with one of those exact strings (extra keys are ignored). It re-sends the current state
  every 5 s so the MCU catches up after a reset, and keeps the last state if the engine goes quiet.
- `sketch/sketch.ino`: provides `set_state` with `Bridge.provide`.
- `app.yaml`, `sketch/sketch.yaml`: App Lab app files, in the same format App Lab generates.
- On the board this app lives in `~/ArduinoApps/twinproof-alert`. The older stage-1 test is
  still there as `blink-led-3-stated`.

## Status

- Verified on the board (2026-11-23): `Bridge.call` / `Bridge.provide` and the small-LED blink.
- Verified on the board (2026-11-25): the app compiles and starts with
  `arduino-app-cli app start ~/ArduinoApps/twinproof-alert`. The relay received a UDP packet
  sent to the container from the board and called `Bridge.call("set_state", 1)` with no error.
  The 5 s refresh ran for 15 minutes with no Bridge errors.
- Verified by eye (2026-11-25): all three matrix icons and blink speeds, with the small LED
  mirroring the blink, driven over UDP from the laptop through `board/forwarder`.
- Tested on the laptop: the JSON checks and the relay logic, with the Bridge stubbed out and
  real UDP packets sent to `127.0.0.1:5006`.

## Changing the icons

The three drawings are text arrays near the top of `sketch/sketch.ino`:
`ICON_TICK` (NORMAL), `ICON_WARN` (SUSPICIOUS) and `ICON_X` (CONFIRMED_IMPOSTOR).
Each is 8 rows of exactly 13 characters: `#` = LED on, `.` = off. Row 0 is the top.

```
const char* const ICON_WARN[H] = {
    ".....###.....",   // row 0 (top)
    ...
    "......#......",   // row 7 (bottom)
};
```

Other knobs in the same file:
- Blink speed: `1000` (SUSPICIOUS) and `150` (CONFIRMED_IMPOSTOR), in ms, in `loop()`.
- Brightness: `LIT`, 0 to 7.
- NORMAL does not blink. To make it blink, remove the `s != 0` check in `loop()`.

To put a change on the board:

```powershell
scp board/alert_test/sketch/sketch.ino arduino@<board-ip>:ArduinoApps/twinproof-alert/sketch/
```
```powershell
ssh arduino@<board-ip> "arduino-app-cli app stop ~/ArduinoApps/twinproof-alert; arduino-app-cli app start ~/ArduinoApps/twinproof-alert"
```

Start recompiles and flashes the MCU (about 20 s). A row that is not 13 characters long
shifts the picture, so count carefully. You can also paste the file into App Lab and press Run.

## Start at boot

App Lab starts an app at boot only if it is the board's **default app**. Until 2026-11-26 none
was set, so after a power cycle the relay was not running (the forwarder service was). Now set:

```bash
arduino-app-cli properties get default            # Default app: TwinProof Alert
arduino-app-cli properties set default ~/ArduinoApps/twinproof-alert
```

Not yet proven with a reboot: after the next `sudo reboot`, `arduino-app-cli app ps` should show it
running.

## How packets reach it

App Lab runs the Python side in a Docker container and can only publish TCP ports
(`app.yaml` `ports:` takes integers, published as TCP; checked with arduino-app-cli 0.14.1).
So UDP 5006 on the board is handled by a small host service, `board/forwarder/`, which
passes each datagram to this container. Without that service running, UDP sent to the
board does not arrive. `app.yaml` therefore publishes no ports.

## Test from the laptop

With the app and the forwarder running, send each state to the board (use the board's
current IP: `192.168.50.20` on the lab cable, or its Wi-Fi address):

```powershell
$u=[Net.Sockets.UdpClient]::new(); $b=[Text.Encoding]::UTF8.GetBytes('{"state":"SUSPICIOUS"}'); [void]$u.Send($b,$b.Length,'192.168.50.20',5006); $u.Close()
```

Each valid packet prints `state -> ...` in the App Lab console (or
`docker logs -f twinproof-alert-main-1` on the board). Bad packets print
`dropped packet from <ip> - <reason>` and the LED does not change. The relay sees every
sender as the Docker gateway (`172.x.0.1`). The forwarder sits in between.

From the board itself (how Member 2's engine will send):

```bash
echo -n '{"state":"CONFIRMED_IMPOSTOR"}' > /dev/udp/127.0.0.1/5006
```

## Notes for Member 2

- Send the current state **every few seconds, not only when it changes**. After an app
  restart the MCU and relay start at NORMAL and only learn the real state from the next packet.
- Send to `127.0.0.1:5006` from the board. Any extra keys in the JSON are ignored.

## Known limits

- Anyone who can reach the board on UDP 5006 can set the alert state. That is fine on the
  isolated lab network. On any other network, stop the app or bind the forwarder to
  `127.0.0.1` (`--bind 127.0.0.1`).
