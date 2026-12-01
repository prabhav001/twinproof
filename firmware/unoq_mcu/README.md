# UNO Q MCU sketch (STM32U585)

The MCU is TwinProof's **physical alert controller and failsafe**. Linux decides the verdict; the MCU
shows it on the 8×13 LED matrix, the MCU-side RGB LED, three external LEDs and a buzzer, reads the
hardware ACK button, and falls back to a FAULT pattern on its own if Linux stops sending heartbeats.

## Wiring (JDIGITAL header)

| Pin | Part | Note |
|---|---|---|
| D2 | green LED + 220 Ω → GND | NORMAL |
| D3 | amber/yellow LED + 220 Ω → GND | SUSPICIOUS (blinks) |
| D4 | red LED + 220 Ω → GND | CONFIRMED (fast blink until ACK) |
| D5 | active buzzer module (S/+ → D5, − → GND) | use a module with a driver transistor |
| D6 | push button → GND | ACK; internal pull-up |

All parts are optional: without them the on-board matrix and RGB LED still work.

## Flash with Arduino App Lab

1. Open Arduino App Lab (on the PC, connected to the board over the network or USB-C).
2. **Create new app** → name it `twinproof-mcu`.
3. Replace `sketch/sketch.ino` with the file in this folder.
4. Leave `python/main.py` as the default empty program. TwinProof's own backend (a systemd service on
   Linux) talks to the sketch through the router socket; the App Lab Python side must **not** register
   `tp_button` or `tp_boot` (they would collide with the backend).
5. Run the app once. App Lab compiles and flashes the STM32. The sketch stays on the MCU after App Lab
   closes; the `arduino-router` service keeps running on Linux.

Libraries: `Arduino_RouterBridge` and `Arduino_LED_Matrix` are provided with the UNO Q (Zephyr) core.
If the compiler reports that `Arduino_LED_Matrix` is not a type, rename the object's class to
`ArduinoLEDMatrix` (the name differs between core versions).

## Verify

On the board: `sudo systemctl status twinproof` and open the dashboard **Hardware** page. The MCU card
shows `router connected · MCU responding · RTT … ms`. Press the ACK button: the press counter increases
and an open incident becomes *acknowledged* on the dashboard and the phone at the same time.

Stop the backend (`sudo systemctl stop twinproof`): within 3 s the matrix shows "?" and the amber LED
blinks — the MCU noticed on its own.

## Bridge contract

| Direction | Method | Params | Returns |
|---|---|---|---|
| Linux → MCU | `tp_hb` | `[seq:int]` | MCU `millis()` |
| Linux → MCU | `tp_state` | `[level:int, silenced:bool, simulated:bool]` | `true` |
| MCU → Linux | `tp_button` | `[]` (notify) | – |
| MCU → Linux | `tp_boot` | `[version:str]` (notify) | – |

`level`: 0 NORMAL, 1 SUSPICIOUS, 2 CONFIRMED, 3 FAULT, 4 LEARNING. All messages stay far below the
router's 256-byte limit.
