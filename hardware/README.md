# Hardware: wiring and pin list (Member 1)

Status: **desk-checked 2026-11-25** against Arduino's published UNO Q pinout. Not yet confirmed on the board. The UART still needs a bench test (see "Open checks").

Decision 2026-11-25: **no buzzer on the board.** Alert sound comes from the voice alert on the speaker; visual alerts use the built-in LED matrix.

## Pin list

| Signal | From | To | Notes | Check |
|---|---|---|---|---|
| Node 1 data | ESP32-S3 GPIO 17 (TX) | UNO Q D0 (RX) | One-way, 115200 baud. D0 = PB7, USART1 RX, used as `Serial1` | OK on paper |
| Node 1 ground | ESP32 GND | UNO Q GND | Required (shared reference) | OK |
| Node 1 RX (GPIO 18) | Not connected | Not connected | The sketch never transmits to the ESP32 | OK |
| Node 2 | Classic ESP32 (CP2104) USB | USB hub | Shows up on Linux as `/dev/ttyUSB0`. Only one header UART exists. Its TX is also GPIO 17 (RX 16) | Browns out on hub power, see below |
| LED matrix | Built in | — | Nothing to wire. Use App Lab's matrix example for the calls | n/a |

Logic levels: the UNO Q headers are 3.3 V and so is the ESP32-S3, so no level shifter is needed. Do not connect anything to the JCTL debug UART (1.8 V).

## Open checks (run `pin_check/sketch.ino` on the board)

1. **`Serial1` name and pins.** The manual says `Serial1` on D0/D1; one forum post says `Serial`. The sketch does a loopback test with a jumper from D1 to D0 and shows the result on the small LED: fast blink = OK, slow blink = failed.
2. **Boot noise on `Serial1`.** Reports say the MCU's Zephyr console/boot messages come out on `Serial1`. The relay must drop any line that is not valid JSON.

## USB hub ports

The board's single USB-C port feeds the hub, so everything else shares it: AWUS1900, USB Ethernet, ESP32 node 2 (and node 1's power), speaker, monitor. Count the free ports before wiring; the AWUS1900 may need a powered hub.

Measured 2026-11-26 (current setup: both ESP32s on USB, nothing wired to D0 yet):

- Node 1 (ESP32-S3, `/dev/ttyACM0`) runs fine on the hub.
- Node 2 (classic ESP32, `/dev/ttyUSB0`) resets about 4 times a second with `Brownout detector was triggered` when its Wi-Fi starts on the hub. On laptop USB power it runs cleanly (37 valid lines in 12 s), so the hub's power is the limit.
- Fix: give node 2 its own 5 V supply (USB charger, 1 A or more, or a stronger powered hub) and a short cable. If it then has no USB data link to the board, wire its GPIO 17 (TX) to D0 and GND to GND.

## Sources

- UNO Q user manual: https://docs.arduino.cc/tutorials/uno-q/user-manual/
- Full pinout (ABX00162): https://docs.arduino.cc/resources/pinouts/ABX00162-full-pinout.pdf
- Datasheet (ABX00162/ABX00173): https://docs.arduino.cc/resources/datasheets/ABX00162-ABX00173-datasheet.pdf

Still to add: a photo of the final wiring.
