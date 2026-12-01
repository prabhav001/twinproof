# ESP32-S3 sensor node

Two ESP32-S3-WROOM-1 boards act as independent RF observers placed at the left and right of the
bench. They report per-BSSID one-second summaries for the protected SSID only. The UNO Q combines them
with its own AWUS1900 observations into an RSSI vector per AP (the input of the RF-signature model),
plus a second, independent view of TSF/sequence continuity and beacon rate.

**The ESP32-S3 radio is 2.4 GHz only (802.11 b/g/n).** It cannot see 5 GHz networks.

## Flash (Arduino IDE 2.x)

1. Boards Manager → install **esp32 by Espressif Systems** (2.0.x or 3.x).
2. Board **ESP32S3 Dev Module**; *USB CDC On Boot*: **Enabled** if you use the board's native USB
   port (appears as `/dev/ttyACM*` on the UNO Q). With the UART/USB-bridge port the node appears as
   `/dev/ttyUSB*` or `/dev/ttyACM*` at 115200 baud — both work.
3. Open `esp32s3_sensor.ino`, upload.
4. Serial Monitor at 115200: you should see `{"t":"hello","fw":"tp-s3/1.0",...}`. Type `P TwinProof-Lab`
   then `H 1,6 250`: summaries for the lab SSID appear every second.

## Connect

Plug both nodes into the UNO Q's powered USB-C hub with cables long enough to place them ~2–3 m apart
(left and right ends of the bench). TwinProof probes `/dev/ttyACM*`/`/dev/ttyUSB*`, sends `?`, and
accepts a port only when the firmware answers with its hello line; it then sends the protected SSID
and the channel plan. Map a node to a fixed name by its hello `id` (`esp32-xxxxxx`) with `hw_id` in
`/etc/twinproof/twinproof.yaml` if you want Sensor A to always be the same board.

## Line protocol

| Line | Fields |
|---|---|
| hello | `fw id mac chip ch` |
| obs (1 Hz per BSSID) | `b` BSSID, `s` SSID, `c` channel, `n` beacons, `r`/`rmin`/`rmax` RSSI, `bi` interval (TU), `sec` security class, `rh` RSN hash, `ih` element-layout hash, `tsf` last TSF, `lu` esp_timer µs of that beacon, `sq` last sequence number, `dw` duty cycle on this channel |
| da | deauth/disassoc frames naming a tracked BSSID in the last second |
| hb (every 2 s) | `up` seconds, `ch`, `fr` management frames seen, `pr` protected beacons |

The security class and both hashes use the same algorithm as `backend/twinproof/dot11.py`, so the
three receivers' fingerprints are directly comparable.
