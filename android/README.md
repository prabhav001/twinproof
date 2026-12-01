# TwinProof Alarm (Android)

A native alarm app for the test phone. When the backend confirms an evil twin, the phone:

* turns the screen on and shows a full-screen red alarm, also over the lock screen;
* sounds a siren on the alarm stream at full alarm volume (heard with the ringer on silent);
* vibrates in a repeating pattern and strobes the camera torch;
* shows the SSID, BSSID, channel, signal, the evidence and the canary result;
* has **Acknowledge** (silences the board, dashboard and every phone) and **Silence this phone**.

A suspicious AP gives a blue screen with a short double tone (can be turned off). An acknowledgement
from the dashboard or another phone stops the alarm here too; when the incident resolves the screen
turns green and closes.

## How it stays fast

* A foreground service holds one Server-Sent Events connection to `GET /api/stream`. The alarm is
  raised the moment the `alarm` event arrives: no polling and no cloud push. From the event being
  published to a stream client receiving it measured about 2 ms on the server. Over Wi-Fi expect
  tens of milliseconds.
* Partial wake lock + high-performance and low-latency Wi-Fi locks keep the link up with the screen off.
* All requests are opened on the Wi-Fi network explicitly. The lab Wi-Fi has no internet, so
  Android would otherwise send them over mobile data.
* On reconnect, missed events are replayed (`since=<last seq>`), and open incidents are fetched,
  so an alarm raised while the phone was out of range still rings.
* The Hardware page lists connected phones ("Phone alarm app").

## Finding the server

The dashboard at `127.0.0.1:8080` is the laptop talking to itself; on the phone that address means
the phone. So the backend announces itself: once a second it broadcasts a small UDP beacon on port
38080 (`backend/twinproof/discovery.py`), and the app connects to whoever sent it.

* **Same Wi-Fi (normal case):** on first start the app finds the laptop or the UNO Q by itself.
  If the saved server stops answering, the app switches to a server it hears on the Wi-Fi.
  **Find on this Wi-Fi** lists every server it hears.
* **Windows Firewall:** `start-twinproof.bat` offers to add one inbound rule (TCP 8080/8099,
  local subnet only). Without it the phone cannot reach the laptop.
* **Campus Wi-Fi that isolates devices:** connect the laptop to the phone's hotspot, or use USB:
  with USB debugging on and `adb` installed, the launcher runs `adb reverse tcp:8080 tcp:8080` and
  the app can use `http://127.0.0.1:8080`.

## Setup on the phone

1. Install `TwinProof-Alarm.apk` (allow installs from your file manager or browser).
2. Open it and allow notifications. On the same Wi-Fi it connects to the laptop or the UNO Q by
   itself; otherwise enter the address `start-twinproof.bat` prints and tap **Connect**.
3. Work through **Ready to alarm**: full-screen alerts (Android 14+), display over other apps,
   no battery restrictions, and optionally Do Not Disturb access.
4. Tap **Red, from the server**. The phone shows how many milliseconds the round trip took.

## Build

No Gradle and no aapt2. `build.py` compiles with `javac`, dexes, writes the binary manifest and
`resources.arsc` itself, aligns the zip and signs it with a lab key (`lab-release.jks`, created on
first run, not committed).

```bash
# with an Android SDK (Android Studio): build-tools d8 + apksigner, platforms/android-34
python android/build.py --sdk "%LOCALAPPDATA%\Android\Sdk"

# without an SDK: android.jar + dx.jar (AOSP dalvik/dx) + labsign.jar
# (tools/LabSign.java compiled together with the AOSP apksig library)
python3 android/build.py --android-jar android-34/android.jar --dx dx.jar --labsign labsign.jar
```

Keep `lab-release.jks`: an update must be signed with the same key to install over the old app.
minSdk 26 (Android 8), targetSdk 34.
