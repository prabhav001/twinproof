# UNO Q networking for the demo

Superseded by the **TwinProof hardware runbook** (Claude Docs: https://claude.ai/artifact/1D3utuS1ANf1mS1JALF487;
export it as PDF from the doc's menu for offline use).

Short version: lab Ethernet 192.168.50.0/24 on one switch, fixed addresses, no router and no internet.

| Device | Address | Set by |
| --- | --- | --- |
| UNO Q (hub Ethernet) | 192.168.50.20 | `sudo bash deploy/unoq/lab-network.sh` |
| Pi 5 #1 Trusted AP 1 | 192.168.50.11 | `lab/pi-agent/install.sh --role trusted --ip ...` |
| Pi 5 #2 Impostor | 192.168.50.12 | `... --role twin` |
| Pi 5 #3 Trusted AP 2 + ESP32 node 2 | 192.168.50.13 | `... --role trusted2 --esp` |
| Pi 4 spare impostor + ESP32-S3 node 1 + webcam | 192.168.50.14 | `... --role twin --esp --camera` |
| Laptop | 192.168.50.5 | `start-twinproof.bat` option 2 offers it |

* AWUS1900: monitor mode only, never associates.
* wlan0 (onboard): canary only; it must not carry the default route or auto-join a saved Wi-Fi.
* The phone reaches the board over USB through the laptop (`adb reverse` + `deploy/laptop/relay.py`), or over a
  router's Wi-Fi if you add one (the app finds the board by its UDP 38080 beacon).
