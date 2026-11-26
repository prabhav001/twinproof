// TwinProof ESP32 sniffer node (Member 1, Step 4 of the Member 1 guide).
// Builds for ESP32-S3 (node 1) and classic ESP32 (node 2); see esp32/README.md.
//
// Listens on ONE fixed channel in promiscuous mode (receive only, it never
// transmits) and prints one JSON Observation line per access point per second:
//
//   {"src":"esp1","bssid":"AA:BB:CC:00:11:22","ssid":"TwinProof_Lab_Ent","ch":1,
//    "akm":"8021X","seq":1042,"tsf":912345678901,"ie_hash":"3f9a0c1d2e4b5a69",
//    "rssi":-48,"beacons":10,"deauth":0}
//
// Format = the Observation in the Member 2 guide, minus "ts": the ESP32 has no
// clock, so whoever reads the line stamps it on arrival. Lines starting with "#"
// are status messages, not JSON; readers must skip them.
//
// Data handling (CLAUDE.md): only beacons are parsed. Deauth and disassoc frames
// are only COUNTED per BSSID (address 3); the client address is never read,
// stored or printed. Data frames and probe requests are filtered out.
//
// Output goes to USB (Serial) and to Serial1 (TX = GPIO 17) for the UNO Q header.
// Frame parsing lives in beacon_parse.h and is tested on the laptop (esp32/test).

#include <WiFi.h>
#include <math.h>
#include "esp_wifi.h"
#include <SHA2Builder.h>        // core's Hash library (mbedtls/sha256.h is gone in core 4.x)
#include "beacon_parse.h"

// ---- set per board (or pass -DNODE=2 -DCHANNEL=6 to the compiler) ---------------
#ifndef NODE
#define NODE 1          // node 1 -> 1, node 2 -> 2
#endif
#ifndef CHANNEL
#define CHANNEL 1       // node 1 -> 1, node 2 -> 6
#endif
// -----------------------------------------------------------------------------

const int MAX_APS = 48;             // BSSIDs tracked at once
const int32_t STALE_MS = 30000;     // forget a BSSID not heard for 30 s
// Serial1 to the UNO Q header (optional). TX = GPIO 17 on both chip types.
#if CONFIG_IDF_TARGET_ESP32
const int UART_RX = 16, UART_TX = 17;   // classic ESP32 (node 2): the usual UART2 pins
#else
const int UART_RX = 18, UART_TX = 17;   // ESP32-S3 (node 1)
#endif

struct Ap {
    bool used, have_beacon;
    uint8_t bssid[6];
    uint8_t ssid[32];
    int ssid_len, ds_ch, akm;
    char parts[tp::IE_PARTS_MAX];
    bool parts_ok;
    uint16_t seq;
    uint64_t tsf;
    int32_t rssi_sum;
    int beacons, deauth;
    uint32_t last_ms;
};

static Ap aps[MAX_APS];
static portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;
static volatile uint32_t table_full_drops = 0;

// Caller holds mux.
static Ap* find_or_add(const uint8_t* bssid, uint32_t now) {
    Ap* free_slot = nullptr;
    for (int i = 0; i < MAX_APS; i++) {
        if (aps[i].used && memcmp(aps[i].bssid, bssid, 6) == 0) return &aps[i];
        if (!aps[i].used && !free_slot) free_slot = &aps[i];
    }
    if (!free_slot) { table_full_drops = table_full_drops + 1; return nullptr; }
    memset(free_slot, 0, sizeof(Ap));
    free_slot->used = true;
    memcpy(free_slot->bssid, bssid, 6);
    free_slot->last_ms = now;
    return free_slot;
}

// Runs in the Wi-Fi task. Parse outside the lock, then update the table quickly.
static void on_frame(void* buf, wifi_promiscuous_pkt_type_t type) {
    if (type != WIFI_PKT_MGMT) return;
    const wifi_promiscuous_pkt_t* p = (const wifi_promiscuous_pkt_t*)buf;
    int len = (int)p->rx_ctrl.sig_len - 4;           // sig_len includes the 4-byte FCS
    const uint8_t* f = p->payload;
    int sub = tp::mgmt_subtype(f, len);
    uint32_t now = millis();

    if (sub == tp::SUB_BEACON) {
        static tp::Beacon b;                          // only the Wi-Fi task calls this
        if (!tp::parse_beacon(f, len, &b)) return;
        portENTER_CRITICAL(&mux);
        Ap* a = find_or_add(b.bssid, now);
        if (a) {
            a->have_beacon = true;
            memcpy(a->ssid, b.ssid, b.ssid_len);
            a->ssid_len = b.ssid_len;
            a->ds_ch = b.ds_channel;
            a->akm = b.akm;
            memcpy(a->parts, b.parts, sizeof a->parts);
            a->parts_ok = b.parts_ok;
            a->seq = b.seq;
            a->tsf = b.tsf;
            a->rssi_sum += p->rx_ctrl.rssi;
            a->beacons++;
            a->last_ms = now;
        }
        portEXIT_CRITICAL(&mux);
    } else if (sub == tp::SUB_DEAUTH || sub == tp::SUB_DISASSOC) {
        portENTER_CRITICAL(&mux);                     // count only; client address never read
        Ap* a = find_or_add(tp::addr3(f), now);
        if (a) { a->deauth++; a->last_ms = now; }
        portEXIT_CRITICAL(&mux);
    }
}

static void ie_hash(const char* parts, char out[17]) {
    uint8_t d[32];
    SHA256Builder sha;
    sha.begin();
    sha.add((const uint8_t*)parts, strlen(parts));
    sha.calculate();
    sha.getBytes(d);
    for (int i = 0; i < 8; i++) snprintf(out + 2 * i, 3, "%02x", d[i]);
}

static void emit(const char* line) {
    Serial.println(line);
    Serial1.println(line);
}

static void print_ap(const Ap& a) {
    char line[512], ssid[tp::JSON_SSID_MAX];
    int o = snprintf(line, sizeof line, "{\"src\":\"esp%d\",\"bssid\":\"%02X:%02X:%02X:%02X:%02X:%02X\"",
                     NODE, a.bssid[0], a.bssid[1], a.bssid[2], a.bssid[3], a.bssid[4], a.bssid[5]);
    if (a.have_beacon) {
        tp::json_escape(a.ssid, a.ssid_len, ssid, sizeof ssid);
        char hash[17] = "";
        if (a.parts_ok) ie_hash(a.parts, hash);
        o += snprintf(line + o, sizeof line - o,
                      ",\"ssid\":\"%s\",\"ch\":%d,\"akm\":\"%s\",\"seq\":%u,\"tsf\":%llu,\"ie_hash\":%s%s%s",
                      ssid, a.ds_ch >= 0 ? a.ds_ch : CHANNEL, tp::akm_name(a.akm), a.seq,
                      (unsigned long long)a.tsf, a.parts_ok ? "\"" : "", a.parts_ok ? hash : "null",
                      a.parts_ok ? "\"" : "");
    }
    if (a.beacons) o += snprintf(line + o, sizeof line - o, ",\"rssi\":%ld", lroundf((float)a.rssi_sum / a.beacons));
    else           o += snprintf(line + o, sizeof line - o, ",\"rssi\":null");
    snprintf(line + o, sizeof line - o, ",\"beacons\":%d,\"deauth\":%d}", a.beacons, a.deauth);
    emit(line);
}

void setup() {
    Serial.begin(115200);
    Serial1.begin(115200, SERIAL_8N1, UART_RX, UART_TX);

    WiFi.mode(WIFI_STA);                              // radio on, not connected, not scanning
    WiFi.disconnect();
    esp_wifi_set_ps(WIFI_PS_NONE);                    // no modem sleep, so no missed beacons
    wifi_promiscuous_filter_t flt = {};
    flt.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT;   // management frames only
    esp_wifi_set_promiscuous_filter(&flt);
    esp_wifi_set_promiscuous_rx_cb(&on_frame);
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_channel(CHANNEL, WIFI_SECOND_CHAN_NONE);

    char hello[80];
    snprintf(hello, sizeof hello, "# TwinProof sniffer esp%d listening on channel %d", NODE, CHANNEL);
    emit(hello);
}

void loop() {
    static uint32_t next = millis() + 1000;
    static uint32_t reported_drops = 0;
    if ((int32_t)(millis() - next) < 0) { delay(5); return; }
    next += 1000;

    uint32_t now = millis();
    static Ap snap;                                   // copied one AP at a time, so the lock stays short
    for (int i = 0; i < MAX_APS; i++) {
        bool have = false;
        portENTER_CRITICAL(&mux);
        Ap& a = aps[i];
        if (a.used) {
            if ((int32_t)(now - a.last_ms) > STALE_MS) {
                a.used = false;
            } else if (a.beacons || a.deauth) {
                snap = a;
                have = true;
                a.beacons = 0;
                a.rssi_sum = 0;
                a.deauth = 0;
            }
        }
        portEXIT_CRITICAL(&mux);
        if (have) print_ap(snap);
    }

    uint32_t drops = table_full_drops;
    if (drops != reported_drops) {
        char msg[96];
        snprintf(msg, sizeof msg, "# table full: %lu new BSSIDs ignored so far (MAX_APS=%d)",
                 (unsigned long)drops, MAX_APS);
        emit(msg);
        reported_drops = drops;
    }
}
