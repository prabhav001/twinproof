/*
  TwinProof - ESP32-S3 distributed RF sensor node (Arduino-ESP32 core 2.x/3.x)

  The ESP32-S3 radio is 2.4 GHz only (802.11 b/g/n): it cannot observe 5 GHz.

  What it does
    * promiscuous mode, management frames only, on one channel or hopping a channel list
    * for beacons of the PROTECTED SSIDs only (set by the UNO Q at connect time), keeps a per-BSSID
      one-second summary: count, RSSI mean/min/max, security class, RSN/element-layout hashes (same
      algorithm as the Linux parser), last TSF + local microsecond clock, last sequence number
    * counts deauthentication/disassociation frames naming a tracked BSSID
    * all other APs are counted, never reported (data minimisation at the edge)

  Output: one JSON line per summary on the USB serial port (115200 for UART bridges; ignored by
  native USB CDC).  Input commands: "?" hello, "P <ssid>" protect SSID, "C <ch>" fixed channel,
  "H <ch,ch,...> <dwell_ms>" hop.

  Board settings (Arduino IDE): ESP32S3 Dev Module, USB CDC On Boot: Enabled (native USB port).
*/
#include <WiFi.h>
#include "esp_wifi.h"
#include "esp_timer.h"

#define FW "tp-s3/1.0"
#define MAX_SSIDS 4
#define MAX_APS 16

struct ApSum {
  bool used;
  uint8_t bssid[6];
  char ssid[33];
  uint8_t ch;
  uint16_t n;
  int32_t rsum;
  int8_t rmin, rmax;
  uint16_t bi;
  char sec[14];
  uint32_t rh, ih;
  uint64_t tsf;
  int64_t lu;
  uint16_t sq;
  uint16_t deauth;
};

static ApSum aps[MAX_APS];
static char protectedSsid[MAX_SSIDS][33];
static int nProtected = 0;
static portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;
static volatile uint32_t framesTotal = 0, protectedTotal = 0;
static uint8_t hopList[14] = {1};
static int hopN = 1, hopIdx = 0;
static uint32_t dwellMs = 300;
static uint8_t curCh = 1;
static char nodeId[20], macStr[18];

// ---------------------------------------------------------------- hashing (must match dot11.py)
static inline uint32_t fnv(uint32_t h, const uint8_t* d, size_t n) {
  for (size_t i = 0; i < n; i++) { h ^= d[i]; h *= 0x01000193u; }
  return h;
}
static inline uint32_t fnv1(uint32_t h, uint8_t b) { h ^= b; return h * 0x01000193u; }

static bool isVolatile(uint8_t id) {
  return id == 0 || id == 3 || id == 5 || id == 11 || id == 37 || id == 40 || id == 60;
}

// security class, same rules as dot11.classify_security
static void classify(bool privacy, const uint8_t* rsn, int rsnLen, const uint8_t* wpa, int wpaLen, char* out) {
  auto akms = [](const uint8_t* b, int len, bool wpa1, uint32_t& mask, bool& mfpr) {
    int p = 2;                                   // version
    if (p + 4 > len) return; p += 4;             // group cipher
    if (p + 2 > len) return;
    int n = b[p] | (b[p + 1] << 8); p += 2 + 4 * n;
    if (p + 2 > len) return;
    int m = b[p] | (b[p + 1] << 8); p += 2;
    for (int i = 0; i < m && p + 4 <= len; i++, p += 4) mask |= (1u << (b[p + 3] & 31));
    if (!wpa1 && p + 2 <= len) mfpr = b[p] & 0x40;
  };
  uint32_t m = 0; bool mfpr = false;
  if (rsn) {
    akms(rsn, rsnLen, false, m, mfpr);
    bool ent = m & ((1u << 1) | (1u << 3) | (1u << 5) | (1u << 11) | (1u << 12) | (1u << 13));
    bool sae = m & ((1u << 8) | (1u << 9) | (1u << 24));
    bool psk = m & ((1u << 2) | (1u << 4) | (1u << 6));
    if (ent) strcpy(out, (mfpr && (m & ((1u << 5) | (1u << 11) | (1u << 12) | (1u << 13)))) ? "WPA3-ENT" : "WPA2-ENT");
    else if (sae) strcpy(out, psk ? "WPA2/WPA3-PSK" : "WPA3-SAE");
    else if (m & (1u << 18)) strcpy(out, "OWE");
    else if (psk) strcpy(out, "WPA2-PSK");
    else strcpy(out, "WPA2-OTHER");
  } else if (wpa) {
    akms(wpa, wpaLen, true, m, mfpr);
    strcpy(out, (m & (1u << 1)) ? "WPA-ENT" : "WPA-PSK");
  } else strcpy(out, privacy ? "WEP" : "OPEN");
}

static ApSum* slot(const uint8_t* bssid) {
  ApSum* freeS = nullptr;
  for (int i = 0; i < MAX_APS; i++) {
    if (aps[i].used && memcmp(aps[i].bssid, bssid, 6) == 0) return &aps[i];
    if (!aps[i].used && !freeS) freeS = &aps[i];
  }
  if (freeS) { memset(freeS, 0, sizeof(ApSum)); freeS->used = true; memcpy(freeS->bssid, bssid, 6); freeS->rmin = 127; freeS->rmax = -128; }
  return freeS;
}

// ---------------------------------------------------------------- promiscuous callback
static void onFrame(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  const wifi_promiscuous_pkt_t* pkt = (const wifi_promiscuous_pkt_t*)buf;
  int len = pkt->rx_ctrl.sig_len - 4;            // strip FCS
  const uint8_t* f = pkt->payload;
  if (len < 24) return;
  framesTotal++;
  uint8_t fc = f[0];
  uint8_t stype = (fc >> 4) & 0xF;
  const uint8_t* bssid = f + 16;
  int64_t lu = esp_timer_get_time();

  if (stype == 12 || stype == 10) {               // deauth / disassoc naming a tracked BSSID
    portENTER_CRITICAL(&mux);
    for (int i = 0; i < MAX_APS; i++)
      if (aps[i].used && memcmp(aps[i].bssid, bssid, 6) == 0) aps[i].deauth++;
    portEXIT_CRITICAL(&mux);
    return;
  }
  if (stype != 8 || len < 36) return;            // beacons only

  // SSID first: drop everything that is not protected before doing more work
  int p = 36;
  if (f[p] != 0 || p + 2 + f[p + 1] > len) return;
  int sl = f[p + 1];
  bool match = false;
  for (int i = 0; i < nProtected; i++)
    if ((int)strlen(protectedSsid[i]) == sl && memcmp(protectedSsid[i], f + p + 2, sl) == 0) { match = true; break; }
  if (!match) return;

  uint16_t bi = f[32] | (f[33] << 8);
  uint16_t cap = f[34] | (f[35] << 8);
  uint64_t tsf = 0;
  for (int i = 7; i >= 0; i--) tsf = (tsf << 8) | f[24 + i];
  uint16_t seq = (f[22] | (f[23] << 8)) >> 4;

  uint32_t ih = 0x811C9DC5u;
  uint8_t hdr[4] = {(uint8_t)(bi & 0xff), (uint8_t)(bi >> 8), (uint8_t)((cap & 0x0431) & 0xff), (uint8_t)((cap & 0x0431) >> 8)};
  ih = fnv(ih, hdr, 4);
  const uint8_t* rsn = nullptr; int rsnLen = 0; const uint8_t* wpa = nullptr; int wpaLen = 0;
  uint8_t dsCh = 0;
  while (p + 2 <= len) {
    uint8_t id = f[p], l = f[p + 1];
    const uint8_t* b = f + p + 2;
    if (p + 2 + l > len) break;
    if (id == 3 && l >= 1) dsCh = b[0];
    if (id == 48) { rsn = b; rsnLen = l; }
    if (id == 221 && l >= 4 && b[0] == 0x00 && b[1] == 0x50 && b[2] == 0xf2 && b[3] == 1) { wpa = b + 4; wpaLen = l - 4; }
    if (!isVolatile(id)) {
      ih = fnv1(ih, id);
      if (id == 221 && l >= 4) ih = fnv(ih, b, 4);
      else if (id == 1 || id == 50 || id == 48 || id == 45 || id == 191 || id == 7) ih = fnv(ih, b, l);
    }
    p += 2 + l;
  }
  char sec[14];
  classify(cap & 0x10, rsn, rsnLen, wpa, wpaLen, sec);
  uint32_t rh = rsn ? fnv(0x811C9DC5u, rsn, rsnLen) : 0;
  int8_t rssi = pkt->rx_ctrl.rssi;

  portENTER_CRITICAL(&mux);
  ApSum* s = slot(bssid);
  if (s) {
    memcpy(s->ssid, f + 38, sl); s->ssid[sl] = 0;
    s->ch = dsCh ? dsCh : pkt->rx_ctrl.channel;
    s->n++; s->rsum += rssi;
    if (rssi < s->rmin) s->rmin = rssi;
    if (rssi > s->rmax) s->rmax = rssi;
    s->bi = bi; strcpy(s->sec, sec); s->rh = rh; s->ih = ih; s->tsf = tsf; s->lu = lu; s->sq = seq;
    protectedTotal++;
  }
  portEXIT_CRITICAL(&mux);
}

// ---------------------------------------------------------------- serial protocol
static void hello() {
  Serial.printf("{\"t\":\"hello\",\"fw\":\"%s\",\"id\":\"%s\",\"mac\":\"%s\",\"chip\":\"ESP32-S3\",\"ch\":%u}\n", FW, nodeId, macStr, curCh);
}

static void setChannel(uint8_t ch) {
  curCh = ch;
  esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
}

static void command(String line) {
  line.trim();
  if (line == "?") { hello(); return; }
  if (line.startsWith("P ") && nProtected < MAX_SSIDS) {
    String s = line.substring(2);
    for (int i = 0; i < nProtected; i++) if (s == protectedSsid[i]) return;
    s.toCharArray(protectedSsid[nProtected++], 33);
    Serial.printf("{\"t\":\"ack\",\"cmd\":\"P\",\"n\":%d}\n", nProtected);
  } else if (line.startsWith("C ")) {
    hopN = 1; hopList[0] = line.substring(2).toInt(); setChannel(hopList[0]);
    Serial.printf("{\"t\":\"ack\",\"cmd\":\"C\",\"ch\":%u}\n", curCh);
  } else if (line.startsWith("H ")) {
    int sp = line.indexOf(' ', 2);
    String list = sp > 0 ? line.substring(2, sp) : line.substring(2);
    if (sp > 0) dwellMs = max(100, (int)line.substring(sp + 1).toInt());
    hopN = 0;
    int start = 0;
    while (start < (int)list.length() && hopN < 14) {
      int c = list.indexOf(',', start);
      if (c < 0) c = list.length();
      int ch = list.substring(start, c).toInt();
      if (ch >= 1 && ch <= 13) hopList[hopN++] = ch;
      start = c + 1;
    }
    if (hopN == 0) { hopN = 1; hopList[0] = 1; }
    hopIdx = 0; setChannel(hopList[0]);
    Serial.printf("{\"t\":\"ack\",\"cmd\":\"H\",\"n\":%d,\"dwell\":%u}\n", hopN, dwellMs);
  }
}

void setup() {
  Serial.begin(115200);
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  uint8_t mac[6];
  WiFi.macAddress(mac);
  snprintf(macStr, sizeof macStr, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  snprintf(nodeId, sizeof nodeId, "esp32-%02x%02x%02x", mac[3], mac[4], mac[5]);
  wifi_promiscuous_filter_t filt = {.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT};
  esp_wifi_set_promiscuous_filter(&filt);
  esp_wifi_set_promiscuous_rx_cb(&onFrame);
  esp_wifi_set_promiscuous(true);
  setChannel(1);
  hello();
}

static String rx;
static uint32_t lastFlush = 0, lastHb = 0, lastHop = 0;

void loop() {
  while (Serial.available()) {
    char c = Serial.read();
    if (c == '\n') { command(rx); rx = ""; }
    else if (rx.length() < 80) rx += c;
  }
  uint32_t now = millis();
  if (hopN > 1 && now - lastHop >= dwellMs) {
    lastHop = now;
    hopIdx = (hopIdx + 1) % hopN;
    setChannel(hopList[hopIdx]);
  }
  if (now - lastFlush >= 1000) {
    lastFlush = now;
    ApSum snap[MAX_APS];
    portENTER_CRITICAL(&mux);
    memcpy(snap, aps, sizeof aps);
    for (int i = 0; i < MAX_APS; i++) { aps[i].n = 0; aps[i].rsum = 0; aps[i].rmin = 127; aps[i].rmax = -128; aps[i].deauth = 0; }
    portEXIT_CRITICAL(&mux);
    float duty = 1.0f / hopN;
    for (int i = 0; i < MAX_APS; i++) {
      ApSum& s = snap[i];
      if (!s.used) continue;
      char b[18];
      snprintf(b, sizeof b, "%02x:%02x:%02x:%02x:%02x:%02x", s.bssid[0], s.bssid[1], s.bssid[2], s.bssid[3], s.bssid[4], s.bssid[5]);
      if (s.n) {
        Serial.printf("{\"t\":\"obs\",\"id\":\"%s\",\"b\":\"%s\",\"s\":\"%s\",\"c\":%u,\"n\":%u,\"r\":%.1f,\"rmin\":%d,\"rmax\":%d,"
                      "\"bi\":%u,\"sec\":\"%s\",\"rh\":\"%08lx\",\"ih\":\"%08lx\",\"tsf\":%llu,\"lu\":%lld,\"sq\":%u,\"dw\":%.2f}\n",
                      nodeId, b, s.ssid, s.ch, s.n, (float)s.rsum / s.n, s.rmin, s.rmax, s.bi, s.sec,
                      (unsigned long)s.rh, (unsigned long)s.ih, (unsigned long long)s.tsf, (long long)s.lu, s.sq, duty);
      }
      if (s.deauth) Serial.printf("{\"t\":\"da\",\"id\":\"%s\",\"b\":\"%s\",\"n\":%u,\"c\":%u}\n", nodeId, b, s.deauth, curCh);
    }
  }
  if (now - lastHb >= 2000) {
    lastHb = now;
    Serial.printf("{\"t\":\"hb\",\"id\":\"%s\",\"up\":%lu,\"ch\":%u,\"fr\":%lu,\"pr\":%lu}\n", nodeId, now / 1000, curCh,
                  (unsigned long)framesTotal, (unsigned long)protectedTotal);
  }
  delay(5);
}
