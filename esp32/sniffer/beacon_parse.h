// beacon_parse.h: 802.11 management-frame parsing for the TwinProof ESP32 sniffer.
//
// Plain C++ with no Arduino or ESP-IDF calls, so the same code runs in the sketch
// and in the laptop test (esp32/test), where it is checked against Scapy on the
// sample captures.
//
// Field rules follow Member 2's parser (team doc, Member 2 guide, capture/parser.py):
//   bssid    address 3
//   ssid     first SSID element (raw bytes, escaped for JSON when printed)
//   ch       channel from the DS Parameter Set element (the channel the AP says it is on)
//   seq      sequence control >> 4
//   tsf      beacon timestamp (8 bytes, little-endian)
//   akm      "8021X" > "PSK" > "SAE" > "OPEN", from the first AKM suite of the RSN
//            element and of the WPA1 vendor element (same as Scapy's network_stats)
//   ie_hash  the element ID list: "221:<first 3 info bytes hex>" for vendor elements,
//            "45:<first 2 info bytes hex>" for HT capabilities, IDs 5 (TIM) and
//            11 (BSS Load) left out, every other ID as a number; joined with ","; the
//            sketch takes SHA-256 of that string and keeps the first 16 hex chars.

#pragma once
#include <stdint.h>
#include <stdio.h>
#include <string.h>

namespace tp {

const int IE_PARTS_MAX = 384;   // longer ID lists are flagged, not hashed
const int JSON_SSID_MAX = 32 * 6 + 1;

enum { SUB_BEACON = 8, SUB_DISASSOC = 10, SUB_DEAUTH = 12 };
enum { AKM_NONE = -1, AKM_OPEN = 0, AKM_SAE = 1, AKM_PSK = 2, AKM_8021X = 3 };

inline const char* akm_name(int c) {
    switch (c) {
        case AKM_8021X: return "8021X";
        case AKM_PSK:   return "PSK";
        case AKM_SAE:   return "SAE";
        default:        return "OPEN";
    }
}

struct Beacon {
    uint8_t bssid[6];
    uint8_t ssid[32];
    int ssid_len;
    int ds_channel;             // -1 if the beacon has no DS Parameter Set element
    uint16_t seq;
    uint64_t tsf;
    int akm;                    // AKM_* class
    char parts[IE_PARTS_MAX];   // input string for ie_hash
    bool parts_ok;              // false if the list did not fit
};

// Management subtype (8 beacon, 10 disassoc, 12 deauth), or -1 if this is not a
// management frame or is too short to have a header.
inline int mgmt_subtype(const uint8_t* f, int len) {
    if (len < 24) return -1;
    if (((f[0] >> 2) & 3) != 0) return -1;
    return f[0] >> 4;
}

inline const uint8_t* addr3(const uint8_t* f) { return f + 16; }

// AKM suite number -> class, named the way Scapy names them (see akm_of in the guide).
inline int akm_class(uint8_t suite) {
    switch (suite) {
        case 1: case 3: case 5: case 11: case 12: case 13: return AKM_8021X;
        case 2: case 4: case 6:                            return AKM_PSK;
        case 8: case 9: case 24: case 25:                  return AKM_SAE;
        default:                                           return AKM_OPEN;
    }
}

// p points at the version field of an RSN body (or a WPA1 body after OUI + type).
inline int first_akm(const uint8_t* p, int len, const uint8_t oui[3]) {
    int off = 2 + 4;                                  // version, group cipher
    if (len < off + 2) return AKM_NONE;
    int pairwise = p[off] | (p[off + 1] << 8);
    off += 2 + 4 * pairwise;
    if (len < off + 2) return AKM_NONE;
    int count = p[off] | (p[off + 1] << 8);
    off += 2;
    if (count < 1 || len < off + 4) return AKM_NONE;
    if (memcmp(p + off, oui, 3) != 0) return AKM_OPEN;
    return akm_class(p[off + 3]);
}

inline void append_part(Beacon* b, int* used, const char* part) {
    int need = (int)strlen(part) + (*used ? 1 : 0);
    if (*used + need >= IE_PARTS_MAX) { b->parts_ok = false; return; }
    if (*used) b->parts[(*used)++] = ',';
    memcpy(b->parts + *used, part, strlen(part) + 1);
    *used += (int)strlen(part);
}

// f/len: a beacon WITHOUT its FCS. Returns false if it is too short.
inline bool parse_beacon(const uint8_t* f, int len, Beacon* b) {
    static const uint8_t RSN_OUI[3] = {0x00, 0x0F, 0xAC};
    static const uint8_t WPA_OUI[3] = {0x00, 0x50, 0xF2};
    if (len < 36) return false;

    memcpy(b->bssid, f + 16, 6);
    b->seq = (uint16_t)((f[22] | (f[23] << 8)) >> 4);
    b->tsf = 0;
    for (int i = 7; i >= 0; i--) b->tsf = (b->tsf << 8) | f[24 + i];
    b->ssid_len = 0;
    b->ds_channel = -1;
    b->parts[0] = 0;
    b->parts_ok = true;

    bool have_ssid = false;
    int akm_rsn = AKM_NONE, akm_wpa = AKM_NONE, used = 0;
    for (int pos = 36; pos + 2 <= len;) {
        int id = f[pos], l = f[pos + 1];
        bool truncated = pos + 2 + l > len;           // some devices send a cut-short last element
        if (truncated) l = len - pos - 2;             // Scapy still lists it, so ie_hash does too
        const uint8_t* info = f + pos + 2;

        if (truncated) {
            // only its ID list entry below; its contents are not trusted
        } else if (id == 0 && !have_ssid) {
            have_ssid = true;
            b->ssid_len = l > 32 ? 32 : l;
            memcpy(b->ssid, info, b->ssid_len);
        } else if (id == 3 && l >= 1 && b->ds_channel < 0) {
            b->ds_channel = info[0];
        } else if (id == 48 && akm_rsn == AKM_NONE) {
            akm_rsn = first_akm(info, l, RSN_OUI);
        } else if (id == 221 && l >= 4 && akm_wpa == AKM_NONE &&
                   memcmp(info, WPA_OUI, 3) == 0 && info[3] == 1) {
            akm_wpa = first_akm(info + 4, l - 4, WPA_OUI);
        }

        if (id != 5 && id != 11) {
            char part[16];
            if (id == 221 || id == 45) {
                int n = id == 221 ? 3 : 2;
                if (l < n) n = l;
                int o = snprintf(part, sizeof part, "%d:", id);
                for (int i = 0; i < n; i++) o += snprintf(part + o, sizeof part - o, "%02x", info[i]);
            } else {
                snprintf(part, sizeof part, "%d", id);
            }
            append_part(b, &used, part);
        }
        if (truncated) break;
        pos += 2 + l;
    }
    int best = akm_rsn > akm_wpa ? akm_rsn : akm_wpa;
    b->akm = best == AKM_NONE ? AKM_OPEN : best;
    return true;
}

// Writes the SSID bytes as the inside of a JSON string. Valid UTF-8 is kept,
// '"' and '\' are escaped, control bytes become \u00XX and invalid bytes �.
inline void json_escape(const uint8_t* s, int n, char* out, int cap) {
    int o = 0;
    auto put = [&](const char* t) {
        int k = (int)strlen(t);
        if (o + k < cap) { memcpy(out + o, t, k); o += k; }
    };
    for (int i = 0; i < n;) {
        uint8_t c = s[i];
        if (c < 0x80) {
            char t[8];
            if (c == '"') put("\\\"");
            else if (c == '\\') put("\\\\");
            else if (c < 0x20) { snprintf(t, sizeof t, "\\u%04x", c); put(t); }
            else { t[0] = (char)c; t[1] = 0; put(t); }
            i++;
            continue;
        }
        int k = (c >= 0xC2 && c <= 0xDF) ? 2 : (c >= 0xE0 && c <= 0xEF) ? 3 : (c >= 0xF0 && c <= 0xF4) ? 4 : 0;
        bool ok = k > 0 && i + k <= n;
        for (int j = 1; ok && j < k; j++) ok = (s[i + j] & 0xC0) == 0x80;
        if (ok && k >= 3) {                           // overlong / surrogate / > U+10FFFF
            uint8_t d = s[i + 1];
            if (c == 0xE0 && d < 0xA0) ok = false;
            if (c == 0xED && d > 0x9F) ok = false;
            if (c == 0xF0 && d < 0x90) ok = false;
            if (c == 0xF4 && d > 0x8F) ok = false;
        }
        if (ok) {
            if (o + k < cap) { memcpy(out + o, s + i, k); o += k; }
            i += k;
        } else {
            put("\\ufffd");
            i++;
        }
    }
    out[o] = 0;
}

}  // namespace tp
