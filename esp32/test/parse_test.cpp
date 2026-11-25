// Laptop test driver for esp32/sniffer/beacon_parse.h.
// Reads one 802.11 frame per line as hex (no FCS) on stdin and prints what the
// ESP32 parser makes of it, one JSON object per line. check_parser.py drives it.
#include <iostream>
#include <string>
#include <vector>
#include "../sniffer/beacon_parse.h"

int main() {
    std::string line;
    while (std::getline(std::cin, line)) {
        std::vector<uint8_t> f;
        for (size_t i = 0; i + 1 < line.size(); i += 2)
            f.push_back((uint8_t)std::stoi(line.substr(i, 2), nullptr, 16));
        int len = (int)f.size();
        int sub = tp::mgmt_subtype(f.data(), len);
        if (sub != tp::SUB_BEACON) {
            printf("{\"sub\":%d}\n", sub);
            continue;
        }
        tp::Beacon b;
        if (!tp::parse_beacon(f.data(), len, &b)) { printf("{\"sub\":8,\"short\":true}\n"); continue; }
        char ssid[tp::JSON_SSID_MAX];
        tp::json_escape(b.ssid, b.ssid_len, ssid, sizeof ssid);
        printf("{\"sub\":8,\"bssid\":\"%02X:%02X:%02X:%02X:%02X:%02X\",\"ssid\":\"%s\",\"ch\":%d,"
               "\"seq\":%u,\"tsf\":%llu,\"akm\":\"%s\",\"parts\":\"%s\",\"parts_ok\":%s}\n",
               b.bssid[0], b.bssid[1], b.bssid[2], b.bssid[3], b.bssid[4], b.bssid[5], ssid,
               b.ds_channel, b.seq, (unsigned long long)b.tsf, tp::akm_name(b.akm), b.parts,
               b.parts_ok ? "true" : "false");
    }
}
