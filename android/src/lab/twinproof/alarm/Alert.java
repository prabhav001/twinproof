package lab.twinproof.alarm;

import org.json.JSONArray;
import org.json.JSONObject;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/** One alarm raised by the TwinProof backend (an "alarm" event or an open incident). */
final class Alert {
    static final String CONFIRMED = "CONFIRMED_EVIL_TWIN";
    static final String SUSPICIOUS = "SUSPICIOUS";

    String alarmId = "";
    String incidentId = "";
    String verdict = SUSPICIOUS;
    String ssid = "";
    String bssid = "";
    String mode = "";
    String sensors = "";
    String verification = "";       // canary result code, "running" or ""
    String classification = "";
    String strength = "";
    int channel = -1;
    double rssi = Double.NaN;
    double t;                       // detection time, epoch seconds (server clock)
    long receivedAt;                // SystemClock.elapsedRealtime() on this phone
    boolean acked;
    String ackVia = "";
    boolean test;
    final List<String[]> evidence = new ArrayList<String[]>();   // {severity, title}

    boolean confirmed() {
        return CONFIRMED.equals(verdict);
    }

    static String str(JSONObject o, String k) {
        if (o == null || !o.has(k) || o.isNull(k)) return "";
        return o.optString(k, "");
    }

    static Alert fromEvent(JSONObject e) {
        Alert a = new Alert();
        a.alarmId = str(e, "alarm_id");
        a.incidentId = str(e, "incident_id");
        a.verdict = str(e, "verdict");
        a.ssid = str(e, "ssid");
        a.bssid = str(e, "bssid");
        a.mode = str(e, "mode");
        a.sensors = str(e, "sensor_id");
        a.verification = str(e, "verification_status");
        a.strength = str(e, "confidence");
        JSONObject data = e.optJSONObject("data");
        a.classification = str(data, "classification");
        a.channel = e.isNull("channel") ? -1 : e.optInt("channel", -1);
        a.rssi = e.isNull("rssi") ? Double.NaN : e.optDouble("rssi", Double.NaN);
        a.t = e.optDouble("detection_timestamp", e.optDouble("t", 0));
        readEvidence(a, e.optJSONArray("evidence"));
        return a;
    }

    /** From GET /api/incidents, used to catch up after (re)connecting. Null when it has no alarm. */
    static Alert fromIncident(JSONObject i) {
        JSONArray alarms = i.optJSONArray("alarms");
        if (alarms == null || alarms.length() == 0) return null;
        JSONObject last = alarms.optJSONObject(alarms.length() - 1);
        Alert a = new Alert();
        a.alarmId = str(last, "id");
        a.incidentId = str(i, "id");
        a.verdict = str(i, "verdict");
        a.ssid = str(i, "ssid");
        a.bssid = str(i, "bssid");
        a.mode = str(i, "mode");
        a.strength = str(i, "strength");
        a.classification = str(i, "classification");
        a.channel = i.isNull("channel") ? -1 : i.optInt("channel", -1);
        JSONObject rssi = i.optJSONObject("rssi");
        if (rssi != null) {
            JSONArray names = rssi.names();
            for (int k = 0; names != null && k < names.length(); k++) {
                double v = rssi.optDouble(names.optString(k), Double.NaN);
                if (!Double.isNaN(v) && (Double.isNaN(a.rssi) || v > a.rssi)) a.rssi = v;
            }
        }
        JSONArray sens = i.optJSONArray("sensors");
        StringBuilder sb = new StringBuilder();
        for (int k = 0; sens != null && k < sens.length(); k++) {
            if (sb.length() > 0) sb.append(',');
            sb.append(sens.optString(k));
        }
        a.sensors = sb.toString();
        a.t = last.optDouble("t", 0);
        JSONObject ack = i.optJSONObject("ack");
        a.acked = ack != null;
        a.ackVia = str(ack, "via");
        JSONObject ver = i.optJSONObject("verification");
        if (ver != null) a.verification = "done".equals(str(ver, "status")) ? str(ver, "result") : "running";
        readEvidence(a, i.optJSONArray("evidence"));
        return a;
    }

    private static void readEvidence(Alert a, JSONArray ev) {
        a.evidence.clear();
        for (int k = 0; ev != null && k < ev.length(); k++) {
            JSONObject o = ev.optJSONObject(k);
            if (o == null) continue;
            a.evidence.add(new String[]{str(o, "severity"), str(o, "title")});
        }
    }

    /** Medium-or-worse findings, most severe first, at most n. */
    List<String> reasons(int n) {
        List<String> out = new ArrayList<String>();
        String[] order = {"critical", "high", "medium"};
        for (String sev : order) {
            for (String[] e : evidence) {
                if (sev.equals(e[0]) && out.size() < n) out.add(e[1]);
            }
        }
        return out;
    }

    String sensorNames() {
        if (sensors.isEmpty()) return "";
        StringBuilder b = new StringBuilder();
        for (String s : sensors.split(",")) {
            String n = s.equals("unoq-alfa") ? "UNO Q (AWUS1900)" : s.equals("esp32-a") ? "Sensor A"
                    : s.equals("esp32-b") ? "Sensor B" : s;
            if (b.length() > 0) b.append(", ");
            b.append(n);
        }
        return b.toString();
    }

    String canaryText() {
        if (verification.isEmpty()) return confirmed() ? "" : "Canary check pending";
        if (verification.equals("running")) return "Canary check running on the UNO Q";
        if (verification.equals("cert_mismatch")) return "Canary: RADIUS certificate is not ours";
        if (verification.equals("ca_untrusted")) return "Canary: certificate signed by an unknown CA";
        if (verification.equals("cert_pinned_ok")) return "Canary: certificate matches the pinned lab cert";
        if (verification.equals("unreachable")) return "Canary could not reach the access point";
        return "Canary: " + verification.replace('_', ' ');
    }

    String timeText() {
        if (t <= 0) return "-";
        return new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date((long) (t * 1000)));
    }

    String rssiText() {
        return Double.isNaN(rssi) ? "-" : Math.round(rssi) + " dBm";
    }
}
