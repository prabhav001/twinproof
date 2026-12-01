package lab.twinproof.alarm;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/**
 * HTTP to the TwinProof server.
 *
 * The lab Wi-Fi has no internet, so Android keeps mobile data as the default network and would
 * send our requests over the cellular link where 192.168.50.20 does not exist. Every connection is
 * therefore opened on the Wi-Fi network explicitly.
 */
final class Net {
    private Net() {}

    static Network wifi(Context c) {
        ConnectivityManager cm = (ConnectivityManager) c.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) return null;
        for (Network n : cm.getAllNetworks()) {
            NetworkCapabilities nc = cm.getNetworkCapabilities(n);
            if (nc != null && nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return n;
        }
        for (Network n : cm.getAllNetworks()) {          // USB / Ethernet tethering to a laptop
            NetworkCapabilities nc = cm.getNetworkCapabilities(n);
            if (nc != null && nc.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) return n;
        }
        return null;
    }

    static HttpURLConnection open(Context c, String url, int connectMs, int readMs) throws IOException {
        URL u = new URL(url);
        String host = u.getHost();
        boolean loopback = host.equals("127.0.0.1") || host.equals("localhost");   // USB: adb reverse tcp:8080 tcp:8080
        Network n = loopback ? null : wifi(c);
        HttpURLConnection h = (HttpURLConnection) (n != null ? n.openConnection(u) : u.openConnection());
        h.setConnectTimeout(connectMs);
        h.setReadTimeout(readMs);
        h.setUseCaches(false);
        h.setRequestProperty("User-Agent", "TwinProofAlarm/" + BuildInfo.VERSION);
        return h;
    }

    static String get(Context c, String url, int timeoutMs) throws IOException {
        HttpURLConnection h = open(c, url, timeoutMs, timeoutMs);
        try {
            int code = h.getResponseCode();
            if (code / 100 != 2) throw new IOException("HTTP " + code);
            return read(h.getInputStream());
        } finally {
            h.disconnect();
        }
    }

    static String post(Context c, String url, String json, int timeoutMs) throws IOException {
        HttpURLConnection h = open(c, url, timeoutMs, timeoutMs);
        try {
            byte[] body = json.getBytes("UTF-8");
            h.setRequestMethod("POST");
            h.setDoOutput(true);
            h.setRequestProperty("Content-Type", "application/json");
            h.setFixedLengthStreamingMode(body.length);
            OutputStream o = h.getOutputStream();
            o.write(body);
            o.close();
            int code = h.getResponseCode();
            if (code / 100 != 2) throw new IOException("HTTP " + code);
            return read(h.getInputStream());
        } finally {
            h.disconnect();
        }
    }

    static String read(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) b.write(buf, 0, n);
        in.close();
        return b.toString("UTF-8");
    }
}
