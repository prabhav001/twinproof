package lab.twinproof.alarm;

import android.content.Context;
import android.net.Network;
import android.net.wifi.WifiManager;
import android.os.SystemClock;

import org.json.JSONObject;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.List;

/**
 * Finds TwinProof servers on the Wi-Fi: the backend broadcasts a small UDP beacon on port 38080
 * every second (backend/twinproof/discovery.py). The server's address is the beacon's sender.
 */
final class Discovery {
    static final int PORT = 38080;

    static final class Found {
        String url, name, mode, level;
    }

    private Discovery() {}

    static List<Found> listen(Context c, long ms) {
        List<Found> out = new ArrayList<Found>();
        WifiManager wm = (WifiManager) c.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        WifiManager.MulticastLock lock = null;
        DatagramSocket s = null;
        try {
            if (wm != null) {
                lock = wm.createMulticastLock("TwinProof:discovery");   // some Wi-Fi drivers drop broadcasts without it
                lock.setReferenceCounted(false);
                lock.acquire();
            }
            s = new DatagramSocket(null);
            s.setReuseAddress(true);
            s.setBroadcast(true);
            s.bind(new InetSocketAddress(PORT));
            Network n = Net.wifi(c);
            if (n != null) {
                try {
                    n.bindSocket(s);
                } catch (Exception ignored) {
                    // listen on all networks instead
                }
            }
            long end = SystemClock.elapsedRealtime() + ms;
            byte[] buf = new byte[1500];
            while (true) {
                long left = end - SystemClock.elapsedRealtime();
                if (left <= 0) break;
                s.setSoTimeout((int) Math.max(1, left));
                DatagramPacket p = new DatagramPacket(buf, buf.length);
                try {
                    s.receive(p);
                } catch (SocketTimeoutException e) {
                    break;
                }
                try {
                    JSONObject o = new JSONObject(new String(p.getData(), 0, p.getLength(), "UTF-8"));
                    if (o.optInt("twinproof", 0) != 1) continue;
                    Found f = new Found();
                    f.url = "http://" + p.getAddress().getHostAddress() + ":" + o.optInt("port", 8080);
                    f.name = Alert.str(o, "name");
                    f.mode = Alert.str(o, "mode");
                    f.level = Alert.str(o, "level");
                    boolean dup = false;
                    for (Found g : out) dup |= g.url.equals(f.url);
                    if (!dup) out.add(f);
                } catch (Exception ignored) {
                    // not a TwinProof beacon
                }
            }
        } catch (Exception ignored) {
            // port busy or no network; caller shows "none found"
        } finally {
            if (s != null) s.close();
            if (lock != null && lock.isHeld()) lock.release();
        }
        return out;
    }
}
