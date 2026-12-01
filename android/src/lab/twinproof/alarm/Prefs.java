package lab.twinproof.alarm;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;

/** Settings kept on the phone. */
final class Prefs {
    static final String DEFAULT_SERVER = "http://192.168.50.20:8080";

    private Prefs() {}

    static SharedPreferences sp(Context c) {
        return c.getSharedPreferences("twinproof", Context.MODE_PRIVATE);
    }

    static String server(Context c) {
        return normalise(sp(c).getString("server", DEFAULT_SERVER));
    }

    static void setServer(Context c, String s) {
        sp(c).edit().putString("server", normalise(s)).apply();
    }

    static String normalise(String s) {
        if (s == null) return DEFAULT_SERVER;
        s = s.trim();
        if (s.isEmpty()) return DEFAULT_SERVER;
        if (!s.startsWith("http://") && !s.startsWith("https://")) s = "http://" + s;
        while (s.endsWith("/")) s = s.substring(0, s.length() - 1);
        // "http://192.168.50.20" -> add the TwinProof port
        String rest = s.substring(s.indexOf("//") + 2);
        if (!rest.contains(":")) s = s + ":8080";
        return s;
    }

    static boolean flag(Context c, String key, boolean def) {
        return sp(c).getBoolean(key, def);
    }

    static void setFlag(Context c, String key, boolean v) {
        sp(c).edit().putBoolean(key, v).apply();
    }

    // keys
    static final String WATCHING = "watching";            // keep the service running, also after reboot
    static final String SUSPECT_FULLSCREEN = "suspect_fs"; // blue full screen for suspicious APs too
    static final String TORCH = "torch";                  // strobe the camera flash on a confirmed alarm
    static final String AUTO_FIND = "auto_find";          // follow a server found on the Wi-Fi when ours is unreachable

    /** Alarm ids already acknowledged or silenced on this phone, so a reconnect does not ring again. */
    static LinkedHashSet<String> handled(Context c) {
        String raw = sp(c).getString("handled", "");
        LinkedHashSet<String> out = new LinkedHashSet<String>();
        if (!raw.isEmpty()) out.addAll(Arrays.asList(raw.split(",")));
        return out;
    }

    static void saveHandled(Context c, LinkedHashSet<String> set) {
        List<String> l = new ArrayList<String>(set);
        if (l.size() > 200) l = l.subList(l.size() - 200, l.size());
        StringBuilder b = new StringBuilder();
        for (String s : l) {
            if (b.length() > 0) b.append(',');
            b.append(s);
        }
        sp(c).edit().putString("handled", b.toString()).apply();
    }
}
