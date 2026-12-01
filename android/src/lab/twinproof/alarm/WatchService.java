package lab.twinproof.alarm;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.drawable.Icon;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PowerManager;
import android.os.Process;
import android.os.SystemClock;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URLEncoder;
import java.util.LinkedHashSet;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Keeps one Server-Sent Events connection open to the TwinProof backend (GET /api/stream) and
 * raises the alarm the moment an "alarm" event arrives. Runs as a foreground service with a
 * partial wake lock and a Wi-Fi lock so the link stays up with the screen off.
 *
 * Missed events are replayed on reconnect (since=last seq), and open incidents are fetched after
 * every connect, so an alarm raised while the phone was offline still rings when it comes back.
 */
public class WatchService extends Service {
    static final String ACTION_START = "lab.twinproof.alarm.START";
    static final String ACTION_STOP = "lab.twinproof.alarm.STOP";
    static final String ACTION_RECONNECT = "lab.twinproof.alarm.RECONNECT";

    static final String CH_ALARM = "tp_alarm";
    static final String CH_SUSPECT = "tp_suspect";
    static final String CH_WATCH = "tp_watch";
    static final int ID_WATCH = 1;
    static final int ID_ALERT = 2;

    interface Listener {
        void onState();
    }

    static volatile WatchService instance;
    static final CopyOnWriteArrayList<Listener> listeners = new CopyOnWriteArrayList<Listener>();

    // state read by the activities (main thread)
    volatile String conn = "connecting";       // connecting | live | offline
    volatile String connDetail = "";
    volatile String server = "";
    volatile String serverMode = "";           // live | simulated
    volatile String level = "NORMAL";
    volatile long linkMs = -1;                 // HTTP round trip to /api/health
    volatile long lastTestMs = -1;             // POST /api/alerts/test -> event received on this phone
    Alert current;                             // the alert on screen (main thread only)
    String resolvedText;                       // shown briefly after the incident resolves

    private final Handler main = new Handler(Looper.getMainLooper());
    private Siren siren;
    private LinkedHashSet<String> handled;
    private Thread worker;
    private volatile boolean running;
    private volatile HttpURLConnection live;
    private volatile long lastSeq = -1;
    private volatile long testSentAt = -1;
    private final Object sleeper = new Object();
    private PowerManager.WakeLock cpuLock;
    private WifiManager.WifiLock wifiLock;
    private WifiManager.WifiLock wifiLock2;
    private ConnectivityManager.NetworkCallback netCb;

    // ------------------------------------------------------------------------------------ lifecycle

    static void start(Context c) {
        Prefs.setFlag(c, Prefs.WATCHING, true);
        Intent i = new Intent(c, WatchService.class).setAction(ACTION_START);
        c.startForegroundService(i);
    }

    static void stop(Context c) {
        Prefs.setFlag(c, Prefs.WATCHING, false);
        c.startService(new Intent(c, WatchService.class).setAction(ACTION_STOP));
    }

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        siren = new Siren(this);
        handled = Prefs.handled(this);
        createChannels();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;
        startInForeground();
        if (ACTION_STOP.equals(action)) {
            shutdown();
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
            return START_NOT_STICKY;
        }
        String s = Prefs.server(this);
        if (!s.equals(server) || ACTION_RECONNECT.equals(action)) {
            server = s;
            lastSeq = -1;
            reconnectNow();
        }
        if (worker == null) begin();
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        shutdown();
        instance = null;
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void begin() {
        running = true;
        PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
        cpuLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "TwinProof:watch");
        cpuLock.acquire();
        WifiManager wm = (WifiManager) getApplicationContext().getSystemService(WIFI_SERVICE);
        if (wm != null) {
            wifiLock = wm.createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "TwinProof:wifi");
            wifiLock.setReferenceCounted(false);
            wifiLock.acquire();
            if (Build.VERSION.SDK_INT >= 29) {
                wifiLock2 = wm.createWifiLock(WifiManager.WIFI_MODE_FULL_LOW_LATENCY, "TwinProof:lowlatency");
                wifiLock2.setReferenceCounted(false);
                wifiLock2.acquire();
            }
        }
        // reconnect at once when Wi-Fi comes back instead of waiting for the retry timer
        ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        netCb = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                wake();
            }
        };
        try {
            cm.registerNetworkCallback(new NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build(), netCb);
        } catch (Exception ignored) {
            netCb = null;
        }
        worker = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_DISPLAY);
                } catch (Exception e) {
                    Process.setThreadPriority(Process.THREAD_PRIORITY_FOREGROUND);
                }
                loop();
            }
        }, "twinproof-stream");
        worker.start();
    }

    private void shutdown() {
        running = false;
        siren.stop();
        reconnectNow();
        if (worker != null) worker.interrupt();
        worker = null;
        if (cpuLock != null && cpuLock.isHeld()) cpuLock.release();
        if (wifiLock != null && wifiLock.isHeld()) wifiLock.release();
        if (wifiLock2 != null && wifiLock2.isHeld()) wifiLock2.release();
        if (netCb != null) {
            try {
                ((ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE)).unregisterNetworkCallback(netCb);
            } catch (Exception ignored) {
                // not registered
            }
            netCb = null;
        }
        ((NotificationManager) getSystemService(NOTIFICATION_SERVICE)).cancel(ID_ALERT);
    }

    /** Drop the current connection; the loop reconnects immediately. */
    void reconnectNow() {
        HttpURLConnection h = live;
        if (h != null) {
            final HttpURLConnection fh = h;
            new Thread(new Runnable() {
                @Override
                public void run() {
                    fh.disconnect();
                }
            }).start();
        }
        wake();
    }

    private void wake() {
        synchronized (sleeper) {
            sleeper.notifyAll();
        }
    }

    // ------------------------------------------------------------------------------------ stream

    private void loop() {
        int failures = 0;
        while (running) {
            try {
                streamOnce();
                failures = 0;
            } catch (Exception e) {
                failures++;
                setConn("offline", describe(e));
            }
            if (!running) break;
            if (failures >= 2 && Prefs.flag(this, Prefs.AUTO_FIND, true) && followBeacon()) {
                failures = 0;
                continue;
            }
            long wait = failures <= 1 ? 300 : Math.min(3000, 500L * failures);
            synchronized (sleeper) {
                try {
                    sleeper.wait(wait);
                } catch (InterruptedException e) {
                    return;
                }
            }
        }
    }

    /** Listen briefly for a TwinProof beacon; switch to that server if it is not the one we use. */
    private boolean followBeacon() {
        setConn("offline", "looking for a TwinProof server on this Wi-Fi");
        java.util.List<Discovery.Found> found = Discovery.listen(this, 2500);
        for (Discovery.Found f : found) {
            if (f.url.equals(server)) return false;     // ours is announcing; the stream will come back
        }
        if (found.isEmpty()) {
            // No beacon: maybe the phone is on USB to the laptop (adb reverse tcp:8080 tcp:8080)
            String usb = "http://127.0.0.1:8080";
            if (!server.equals(usb)) {
                try {
                    Net.get(this, usb + "/api/health", 1200);
                    Prefs.setServer(this, usb);
                    server = usb;
                    lastSeq = -1;
                    setConn("connecting", "found the laptop link over USB");
                    return true;
                } catch (Exception ignored) {
                    // not on USB either
                }
            }
            return false;
        }
        Discovery.Found f = found.get(0);
        Prefs.setServer(this, f.url);
        server = Prefs.server(this);
        lastSeq = -1;
        setConn("connecting", "found " + (f.name.isEmpty() ? f.url : f.name));
        return true;
    }

    /** Called from the settings screen after the user picks a server. */
    void useServer(String url) {
        Prefs.setServer(this, url);
        server = Prefs.server(this);
        lastSeq = -1;
        reconnectNow();
    }

    private void streamOnce() throws Exception {
        String base = server;
        setConn("connecting", base);
        long t0 = SystemClock.elapsedRealtime();
        Net.get(this, base + "/api/health", 3000);
        linkMs = SystemClock.elapsedRealtime() - t0;
        String url = base + "/api/stream?client=android&v=" + BuildInfo.VERSION + "&name="
                + URLEncoder.encode(Build.MANUFACTURER + " " + Build.MODEL, "UTF-8")
                + (lastSeq >= 0 ? "&since=" + lastSeq : "");
        HttpURLConnection h = Net.open(this, url, 3000, 40000);   // server keepalive every 15 s
        h.setRequestProperty("Accept", "text/event-stream");
        live = h;
        try {
            if (h.getResponseCode() != 200) throw new IOException("HTTP " + h.getResponseCode());
            BufferedReader r = new BufferedReader(new InputStreamReader(h.getInputStream(), "UTF-8"), 4096);
            String line;
            StringBuilder data = null;
            long id = -1;
            while (running && (line = r.readLine()) != null) {
                if (line.isEmpty()) {
                    if (data != null) dispatch(id, data.toString());
                    data = null;
                    id = -1;
                } else if (line.startsWith(":")) {
                    if (line.startsWith(": connected seq=")) {
                        long seq = parseLong(line.substring(16).trim());
                        if (lastSeq < 0) lastSeq = seq;
                        setConn("live", base);
                        catchUp(base);
                    }
                } else if (line.startsWith("id:")) {
                    id = parseLong(line.substring(3).trim());
                } else if (line.startsWith("data:")) {
                    String d = line.substring(5);
                    if (d.startsWith(" ")) d = d.substring(1);
                    if (data == null) data = new StringBuilder(d);
                    else data.append('\n').append(d);
                }
            }
            if (running) throw new IOException("stream closed by the server");
        } finally {
            live = null;
            h.disconnect();
        }
    }

    private static long parseLong(String s) {
        try {
            return Long.parseLong(s);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static String describe(Exception e) {
        String m = e.getMessage();
        if (e instanceof java.net.SocketTimeoutException) return "no answer from the server";
        if (e instanceof java.net.ConnectException) return "server refused the connection";
        if (e instanceof java.net.UnknownHostException) return "unknown host";
        return m != null ? m : e.getClass().getSimpleName();
    }

    private void dispatch(long id, String json) {
        if (id > 0) lastSeq = id;
        final JSONObject ev;
        try {
            ev = new JSONObject(json);
        } catch (Exception e) {
            return;
        }
        final long arrived = SystemClock.elapsedRealtime();
        main.post(new Runnable() {
            @Override
            public void run() {
                onEvent(ev, arrived);
            }
        });
    }

    /** After every (re)connect: current level, and any open incident that is not acknowledged. */
    private void catchUp(final String base) {
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    JSONObject st = new JSONObject(Net.get(WatchService.this, base + "/api/status", 4000));
                    level = Alert.str(st, "level");
                    serverMode = Alert.str(st, "mode");
                    JSONArray list = new JSONArray(Net.get(WatchService.this, base + "/api/incidents", 5000));
                    Alert best = null;
                    for (int i = 0; i < list.length(); i++) {
                        JSONObject inc = list.optJSONObject(i);
                        if (inc == null || !inc.isNull("resolved")) continue;
                        Alert a = Alert.fromIncident(inc);
                        if (a == null || "NORMAL".equals(a.verdict)) continue;
                        if (best == null || (a.confirmed() && !best.confirmed())) best = a;
                    }
                    final Alert found = best;
                    main.post(new Runnable() {
                        @Override
                        public void run() {
                            if (found != null) {
                                found.receivedAt = SystemClock.elapsedRealtime();
                                raise(found);
                            } else if (current != null && !current.test) {
                                clearAlert(null);       // resolved while we were away
                            }
                            changed();
                        }
                    });
                } catch (Exception ignored) {
                    // the stream itself reports connection problems
                }
            }
        }).start();
    }

    // ------------------------------------------------------------------------------------ events (main thread)

    private void onEvent(JSONObject e, long arrived) {
        String type = Alert.str(e, "event_type");
        String mode = Alert.str(e, "mode");
        if (!mode.isEmpty()) serverMode = mode;
        if ("alarm".equals(type)) {
            Alert a = Alert.fromEvent(e);
            a.receivedAt = arrived;
            level = a.verdict;
            if (current != null && current.confirmed() && !current.acked && !a.confirmed()
                    && !a.incidentId.equals(current.incidentId)) {
                changed();                      // keep the red alarm on screen
                return;
            }
            raise(a);
        } else if ("incident_acknowledged".equals(type)) {
            if (current != null && current.incidentId.equals(Alert.str(e, "incident_id"))) {
                JSONObject data = e.optJSONObject("data");
                markAcked(Alert.str(data, "via"));
            }
        } else if ("incident_resolved".equals(type)) {
            level = "NORMAL";
            if (current != null && current.incidentId.equals(Alert.str(e, "incident_id"))) {
                clearAlert(Alert.str(e, "message"));
            }
            refreshLevel();
        } else if ("verification_started".equals(type) || "verification_result".equals(type)) {
            if (current != null && current.bssid.equals(Alert.str(e, "bssid"))) {
                current.verification = "verification_started".equals(type) ? "running" : Alert.str(e, "verification_status");
                changed();
            }
        } else if ("alert_test".equals(type)) {
            if (testSentAt > 0) {
                lastTestMs = arrived - testSentAt;
                testSentAt = -1;
            }
            Alert a = new Alert();
            a.test = true;
            a.alarmId = Alert.str(e, "event_id");
            a.verdict = Alert.CONFIRMED.equals(Alert.str(e, "verdict")) ? Alert.CONFIRMED : Alert.SUSPICIOUS;
            a.ssid = "Alert test";
            a.bssid = "00:00:00:00:00:00";
            a.mode = mode;
            a.t = e.optDouble("t", 0);
            a.receivedAt = arrived;
            a.evidence.add(new String[]{"medium", Alert.str(e, "message")});
            raiseTest(a);
        } else if ("state_reset".equals(type) || "mode_changed".equals(type) || "baseline_updated".equals(type)) {
            refreshLevel();
        }
        changed();
    }

    private void refreshLevel() {
        final String base = server;
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    JSONObject st = new JSONObject(Net.get(WatchService.this, base + "/api/status", 4000));
                    level = Alert.str(st, "level");
                    serverMode = Alert.str(st, "mode");
                    main.post(new Runnable() {
                        @Override
                        public void run() {
                            changed();
                        }
                    });
                } catch (Exception ignored) {
                    // next event refreshes it
                }
            }
        }).start();
    }

    void raise(Alert a) {
        resolvedText = null;
        boolean same = current != null && current.alarmId.equals(a.alarmId);
        if (same && current.acked) a.acked = true;
        current = a;
        if (a.acked || handled.contains(a.alarmId)) {
            if (siren.level().length() > 0 && !same) siren.stop();
            postAlertNotification(a, false);
            changed();
            return;
        }
        boolean fullScreen = a.confirmed() || Prefs.flag(this, Prefs.SUSPECT_FULLSCREEN, true);
        if (a.confirmed()) siren.confirmed(Prefs.flag(this, Prefs.TORCH, true));
        else siren.suspect();
        postAlertNotification(a, true);
        if (fullScreen) showAlertScreen();
        changed();
    }

    private void raiseTest(Alert a) {
        current = a;
        if (a.confirmed()) siren.confirmed(Prefs.flag(this, Prefs.TORCH, true));
        else siren.suspect();
        postAlertNotification(a, true);
        showAlertScreen();
        final String id = a.alarmId;
        main.postDelayed(new Runnable() {
            @Override
            public void run() {
                if (current != null && current.test && current.alarmId.equals(id)) {
                    siren.stop();
                    current = null;
                    cancelAlertNotification();
                    changed();
                }
            }
        }, 6000);
    }

    /** Local test from the settings screen: no server involved. */
    void localTest(boolean confirmed) {
        Alert a = new Alert();
        a.test = true;
        a.alarmId = "local-" + SystemClock.elapsedRealtime();
        a.verdict = confirmed ? Alert.CONFIRMED : Alert.SUSPICIOUS;
        a.ssid = "Alert test";
        a.bssid = "00:00:00:00:00:00";
        a.t = System.currentTimeMillis() / 1000.0;
        a.receivedAt = SystemClock.elapsedRealtime();
        a.evidence.add(new String[]{"medium", "Local test on this phone"});
        raiseTest(a);
        changed();
    }

    /** Ask the server to publish an alert_test event; measures the full server-to-phone path. */
    void serverTest(final boolean confirmed) {
        final String base = server;
        testSentAt = SystemClock.elapsedRealtime();
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    Net.post(WatchService.this, base + "/api/alerts/test",
                            "{\"verdict\":\"" + (confirmed ? Alert.CONFIRMED : Alert.SUSPICIOUS) + "\",\"via\":\"phone app\"}", 4000);
                } catch (Exception e) {
                    testSentAt = -1;
                    connDetail = "test failed: " + describe(e);
                    main.post(new Runnable() {
                        @Override
                        public void run() {
                            changed();
                        }
                    });
                }
            }
        }).start();
    }

    /** Acknowledge on the server: silences the board, dashboard and every phone. */
    void acknowledge() {
        final Alert a = current;
        siren.stop();
        if (a == null) return;
        remember(a.alarmId);
        if (a.test) {
            current = null;
            cancelAlertNotification();
            changed();
            return;
        }
        a.acked = true;
        a.ackVia = "phone app";
        postAlertNotification(a, false);
        changed();
        final String base = server;
        new Thread(new Runnable() {
            @Override
            public void run() {
                for (int attempt = 0; attempt < 8; attempt++) {
                    try {
                        Net.post(WatchService.this, base + "/api/incidents/" + a.incidentId + "/ack", "{\"via\":\"phone app\"}", 3000);
                        return;
                    } catch (Exception e) {
                        SystemClock.sleep(1000);
                    }
                }
            }
        }).start();
    }

    /** Stop the sound on this phone only. */
    void silence() {
        siren.stop();
        if (current != null) {
            remember(current.alarmId);
            postAlertNotification(current, false);
        }
        changed();
    }

    private void markAcked(String via) {
        siren.stop();
        current.acked = true;
        current.ackVia = via;
        remember(current.alarmId);
        postAlertNotification(current, false);
        changed();
    }

    private void clearAlert(String reason) {
        siren.stop();
        if (current != null) remember(current.alarmId);
        resolvedText = reason != null && reason.length() > 0 ? reason : "The access point is gone.";
        current = null;
        cancelAlertNotification();
        changed();
    }

    private void remember(String alarmId) {
        if (alarmId == null || alarmId.isEmpty()) return;
        handled.add(alarmId);
        Prefs.saveHandled(this, handled);
    }

    boolean sounding() {
        return siren.level().length() > 0;
    }

    void changed() {
        updateWatchNotification();
        for (Listener l : listeners) l.onState();
    }

    private void setConn(final String c, final String detail) {
        conn = c;
        connDetail = detail;
        main.post(new Runnable() {
            @Override
            public void run() {
                changed();
            }
        });
    }

    // ------------------------------------------------------------------------------------ screen and notifications

    private void showAlertScreen() {
        // Turn the screen on straight away; the activity keeps it on.
        try {
            PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
            @SuppressWarnings("deprecation")
            PowerManager.WakeLock w = pm.newWakeLock(PowerManager.SCREEN_BRIGHT_WAKE_LOCK
                    | PowerManager.ACQUIRE_CAUSES_WAKEUP, "TwinProof:alert");
            w.acquire(10000);
        } catch (Exception ignored) {
            // the full-screen intent wakes the screen as well
        }
        // Direct start works while the app is visible or has "display over other apps";
        // otherwise Android uses the notification's full-screen intent (screen off or locked).
        try {
            startActivity(new Intent(this, AlertActivity.class)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP
                            | Intent.FLAG_ACTIVITY_REORDER_TO_FRONT));
        } catch (Exception ignored) {
            // background start refused
        }
    }

    private void createChannels() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        NotificationChannel alarm = new NotificationChannel(CH_ALARM, "Evil twin alarm", NotificationManager.IMPORTANCE_HIGH);
        alarm.setDescription("Full-screen red alarm when an evil twin is confirmed");
        alarm.setSound(null, null);             // the app plays its own siren on the alarm stream
        alarm.enableVibration(false);           // and drives the vibration itself
        alarm.setBypassDnd(true);
        alarm.setLockscreenVisibility(Notification.VISIBILITY_PUBLIC);
        NotificationChannel sus = new NotificationChannel(CH_SUSPECT, "Suspicious access point", NotificationManager.IMPORTANCE_HIGH);
        sus.setSound(null, null);
        sus.enableVibration(false);
        sus.setLockscreenVisibility(Notification.VISIBILITY_PUBLIC);
        NotificationChannel watch = new NotificationChannel(CH_WATCH, "Connection to TwinProof", NotificationManager.IMPORTANCE_LOW);
        watch.setShowBadge(false);
        nm.createNotificationChannel(alarm);
        nm.createNotificationChannel(sus);
        nm.createNotificationChannel(watch);
    }

    private PendingIntent activityIntent(Class<?> cls, int code) {
        Intent i = new Intent(this, cls).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        return PendingIntent.getActivity(this, code, i, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    private PendingIntent actionIntent(String action, int code) {
        Intent i = new Intent(this, ActionReceiver.class).setAction(action);
        return PendingIntent.getBroadcast(this, code, i, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    private void startInForeground() {
        Notification n = watchNotification();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(ID_WATCH, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(ID_WATCH, n);
        }
    }

    private Notification watchNotification() {
        String title;
        if ("live".equals(conn)) {
            title = Alert.CONFIRMED.equals(level) ? "Evil twin confirmed" : Alert.SUSPICIOUS.equals(level)
                    ? "Suspicious access point" : "Watching, all access points match the baseline";
        } else if ("offline".equals(conn)) {
            title = "Reconnecting to TwinProof";
        } else {
            title = "Connecting to TwinProof";
        }
        String text = server.replace("http://", "") + ("offline".equals(conn) && connDetail.length() > 0 ? ", " + connDetail : "");
        return new Notification.Builder(this, CH_WATCH)
                .setSmallIcon(statusIcon())
                .setContentTitle(title)
                .setContentText(text)
                .setOngoing(true)
                .setShowWhen(false)
                .setContentIntent(activityIntent(MainActivity.class, 10))
                .build();
    }

    private String lastWatchKey = "";

    private void updateWatchNotification() {
        String key = conn + level + connDetail + server;
        if (key.equals(lastWatchKey)) return;
        lastWatchKey = key;
        ((NotificationManager) getSystemService(NOTIFICATION_SERVICE)).notify(ID_WATCH, watchNotification());
    }

    private void postAlertNotification(Alert a, boolean alerting) {
        boolean conf = a.confirmed();
        Notification.Builder b = new Notification.Builder(this, conf ? CH_ALARM : CH_SUSPECT)
                .setSmallIcon(statusIcon())
                .setContentTitle(a.test ? "Alert test" : conf ? "Confirmed evil twin" : "Suspicious access point")
                .setContentText(a.ssid + ", " + a.bssid)
                .setCategory(Notification.CATEGORY_ALARM)
                .setColor(conf ? Ui.BAD : Ui.SUS)
                .setVisibility(Notification.VISIBILITY_PUBLIC)
                .setOngoing(!a.acked)
                .setOnlyAlertOnce(!alerting)
                .setContentIntent(activityIntent(AlertActivity.class, 20));
        if (alerting) b.setFullScreenIntent(activityIntent(AlertActivity.class, 21), true);
        if (!a.acked) {
            b.addAction(new Notification.Action.Builder(null, "Acknowledge", actionIntent(ActionReceiver.ACK, 30)).build());
            if (sounding()) b.addAction(new Notification.Action.Builder(null, "Silence this phone",
                    actionIntent(ActionReceiver.SILENCE, 31)).build());
        }
        ((NotificationManager) getSystemService(NOTIFICATION_SERVICE)).notify(ID_ALERT, b.build());
    }

    private void cancelAlertNotification() {
        ((NotificationManager) getSystemService(NOTIFICATION_SERVICE)).cancel(ID_ALERT);
    }

    private Icon statusIcon;

    /** Small monochrome status-bar icon (two offset squares), drawn in code. */
    private Icon statusIcon() {
        if (statusIcon == null) {
            int s = 96;
            Bitmap bm = Bitmap.createBitmap(s, s, Bitmap.Config.ARGB_8888);
            Canvas c = new Canvas(bm);
            Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
            p.setColor(Color.WHITE);
            c.drawRect(8, 8, 62, 62, p);
            p.setStyle(Paint.Style.STROKE);
            p.setStrokeWidth(9);
            c.drawRect(38, 38, 88, 88, p);
            statusIcon = Icon.createWithBitmap(bm);
        }
        return statusIcon;
    }
}
