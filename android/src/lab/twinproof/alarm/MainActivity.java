package lab.twinproof.alarm;

import android.Manifest;
import android.app.Activity;
import android.app.NotificationManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.PowerManager;
import android.provider.Settings;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** Status, server address, readiness checklist and alarm tests. */
public class MainActivity extends Activity implements WatchService.Listener {
    private TextView connLine, linkLine, statusHead, statusSub, testLine;
    private LinearLayout statusBox, checks;
    private TextView stampView;
    private LinearLayout stampHolder;
    private EditText serverField;
    private LinearLayout foundBox;
    private Button openAlert, watchToggle;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Ui.loadFonts(this);
        getWindow().setStatusBarColor(Ui.INK);
        getWindow().setNavigationBarColor(Ui.PAPER);
        build();
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1);
        }
        if (Prefs.flag(this, Prefs.WATCHING, true)) WatchService.start(this);
        if (!Prefs.sp(this).contains("server")) {      // first run: look for a server instead of guessing
            autoPick = true;
            findServers();
        }
    }

    private boolean autoPick;

    @Override
    protected void onResume() {
        super.onResume();
        WatchService.listeners.add(this);
        onState();
        renderChecks();
    }

    @Override
    protected void onPause() {
        WatchService.listeners.remove(this);
        super.onPause();
    }

    @Override
    public void onRequestPermissionsResult(int code, String[] perms, int[] results) {
        renderChecks();
    }

    // ------------------------------------------------------------------------------------ layout

    private void build() {
        ScrollView sv = new ScrollView(this);
        sv.setBackgroundColor(Ui.PAPER);
        LinearLayout col = Ui.column(this);
        sv.addView(col);

        // top strip
        LinearLayout strip = Ui.row(this);
        strip.setBackgroundColor(Ui.INK);
        int sp = Ui.dp(this, 16);
        strip.setPadding(sp, Ui.dp(this, 14), sp, Ui.dp(this, 14));
        TextView name = Ui.text(this, "TwinProof Alarm", 20, Color.WHITE, "serifBold");
        strip.addView(name, Ui.lpWeight(1));
        connLine = Ui.text(this, "", 13, Color.WHITE, "semi");
        strip.addView(connLine);
        col.addView(strip, full());

        LinearLayout body = Ui.column(this);
        int bp = Ui.dp(this, 16);
        body.setPadding(bp, bp, bp, Ui.dp(this, 32));
        col.addView(body, full());

        // status panel with the verdict stamp
        statusBox = Ui.column(this);
        int pp = Ui.dp(this, 16);
        statusBox.setPadding(pp, pp, pp, pp);
        stampHolder = Ui.row(this);
        stampHolder.setGravity(Gravity.END);
        statusBox.addView(stampHolder, full());
        statusHead = Ui.text(this, "", 24, Ui.INK, "serifBold");
        statusBox.addView(statusHead, full());
        statusSub = Ui.text(this, "", 15, Ui.INK2, "sans");
        statusSub.setPadding(0, Ui.dp(this, 4), 0, 0);
        statusBox.addView(statusSub, full());
        openAlert = Ui.button(this, "Open the alert", Ui.INK, Color.WHITE, Ui.INK);
        openAlert.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, AlertActivity.class));
            }
        });
        LinearLayout.LayoutParams olp = full();
        olp.topMargin = Ui.dp(this, 12);
        statusBox.addView(openAlert, olp);
        body.addView(statusBox, full());
        linkLine = Ui.text(this, "", 13, Ui.INK3, "sans");
        linkLine.setPadding(0, Ui.dp(this, 6), 0, 0);
        body.addView(linkLine, full());

        // server
        body.addView(heading("TwinProof server"));
        body.addView(note("On the same Wi-Fi the app finds the laptop or the UNO Q by itself. 127.0.0.1 only works "
                + "over a USB cable with adb reverse, which start-twinproof.bat sets up."));
        serverField = new EditText(this);
        serverField.setText(Prefs.server(this));
        serverField.setSingleLine(true);
        serverField.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        serverField.setImeOptions(EditorInfo.IME_ACTION_DONE);
        serverField.setTypeface(Ui.face("mono"));
        serverField.setTextColor(Ui.INK);
        serverField.setBackground(Ui.box(this, Ui.SHEET, 1.5f, Ui.INK));
        int fp = Ui.dp(this, 12);
        serverField.setPadding(fp, fp, fp, fp);
        body.addView(serverField, full());
        LinearLayout srow = Ui.row(this);
        Button save = Ui.button(this, "Connect", Ui.INK, Color.WHITE, Ui.INK);
        save.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                Prefs.setServer(MainActivity.this, serverField.getText().toString());
                serverField.setText(Prefs.server(MainActivity.this));
                WatchService.start(MainActivity.this);
                WatchService s = WatchService.instance;
                if (s != null) s.reconnectNow();
            }
        });
        Button board = Ui.button(this, "Find on this Wi-Fi", Ui.SHEET, Ui.INK, Ui.INK);
        board.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                findServers();
            }
        });
        LinearLayout.LayoutParams a = Ui.lpWeight(1);
        a.rightMargin = Ui.dp(this, 8);
        srow.addView(save, a);
        srow.addView(board, Ui.lpWeight(1));
        LinearLayout.LayoutParams sr = full();
        sr.topMargin = Ui.dp(this, 8);
        body.addView(srow, sr);
        foundBox = Ui.column(this);
        body.addView(foundBox, full());

        // readiness
        body.addView(heading("Ready to alarm"));
        body.addView(note("Each item makes the red screen appear immediately, over the lock screen and with the screen off."));
        checks = Ui.column(this);
        body.addView(checks, full());

        // options
        body.addView(heading("Options"));
        body.addView(option("Full screen for suspicious access points too (blue)", Prefs.SUSPECT_FULLSCREEN, true));
        body.addView(option("Flash the torch during a confirmed alarm", Prefs.TORCH, true));
        body.addView(option("Switch to a server found on the Wi-Fi when this one is unreachable", Prefs.AUTO_FIND, true));

        // tests
        body.addView(heading("Test the alarm"));
        body.addView(note("\"From the server\" goes through the backend and back, so it also measures the delay."));
        LinearLayout t1 = Ui.row(this);
        Button serverRed = Ui.button(this, "Red, from the server", Ui.BAD, Color.WHITE, Ui.BAD);
        serverRed.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                WatchService s = WatchService.instance;
                if (s != null) s.serverTest(true);
            }
        });
        Button localRed = Ui.button(this, "Red, this phone only", Ui.SHEET, Ui.BAD, Ui.BAD);
        localRed.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                WatchService s = WatchService.instance;
                if (s != null) s.localTest(true);
            }
        });
        LinearLayout.LayoutParams b1 = Ui.lpWeight(1);
        b1.rightMargin = Ui.dp(this, 8);
        t1.addView(serverRed, b1);
        t1.addView(localRed, Ui.lpWeight(1));
        body.addView(t1, full());
        Button blue = Ui.button(this, "Blue, from the server", Ui.SHEET, Ui.SUS, Ui.SUS);
        blue.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                WatchService s = WatchService.instance;
                if (s != null) s.serverTest(false);
            }
        });
        LinearLayout.LayoutParams bl = full();
        bl.topMargin = Ui.dp(this, 8);
        body.addView(blue, bl);
        testLine = Ui.text(this, "", 14, Ui.INK2, "sans");
        testLine.setPadding(0, Ui.dp(this, 8), 0, 0);
        body.addView(testLine, full());

        // stop / start
        body.addView(heading("Background watching"));
        watchToggle = Ui.button(this, "", Ui.SHEET, Ui.INK, Ui.INK);
        watchToggle.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (WatchService.instance != null) WatchService.stop(MainActivity.this);
                else WatchService.start(MainActivity.this);
                v.postDelayed(new Runnable() {
                    @Override
                    public void run() {
                        onState();
                    }
                }, 400);
            }
        });
        body.addView(watchToggle, full());
        body.addView(note("While watching, a small notification shows the link. The app starts again after a reboot."));

        TextView foot = Ui.text(this, "TwinProof " + BuildInfo.VERSION + ". Lab network and test credentials only.", 12, Ui.INK3, "sans");
        foot.setPadding(0, Ui.dp(this, 24), 0, 0);
        body.addView(foot, full());

        setContentView(sv);
    }

    private void findServers() {
        foundBox.removeAllViews();
        final TextView wait = note("Listening for TwinProof servers on this Wi-Fi...");
        wait.setPadding(0, Ui.dp(this, 8), 0, 0);
        foundBox.addView(wait);
        new Thread(new Runnable() {
            @Override
            public void run() {
                final java.util.List<Discovery.Found> found = Discovery.listen(MainActivity.this, 3000);
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        showFound(found);
                    }
                });
            }
        }).start();
    }

    private void showFound(java.util.List<Discovery.Found> found) {
        foundBox.removeAllViews();
        if (found.isEmpty()) {
            TextView t = note("None found. Check that the backend is running and the phone is on the same Wi-Fi as the "
                    + "laptop. Some campus networks block devices from seeing each other: use a phone hotspot or USB.");
            t.setTextColor(Ui.CAUTION);
            t.setPadding(0, Ui.dp(this, 8), 0, 0);
            foundBox.addView(t);
            return;
        }
        if (autoPick && found.size() == 1) {
            autoPick = false;
            Discovery.Found f = found.get(0);
            serverField.setText(f.url);
            Prefs.setServer(this, f.url);
            WatchService s = WatchService.instance;
            if (s != null) s.useServer(f.url);
            TextView t = note("Connected to " + (f.name.isEmpty() ? f.url : f.name + " at " + f.url.replace("http://", "")));
            t.setPadding(0, Ui.dp(this, 8), 0, 0);
            foundBox.addView(t);
            return;
        }
        autoPick = false;
        for (final Discovery.Found f : found) {
            String label = (f.name.isEmpty() ? "TwinProof" : f.name) + "\n" + f.url.replace("http://", "")
                    + ("simulated".equals(f.mode) ? ", simulated RF" : "live".equals(f.mode) ? ", live RF" : "");
            Button b = Ui.button(this, label, Ui.SHEET, Ui.INK, Ui.INK);
            b.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
            b.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    serverField.setText(f.url);
                    Prefs.setServer(MainActivity.this, f.url);
                    WatchService.start(MainActivity.this);
                    WatchService s = WatchService.instance;
                    if (s != null) s.useServer(f.url);
                    foundBox.removeAllViews();
                }
            });
            LinearLayout.LayoutParams lp = full();
            lp.topMargin = Ui.dp(this, 8);
            foundBox.addView(b, lp);
        }
    }

    private TextView heading(String s) {
        TextView t = Ui.text(this, s, 19, Ui.INK, "serifBold");
        t.setPadding(0, Ui.dp(this, 26), 0, Ui.dp(this, 4));
        return t;
    }

    private TextView note(String s) {
        TextView t = Ui.text(this, s, 14, Ui.INK3, "sans");
        t.setPadding(0, 0, 0, Ui.dp(this, 8));
        return t;
    }

    private CheckBox option(String label, final String key, boolean def) {
        CheckBox cb = new CheckBox(this);
        cb.setText(label);
        cb.setTextColor(Ui.INK);
        cb.setTypeface(Ui.face("sans"));
        cb.setTextSize(15);
        cb.setChecked(Prefs.flag(this, key, def));
        cb.setButtonTintList(android.content.res.ColorStateList.valueOf(Ui.INK));
        cb.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton b, boolean on) {
                Prefs.setFlag(MainActivity.this, key, on);
            }
        });
        return cb;
    }

    private LinearLayout.LayoutParams full() {
        return Ui.lp(Ui.match(), Ui.wrap());
    }

    // ------------------------------------------------------------------------------------ state

    @Override
    public void onState() {
        WatchService s = WatchService.instance;
        if (s == null) {
            connLine.setText("○ Not watching");
            linkLine.setText("Background watching is off. Alarms will not reach this phone.");
            paintStatus("Off", Ui.INK3, Ui.SHEET, "Not watching", "Turn on background watching below.");
            openAlert.setVisibility(View.GONE);
            watchToggle.setText("Start watching");
            return;
        }
        watchToggle.setText("Stop watching");
        if (!serverField.hasFocus() && !serverField.getText().toString().equals(s.server) && s.server.length() > 0) {
            serverField.setText(s.server);
        }
        String c = s.conn;
        connLine.setText("live".equals(c) ? "● Live link" : "offline".equals(c) ? "○ Reconnecting" : "○ Connecting");
        connLine.setTextColor("live".equals(c) ? Color.parseColor("#b9ecd0") : Color.parseColor("#f3d99f"));
        StringBuilder l = new StringBuilder(s.server.replace("http://", ""));
        if ("live".equals(c)) {
            if (s.linkMs >= 0) l.append(", round trip ").append(s.linkMs).append(" ms");
            if (s.serverMode.length() > 0) l.append(", ").append("simulated".equals(s.serverMode) ? "simulated RF" : "live RF");
        } else if (s.connDetail.length() > 0 && !s.connDetail.equals(s.server)) {
            l.append(", ").append(s.connDetail);
        }
        linkLine.setText(l.toString());

        Alert a = s.current;
        if (!"live".equals(c) && a == null) {
            paintStatus("Offline", Ui.CAUTION, Ui.CAUTION_TINT, "Not connected",
                    "Check that this phone is on the same Wi-Fi as the TwinProof server.");
        } else if (a != null && a.confirmed()) {
            paintStatus("Evil twin", Ui.BAD, Ui.BAD_TINT, a.test ? "Alert test" : "An evil twin is broadcasting " + a.ssid,
                    a.bssid + (a.acked ? ", acknowledged" : ", not acknowledged"));
        } else if (a != null) {
            paintStatus("Suspect", Ui.SUS, Ui.SUS_TINT, a.test ? "Alert test" : "An unverified access point is using " + a.ssid,
                    a.bssid + (a.acked ? ", acknowledged" : ""));
        } else if (Alert.CONFIRMED.equals(s.level) || Alert.SUSPICIOUS.equals(s.level)) {
            paintStatus("Suspect", Ui.SUS, Ui.SUS_TINT, "Open incident on the server", "Open the dashboard for details.");
        } else {
            paintStatus("Verified", Ui.OK, Ui.OK_TINT, "Every access point matches the baseline",
                    s.resolvedText != null ? s.resolvedText : "The alarm rings here as soon as the dashboard detects an evil twin.");
        }
        openAlert.setVisibility(a != null ? View.VISIBLE : View.GONE);
        if (s.lastTestMs >= 0) testLine.setText("Last server test reached this phone " + s.lastTestMs + " ms after it was sent.");
    }

    private String lastStamp = "";

    private void paintStatus(String stamp, int color, int tint, String head, String sub) {
        statusBox.setBackground(Ui.box(this, tint, 0, 0));
        statusBox.setBackground(new android.graphics.drawable.LayerDrawable(new android.graphics.drawable.Drawable[]{
                Ui.box(this, tint, 0, 0), topRule(color)}));
        if (!stamp.equals(lastStamp)) {
            stampHolder.removeAllViews();
            stampView = Ui.stamp(this, stamp, color, Color.TRANSPARENT);
            stampView.setTextSize(18);
            stampHolder.addView(stampView);
            lastStamp = stamp;
        }
        statusHead.setText(head);
        statusSub.setText(sub);
    }

    private android.graphics.drawable.Drawable topRule(int color) {
        android.graphics.drawable.GradientDrawable g = new android.graphics.drawable.GradientDrawable();
        g.setColor(color);
        android.graphics.drawable.InsetDrawable d = new android.graphics.drawable.InsetDrawable(g, 0, 0, 0, 0);
        android.graphics.drawable.LayerDrawable ld = new android.graphics.drawable.LayerDrawable(new android.graphics.drawable.Drawable[]{d});
        ld.setLayerHeight(0, Ui.dp(this, 6));
        ld.setLayerGravity(0, Gravity.TOP);
        return ld;
    }

    // ------------------------------------------------------------------------------------ checklist

    private void renderChecks() {
        checks.removeAllViews();
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);

        boolean notif = nm.areNotificationsEnabled();
        checks.addView(check("Notifications allowed", notif, "Needed for the alarm and the full-screen alert.",
                new Runnable() {
                    @Override
                    public void run() {
                        if (Build.VERSION.SDK_INT >= 33) requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1);
                        else openAppNotificationSettings();
                    }
                }));

        if (Build.VERSION.SDK_INT >= 34) {
            boolean fsi = nm.canUseFullScreenIntent();
            checks.addView(check("Full-screen alerts", fsi, "Lets the red screen take over a locked or sleeping phone.",
                    new Runnable() {
                        @Override
                        public void run() {
                            open(new Intent(Settings.ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT, Uri.parse("package:" + getPackageName())));
                        }
                    }));
        }

        boolean overlay = Settings.canDrawOverlays(this);
        checks.addView(check("Display over other apps", overlay, "Shows the red screen at once even while the phone is unlocked and in use.",
                new Runnable() {
                    @Override
                    public void run() {
                        open(new Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:" + getPackageName())));
                    }
                }));

        boolean battery = pm.isIgnoringBatteryOptimizations(getPackageName());
        checks.addView(check("No battery restrictions", battery, "Keeps the link to the server open with the screen off.",
                new Runnable() {
                    @Override
                    public void run() {
                        Intent i = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:" + getPackageName()));
                        open(i);
                    }
                }));

        boolean dnd = nm.isNotificationPolicyAccessGranted();
        checks.addView(check("Ring through Do Not Disturb (optional)", dnd, "The siren uses the alarm volume; this also lets the alert notification through.",
                new Runnable() {
                    @Override
                    public void run() {
                        open(new Intent(Settings.ACTION_NOTIFICATION_POLICY_ACCESS_SETTINGS));
                    }
                }));
    }

    private void openAppNotificationSettings() {
        open(new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName()));
    }

    private void open(Intent i) {
        try {
            startActivity(i);
        } catch (Exception e) {
            startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + getPackageName())));
        }
    }

    private LinearLayout check(String label, boolean ok, String why, final Runnable fix) {
        LinearLayout r = Ui.row(this);
        r.setBackground(Ui.box(this, Ui.SHEET, 1, Ui.RULE));
        int p = Ui.dp(this, 12);
        r.setPadding(p, p, p, p);
        TextView lamp = Ui.text(this, ok ? "●" : "○", 16, ok ? Ui.OK : Ui.CAUTION, "bold");
        lamp.setPadding(0, 0, Ui.dp(this, 10), 0);
        r.addView(lamp);
        LinearLayout txt = Ui.column(this);
        txt.addView(Ui.text(this, label, 15, Ui.INK, "semi"));
        txt.addView(Ui.text(this, why, 13, Ui.INK3, "sans"));
        r.addView(txt, Ui.lpWeight(1));
        if (!ok) {
            Button b = Ui.button(this, "Allow", Ui.INK, Color.WHITE, Ui.INK);
            b.setMinHeight(Ui.dp(this, 40));
            b.setMinimumWidth(Ui.dp(this, 80));
            b.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    fix.run();
                }
            });
            r.addView(b);
        } else {
            r.addView(Ui.text(this, "Done", 14, Ui.OK, "semi"));
        }
        LinearLayout.LayoutParams lp = full();
        lp.bottomMargin = Ui.dp(this, 6);
        r.setLayoutParams(lp);
        return r;
    }
}
