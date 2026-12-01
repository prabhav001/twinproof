package lab.twinproof.alarm;

import android.animation.ObjectAnimator;
import android.animation.ValueAnimator;
import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.List;

/** Full-screen alarm: red for a confirmed evil twin, blue for a suspicious access point. Shows over the lock screen. */
public class AlertActivity extends Activity implements WatchService.Listener {
    private final Handler main = new Handler(Looper.getMainLooper());
    private LinearLayout root;
    private ObjectAnimator pulse;
    private String shownKey = "";
    private boolean lastWasTest;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Ui.loadFonts(this);
        if (Build.VERSION.SDK_INT >= 27) {
            setShowWhenLocked(true);
            setTurnScreenOn(true);
        }
        Window w = getWindow();
        w.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON
                | WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED
                | WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON);
        w.setStatusBarColor(Ui.BAD_DARK);
        w.setNavigationBarColor(Ui.BAD_DARK);
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        root = Ui.column(this);
        root.setGravity(Gravity.CENTER_HORIZONTAL);
        int p = Ui.dp(this, 20);
        root.setPadding(p, Ui.dp(this, 28), p, Ui.dp(this, 24));
        sv.addView(root, new ScrollView.LayoutParams(Ui.match(), Ui.match()));
        setContentView(sv);
    }

    @Override
    protected void onResume() {
        super.onResume();
        WatchService.listeners.add(this);
        shownKey = "";
        onState();
        immersive();
    }

    @Override
    protected void onPause() {
        WatchService.listeners.remove(this);
        super.onPause();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        shownKey = "";
        onState();
    }

    private void immersive() {
        getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_FULLSCREEN
                | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION | View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                | View.SYSTEM_UI_FLAG_LAYOUT_STABLE);
    }

    @Override
    public void onState() {
        WatchService s = WatchService.instance;
        Alert a = s != null ? s.current : null;
        if (a == null) {
            if (lastWasTest || s == null || s.resolvedText == null) {
                finish();                       // a test ended, or nothing to show
                return;
            }
            showResolved(s.resolvedText);
            return;
        }
        lastWasTest = a.test;
        String key = a.alarmId + a.acked + a.verification + (s.sounding() ? "1" : "0");
        if (key.equals(shownKey)) return;
        shownKey = key;
        render(s, a);
    }

    private void render(final WatchService s, Alert a) {
        root.removeAllViews();
        boolean conf = a.confirmed();
        int bg = conf ? Ui.BAD : Ui.SUS;
        int bgDark = conf ? Ui.BAD_DARK : Color.parseColor("#1a3590");
        getWindow().setStatusBarColor(bgDark);
        getWindow().setNavigationBarColor(bgDark);
        if (pulse != null) pulse.cancel();
        if (!a.acked && s.sounding()) {
            pulse = ObjectAnimator.ofArgb(root, "backgroundColor", bg, bgDark);
            pulse.setDuration(conf ? 450 : 700);
            pulse.setRepeatMode(ValueAnimator.REVERSE);
            pulse.setRepeatCount(ValueAnimator.INFINITE);
            pulse.start();
        } else {
            root.setBackgroundColor(a.acked ? bgDark : bg);
        }

        if ("simulated".equals(a.mode) || a.test) {
            TextView tag = Ui.text(this, a.test ? "Alert test" : "Simulated RF environment", 13, Color.WHITE, "semi");
            tag.setBackground(dashed());
            tag.setPadding(Ui.dp(this, 8), Ui.dp(this, 3), Ui.dp(this, 8), Ui.dp(this, 3));
            root.addView(tag, wrapCenter());
            root.addView(Ui.gap(this, 18));
        }

        TextView stamp = Ui.stamp(this, conf ? "Evil twin" : "Suspect", Color.WHITE, Color.TRANSPARENT);
        stamp.setTextSize(30);
        root.addView(stamp, wrapCenter());
        root.addView(Ui.gap(this, 22));

        TextView head = Ui.text(this, conf ? "Confirmed evil twin" : "Suspicious access point", 34, Color.WHITE, "serifBold");
        head.setGravity(Gravity.CENTER);
        root.addView(head, full());
        TextView ssid = Ui.text(this, a.ssid, 26, Color.WHITE, "serif");
        ssid.setGravity(Gravity.CENTER);
        root.addView(ssid, full());
        TextView bssid = Ui.text(this, a.bssid, 17, Color.WHITE, "mono");
        bssid.setGravity(Gravity.CENTER);
        root.addView(bssid, full());
        root.addView(Ui.gap(this, 16));

        LinearLayout facts = Ui.row(this);
        facts.addView(fact("Channel", a.channel > 0 ? String.valueOf(a.channel) : "-"), Ui.lpWeight(1));
        facts.addView(fact("Signal", a.rssiText()), Ui.lpWeight(1));
        facts.addView(fact("Detected", a.timeText()), Ui.lpWeight(1));
        root.addView(facts, full());
        root.addView(Ui.gap(this, 14));

        LinearLayout why = Ui.column(this);
        why.setBackgroundColor(0x33000000);
        int wp = Ui.dp(this, 14);
        why.setPadding(wp, wp, wp, wp);
        why.addView(Ui.text(this, conf ? "Evidence for confirmation" : "Why it is suspicious", 14, 0xddffffff, "semi"));
        List<String> reasons = a.reasons(4);
        if (reasons.isEmpty() && !a.evidence.isEmpty()) reasons.add(a.evidence.get(0)[1]);
        for (String r : reasons) {
            TextView t = Ui.text(this, "• " + r, 17, Color.WHITE, "semi");
            t.setPadding(0, Ui.dp(this, 5), 0, 0);
            why.addView(t);
        }
        String canary = a.canaryText();
        if (!a.test && canary.length() > 0) {
            TextView t = Ui.text(this, canary, 14, 0xeeffffff, "sans");
            t.setPadding(0, Ui.dp(this, 8), 0, 0);
            why.addView(t);
        }
        if (a.sensorNames().length() > 0) {
            TextView t = Ui.text(this, "Seen by " + a.sensorNames(), 14, 0xccffffff, "sans");
            t.setPadding(0, Ui.dp(this, 4), 0, 0);
            why.addView(t);
        }
        root.addView(why, full());
        root.addView(Ui.gap(this, 20));

        if (!a.acked) {
            Button ack = Ui.button(this, a.test ? "Close test" : "Acknowledge", Color.WHITE, Ui.INK, Color.WHITE);
            ack.setTextSize(22);
            ack.setTypeface(Ui.face("serifBold"));
            ack.setMinHeight(Ui.dp(this, 72));
            ack.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    s.acknowledge();
                }
            });
            root.addView(ack, full());
            if (s.sounding() && !a.test) {
                root.addView(Ui.gap(this, 10));
                Button sil = Ui.button(this, "Silence this phone", Color.TRANSPARENT, Color.WHITE, Color.WHITE);
                sil.setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        s.silence();
                    }
                });
                root.addView(sil, full());
            }
            TextView hint = Ui.text(this, a.test ? "" : "Acknowledge silences the board, the dashboard and every phone.",
                    13, 0xccffffff, "sans");
            hint.setGravity(Gravity.CENTER);
            hint.setPadding(0, Ui.dp(this, 10), 0, 0);
            root.addView(hint, full());
        } else {
            String via = a.ackVia.length() > 0 ? " on the " + a.ackVia : "";
            TextView done = Ui.text(this, "Acknowledged" + via + ". The alarm is silenced everywhere.", 17, Color.WHITE, "semi");
            done.setGravity(Gravity.CENTER);
            done.setBackground(Ui.box(this, Color.TRANSPARENT, 2, Color.WHITE));
            int dpp = Ui.dp(this, 14);
            done.setPadding(dpp, dpp, dpp, dpp);
            root.addView(done, full());
            root.addView(Ui.gap(this, 10));
            Button close = Ui.button(this, "Close", Color.TRANSPARENT, Color.WHITE, Color.WHITE);
            close.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    finish();
                }
            });
            root.addView(close, full());
        }
    }

    private void showResolved(String text) {
        if ("resolved".equals(shownKey)) return;
        shownKey = "resolved";
        if (pulse != null) pulse.cancel();
        root.removeAllViews();
        root.setBackgroundColor(Ui.OK);
        getWindow().setStatusBarColor(Ui.OK);
        getWindow().setNavigationBarColor(Ui.OK);
        root.addView(Ui.gap(this, 80));
        TextView st = Ui.stamp(this, "Verified", Color.WHITE, Color.TRANSPARENT);
        root.addView(st, wrapCenter());
        root.addView(Ui.gap(this, 24));
        TextView h = Ui.text(this, "Back to normal", 32, Color.WHITE, "serifBold");
        h.setGravity(Gravity.CENTER);
        root.addView(h, full());
        TextView t = Ui.text(this, text, 17, Color.WHITE, "sans");
        t.setGravity(Gravity.CENTER);
        root.addView(t, full());
        main.postDelayed(new Runnable() {
            @Override
            public void run() {
                WatchService s = WatchService.instance;
                if (s == null || s.current == null) finish();
            }
        }, 3500);
    }

    private LinearLayout fact(String label, String value) {
        LinearLayout c = Ui.column(this);
        c.setGravity(Gravity.CENTER);
        c.setBackground(Ui.box(this, Color.TRANSPARENT, 1.5f, 0x88ffffff));
        int p = Ui.dp(this, 10);
        c.setPadding(p, p, p, p);
        c.addView(Ui.text(this, label, 13, 0xddffffff, "sans"));
        c.addView(Ui.text(this, value, 19, Color.WHITE, "bold"));
        return c;
    }

    private android.graphics.drawable.GradientDrawable dashed() {
        android.graphics.drawable.GradientDrawable g = Ui.box(this, Color.TRANSPARENT, 0, 0);
        g.setStroke(Ui.dp(this, 1.5f), Color.WHITE, Ui.dp(this, 5), Ui.dp(this, 3));
        return g;
    }

    private LinearLayout.LayoutParams full() {
        return Ui.lp(Ui.match(), Ui.wrap());
    }

    private LinearLayout.LayoutParams wrapCenter() {
        LinearLayout.LayoutParams l = Ui.lp(Ui.wrap(), Ui.wrap());
        l.gravity = Gravity.CENTER_HORIZONTAL;
        return l;
    }

    @Override
    public void onBackPressed() {
        WatchService s = WatchService.instance;
        if (s != null && s.current != null && !s.current.acked && s.sounding()) {
            Toast.makeText(this, "Acknowledge or silence the alarm first", Toast.LENGTH_SHORT).show();
            return;
        }
        super.onBackPressed();
    }

    @Override
    public boolean onKeyDown(int keyCode, KeyEvent event) {
        // volume buttons silence this phone, like a phone alarm clock
        if (keyCode == KeyEvent.KEYCODE_VOLUME_DOWN || keyCode == KeyEvent.KEYCODE_VOLUME_UP) {
            WatchService s = WatchService.instance;
            if (s != null && s.sounding() && s.current != null && !s.current.test) {
                s.silence();
                return true;
            }
        }
        return super.onKeyDown(keyCode, event);
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus) immersive();
    }
}
