package lab.twinproof.alarm;

import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/** The dashboard's design tokens and a few view builders (the app has no XML layouts). */
final class Ui {
    static final int PAPER = Color.parseColor("#e8ede8");
    static final int SHEET = Color.parseColor("#f6f8f5");
    static final int RULE = Color.parseColor("#c5cec7");
    static final int INK = Color.parseColor("#1f2847");
    static final int INK2 = Color.parseColor("#3c4562");
    static final int INK3 = Color.parseColor("#636d86");
    static final int OK = Color.parseColor("#2f6a4e");
    static final int OK_TINT = Color.parseColor("#d9e7de");
    static final int SUS = Color.parseColor("#2346b5");
    static final int SUS_TINT = Color.parseColor("#dbe2f4");
    static final int BAD = Color.parseColor("#b0142c");
    static final int BAD_DARK = Color.parseColor("#8a0f22");
    static final int BAD_TINT = Color.parseColor("#f2d9dc");
    static final int CAUTION = Color.parseColor("#96620c");
    static final int CAUTION_TINT = Color.parseColor("#f0e4c8");
    static final int LIVE = Color.parseColor("#1d6670");

    private static Typeface serif, serifBold, sans, sansBold, sansSemi;

    private Ui() {}

    static void loadFonts(Context c) {
        if (serif != null) return;
        try {
            serif = Typeface.createFromAsset(c.getAssets(), "fonts/Bitter-SemiBold.ttf");
            serifBold = Typeface.createFromAsset(c.getAssets(), "fonts/Bitter-ExtraBold.ttf");
            sans = Typeface.createFromAsset(c.getAssets(), "fonts/FiraSans-Regular.ttf");
            sansSemi = Typeface.createFromAsset(c.getAssets(), "fonts/FiraSans-SemiBold.ttf");
            sansBold = Typeface.createFromAsset(c.getAssets(), "fonts/FiraSans-Bold.ttf");
        } catch (Exception e) {
            serif = Typeface.create(Typeface.SERIF, Typeface.BOLD);
            serifBold = serif;
            sans = Typeface.SANS_SERIF;
            sansSemi = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD);
            sansBold = sansSemi;
        }
    }

    static int dp(Context c, float v) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, c.getResources().getDisplayMetrics()));
    }

    static TextView text(Context c, String s, float sp, int color, String face) {
        TextView t = new TextView(c);
        t.setText(s);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        t.setTextColor(color);
        t.setTypeface(face(face));
        t.setLineSpacing(0, 1.15f);
        return t;
    }

    static Typeface face(String f) {
        if ("serif".equals(f)) return serif;
        if ("serifBold".equals(f)) return serifBold;
        if ("semi".equals(f)) return sansSemi;
        if ("bold".equals(f)) return sansBold;
        if ("mono".equals(f)) return Typeface.MONOSPACE;
        return sans;
    }

    /** Square box: fill, border width (dp), border colour. */
    static GradientDrawable box(Context c, int fill, float strokeDp, int stroke) {
        GradientDrawable g = new GradientDrawable();
        g.setShape(GradientDrawable.RECTANGLE);
        g.setCornerRadius(0);
        g.setColor(fill);
        if (strokeDp > 0) g.setStroke(dp(c, strokeDp), stroke);
        return g;
    }

    static Button button(Context c, String label, int fill, int textColor, int border) {
        Button b = new Button(c);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        b.setTypeface(face("semi"));
        b.setTextColor(textColor);
        b.setBackground(box(c, fill, 1.5f, border));
        b.setStateListAnimator(null);
        int p = dp(c, 12);
        b.setPadding(p, p, p, p);
        b.setMinHeight(dp(c, 48));
        return b;
    }

    /** The verdict stamp from the dashboard: tilted, double-ruled box with uppercase serif word. */
    static TextView stamp(Context c, String word, int color, int fill) {
        TextView t = text(c, word.toUpperCase(), 22, color, "serifBold");
        t.setLetterSpacing(0.06f);
        t.setGravity(Gravity.CENTER);
        t.setBackground(box(c, fill, 3, color));
        int p = dp(c, 10);
        t.setPadding(dp(c, 18), p, dp(c, 18), p);
        t.setRotation(-5);
        return t;
    }

    static LinearLayout column(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    static LinearLayout row(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.HORIZONTAL);
        l.setGravity(Gravity.CENTER_VERTICAL);
        return l;
    }

    static LinearLayout.LayoutParams lp(int w, int h) {
        return new LinearLayout.LayoutParams(w, h);
    }

    static LinearLayout.LayoutParams lpWeight(float weight) {
        return new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, weight);
    }

    static View gap(Context c, int dpH) {
        View v = new View(c);
        v.setLayoutParams(new LinearLayout.LayoutParams(1, dp(c, dpH)));
        return v;
    }

    static int match() {
        return LinearLayout.LayoutParams.MATCH_PARENT;
    }

    static int wrap() {
        return LinearLayout.LayoutParams.WRAP_CONTENT;
    }
}
