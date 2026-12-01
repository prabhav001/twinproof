package lab.twinproof.alarm;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Start watching again after a reboot or an app update, if it was on before. */
public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (!Prefs.flag(context, Prefs.WATCHING, false)) return;
        try {
            WatchService.start(context);
        } catch (Exception ignored) {
            // Android refused a background start; opening the app starts it
        }
    }
}
