package lab.twinproof.alarm;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** "Acknowledge" and "Silence this phone" buttons on the alarm notification. */
public class ActionReceiver extends BroadcastReceiver {
    static final String ACK = "lab.twinproof.alarm.ACK";
    static final String SILENCE = "lab.twinproof.alarm.SILENCE";

    @Override
    public void onReceive(Context context, Intent intent) {
        WatchService s = WatchService.instance;
        if (s == null || intent == null) return;
        if (ACK.equals(intent.getAction())) s.acknowledge();
        else if (SILENCE.equals(intent.getAction())) s.silence();
    }
}
