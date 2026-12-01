package lab.twinproof.alarm;

import android.content.Context;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraManager;
import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioManager;
import android.media.AudioTrack;
import android.os.Build;
import android.os.VibrationEffect;
import android.os.Vibrator;

/**
 * Sound, vibration and torch for an alarm.
 *
 * The siren is synthesised (no audio files), played on the ALARM stream so it is heard with the
 * ringer on silent, and the alarm volume is raised to maximum for the duration and restored after.
 */
final class Siren {
    private static final int RATE = 22050;

    private final Context ctx;
    private final AudioManager audio;
    private final Vibrator vib;
    private AudioTrack track;
    private Thread torch;
    private volatile boolean torchOn;
    private int savedVolume = -1;
    private String level = "";          // "", "suspect", "confirmed"

    Siren(Context c) {
        ctx = c.getApplicationContext();
        audio = (AudioManager) ctx.getSystemService(Context.AUDIO_SERVICE);
        vib = (Vibrator) ctx.getSystemService(Context.VIBRATOR_SERVICE);
    }

    String level() {
        return level;
    }

    /** Confirmed evil twin: siren until stopped, long vibration pattern, torch strobe. */
    synchronized void confirmed(boolean useTorch) {
        if (level.equals("confirmed")) return;
        stopLocked();
        level = "confirmed";
        maxVolume();
        playLoop(buildWail());
        vibrate(new long[]{0, 900, 250, 900, 250, 350, 150, 350, 500}, 0);
        if (useTorch) startTorch();
    }

    /** Suspicious AP: two short tones and two buzzes, once. */
    synchronized void suspect() {
        if (level.equals("confirmed")) return;   // never downgrade a running red alarm
        stopLocked();
        level = "suspect";
        maxVolume();
        playOnce(buildChirp());
        vibrate(new long[]{0, 400, 200, 400}, -1);
    }

    synchronized void stop() {
        stopLocked();
    }

    private void stopLocked() {
        level = "";
        if (track != null) {
            try {
                track.pause();
                track.flush();
                track.release();
            } catch (Exception ignored) {
                // already released
            }
            track = null;
        }
        if (vib != null) vib.cancel();
        stopTorch();
        if (savedVolume >= 0 && audio != null) {
            try {
                audio.setStreamVolume(AudioManager.STREAM_ALARM, savedVolume, 0);
            } catch (Exception ignored) {
                // Do Not Disturb policy can refuse volume changes
            }
            savedVolume = -1;
        }
    }

    private void maxVolume() {
        if (audio == null) return;
        try {
            if (savedVolume < 0) savedVolume = audio.getStreamVolume(AudioManager.STREAM_ALARM);
            audio.setStreamVolume(AudioManager.STREAM_ALARM, audio.getStreamMaxVolume(AudioManager.STREAM_ALARM), 0);
        } catch (Exception ignored) {
            // keep the user's volume
        }
    }

    private AudioAttributes alarmAttrs() {
        return new AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_ALARM)
                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                .build();
    }

    private AudioTrack newTrack(short[] pcm) {
        AudioTrack t = new AudioTrack.Builder()
                .setAudioAttributes(alarmAttrs())
                .setAudioFormat(new AudioFormat.Builder()
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setSampleRate(RATE)
                        .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                        .build())
                .setBufferSizeInBytes(pcm.length * 2)
                .setTransferMode(AudioTrack.MODE_STATIC)
                .build();
        t.write(pcm, 0, pcm.length);
        return t;
    }

    private void playLoop(short[] pcm) {
        try {
            track = newTrack(pcm);
            track.setLoopPoints(0, pcm.length, -1);
            track.play();
        } catch (Exception e) {
            track = null;
        }
    }

    private void playOnce(short[] pcm) {
        try {
            track = newTrack(pcm);
            track.play();
        } catch (Exception e) {
            track = null;
        }
    }

    /** 1.6 s rising-falling wail between 650 and 1450 Hz, square-ish so it carries. */
    private static short[] buildWail() {
        int n = (int) (RATE * 1.6);
        short[] out = new short[n];
        double phase = 0;
        for (int i = 0; i < n; i++) {
            double x = (double) i / n;                      // 0..1
            double f = 650 + 800 * (x < 0.5 ? x * 2 : (1 - x) * 2);
            phase += 2 * Math.PI * f / RATE;
            double s = Math.sin(phase);
            double v = 0.62 * Math.signum(s) * Math.min(1, Math.abs(s) * 3);   // soft-clipped square
            out[i] = (short) (v * 32767 * 0.9);
        }
        return out;
    }

    /** Two 0.18 s tones, 880 then 660 Hz, for a suspicious AP. */
    private static short[] buildChirp() {
        int tone = (int) (RATE * 0.18), gap = (int) (RATE * 0.08);
        short[] out = new short[tone * 2 + gap];
        double[] freqs = {880, 660};
        int idx = 0;
        for (int k = 0; k < 2; k++) {
            for (int i = 0; i < tone; i++) {
                double env = Math.min(1, Math.min(i, tone - i) / (RATE * 0.01));
                out[idx++] = (short) (Math.sin(2 * Math.PI * freqs[k] * i / RATE) * env * 32767 * 0.8);
            }
            if (k == 0) idx += gap;
        }
        return out;
    }

    private void vibrate(long[] pattern, int repeat) {
        if (vib == null || !vib.hasVibrator()) return;
        try {
            vib.vibrate(VibrationEffect.createWaveform(pattern, repeat), alarmAttrs());
        } catch (Exception ignored) {
            // vibration not permitted
        }
    }

    private void startTorch() {
        final CameraManager cm = (CameraManager) ctx.getSystemService(Context.CAMERA_SERVICE);
        if (cm == null) return;
        String id = null;
        try {
            for (String c : cm.getCameraIdList()) {
                Boolean f = cm.getCameraCharacteristics(c).get(CameraCharacteristics.FLASH_INFO_AVAILABLE);
                if (f != null && f) {
                    id = c;
                    break;
                }
            }
        } catch (Exception e) {
            return;
        }
        if (id == null) return;
        final String cam = id;
        torchOn = true;
        torch = new Thread(new Runnable() {
            @Override
            public void run() {
                boolean lit = false;
                while (torchOn) {
                    try {
                        lit = !lit;
                        cm.setTorchMode(cam, lit);
                        Thread.sleep(lit ? 90 : 160);
                    } catch (InterruptedException e) {
                        break;
                    } catch (Exception e) {
                        break;                     // camera in use by another app
                    }
                }
                try {
                    cm.setTorchMode(cam, false);
                } catch (Exception ignored) {
                    // nothing to switch off
                }
            }
        }, "torch");
        torch.start();
    }

    private void stopTorch() {
        torchOn = false;
        if (torch != null) {
            torch.interrupt();
            torch = null;
        }
    }

    static boolean hasTorchApi() {
        return Build.VERSION.SDK_INT >= 23;
    }
}
