// Phone alarm: synthesised with Web Audio (no audio files), plus vibration and system notifications.
// Browsers only allow sound after a user gesture, so the app asks the user to "Arm alerts" once per load.

type Kind = "SUSPICIOUS" | "CONFIRMED_EVIL_TWIN";

class Alarm {
  ctx: AudioContext | null = null;
  timer: number | null = null;
  vtimer: number | null = null;
  kind: Kind | null = null;
  until = 0;

  get armed() { return !!this.ctx && this.ctx.state === "running"; }

  async arm(): Promise<boolean> {
    try {
      const AC = window.AudioContext || (window as any).webkitAudioContext;
      if (!this.ctx) this.ctx = new AC();
      await this.ctx!.resume();
      // a silent blip completes the unlock on iOS/Android
      const o = this.ctx!.createOscillator(); const g = this.ctx!.createGain(); g.gain.value = 0.0001;
      o.connect(g).connect(this.ctx!.destination); o.start(); o.stop(this.ctx!.currentTime + 0.05);
      return this.armed;
    } catch { return false; }
  }

  private tone(freq: number, start: number, dur: number, type: OscillatorType = "sine", vol = 0.35, sweepTo?: number) {
    const c = this.ctx!;
    const o = c.createOscillator();
    const g = c.createGain();
    o.type = type;
    o.frequency.setValueAtTime(freq, start);
    if (sweepTo) o.frequency.linearRampToValueAtTime(sweepTo, start + dur);
    g.gain.setValueAtTime(0, start);
    g.gain.linearRampToValueAtTime(vol, start + 0.02);
    g.gain.setValueAtTime(vol, start + dur - 0.03);
    g.gain.linearRampToValueAtTime(0, start + dur);
    o.connect(g).connect(c.destination);
    o.start(start); o.stop(start + dur + 0.02);
  }

  private burst() {
    if (!this.ctx || !this.kind) return;
    const t = this.ctx.currentTime + 0.02;
    if (this.kind === "SUSPICIOUS") {
      this.tone(988, t, 0.16); this.tone(740, t + 0.2, 0.22);
      this.tone(988, t + 0.55, 0.16); this.tone(740, t + 0.75, 0.22);
    } else {
      for (let k = 0; k < 4; k++) this.tone(650, t + k * 0.5, 0.45, "sawtooth", 0.22, 1350);
    }
  }

  start(kind: Kind, maxSeconds = kind === "SUSPICIOUS" ? 20 : 180) {
    this.stop();
    this.kind = kind;
    this.until = Date.now() + maxSeconds * 1000;
    const period = kind === "SUSPICIOUS" ? 2600 : 2000;
    const tick = () => {
      if (Date.now() > this.until) { this.stop(); return; }
      this.burst();
    };
    tick();
    this.timer = window.setInterval(tick, period);
    const vib = kind === "SUSPICIOUS" ? [300, 150, 300] : [700, 200, 700, 200, 700];
    if ("vibrate" in navigator) {
      navigator.vibrate(vib);
      if (kind === "CONFIRMED_EVIL_TWIN") this.vtimer = window.setInterval(() => navigator.vibrate(vib), 2600);
    }
  }

  stop() {
    if (this.timer) clearInterval(this.timer);
    if (this.vtimer) clearInterval(this.vtimer);
    this.timer = this.vtimer = null;
    this.kind = null;
    if ("vibrate" in navigator) navigator.vibrate(0);
  }
}

export const alarm = new Alarm();

export async function notify(title: string, body: string, tag: string, critical: boolean) {
  try {
    if (!("Notification" in window) || Notification.permission !== "granted") return;
    const reg = await navigator.serviceWorker?.getRegistration();
    const opts: any = { body, tag, renotify: true, requireInteraction: critical, vibrate: critical ? [700, 200, 700, 200, 700] : [300, 150, 300],
      icon: "/icon-192.png", badge: "/icon-192.png", data: { url: location.origin + "/#/m" } };
    if (reg) await reg.showNotification(title, opts);
    else new Notification(title, opts);
  } catch { /* notifications unavailable */ }
}

let wakeLock: any = null;
export async function keepAwake(on: boolean) {
  try {
    if (on && "wakeLock" in navigator) wakeLock = await (navigator as any).wakeLock.request("screen");
    else if (!on && wakeLock) { await wakeLock.release(); wakeLock = null; }
  } catch { /* needs a secure context */ }
}
