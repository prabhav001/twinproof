import { alarm } from "./alarm";
import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { api, ApiError, followJob, type APRow, type Job, type JobEvent, type Sensor, type Status, type TPEvent } from "./api";

/** One live connection to the backend's event stream, shared by every page (dashboard and phone). */
interface TPState {
  status: Status | null;
  aps: APRow[];
  sensors: Sensor[];
  config: any;
  events: TPEvent[];
  conn: "connecting" | "live" | "reconnecting" | "down";
  lastEventAt: number;
  backendDown: boolean;
  refresh: () => void;
  onEvent: (fn: (e: TPEvent) => void) => () => void;
  job: Job | null;
  jobEvents: JobEvent[];
  jobError: { code: string; message: string; hint?: string } | null;
  clearJobError: () => void;
  runJob: (start: () => Promise<Job>) => Promise<Job | null>;
}

const Ctx = createContext<TPState | null>(null);
export const useTP = () => {
  const c = useContext(Ctx);
  if (!c) throw new Error("TPProvider missing");
  return c;
};

export function TPProvider({ children }: { children: React.ReactNode }) {
  const [status, setStatus] = useState<Status | null>(null);
  const [aps, setAps] = useState<APRow[]>([]);
  const [sensors, setSensors] = useState<Sensor[]>([]);
  const [config, setConfig] = useState<any>(null);
  const [events, setEvents] = useState<TPEvent[]>([]);
  const [conn, setConn] = useState<TPState["conn"]>("connecting");
  const [lastEventAt, setLastEventAt] = useState(0);
  const [backendDown, setBackendDown] = useState(false);
  const [job, setJob] = useState<Job | null>(null);
  const [jobEvents, setJobEvents] = useState<JobEvent[]>([]);
  const [jobError, setJobError] = useState<TPState["jobError"]>(null);
  const listeners = useRef(new Set<(e: TPEvent) => void>());
  const pending = useRef<number | null>(null);
  const stopJob = useRef<() => void>();

  const refresh = useCallback(async () => {
    try {
      const [s, a, se] = await Promise.all([api.status(), api.aps(), api.sensors()]);
      setStatus(s); setAps(a); setSensors(se); setBackendDown(false);
    } catch (e) {
      if (e instanceof ApiError && e.code === "backend_unavailable") setBackendDown(true);
    }
  }, []);
  const soon = useCallback(() => {
    if (pending.current) return;
    pending.current = window.setTimeout(() => { pending.current = null; refresh(); }, 250);
  }, [refresh]);

  // initial load + periodic refresh (RSSI and ages change without events)
  useEffect(() => {
    refresh();
    api.config().then(setConfig).catch(() => {});
    api.events(300).then((ev) => setEvents(ev)).catch(() => {});
    const id = setInterval(refresh, 2000);
    return () => clearInterval(id);
  }, [refresh]);

  // the event stream (EventSource resends Last-Event-ID on reconnect, so nothing is missed)
  useEffect(() => {
    let es: EventSource | null = null;
    let closed = false;
    let retry: number | undefined;
    let lastSeq = -1;
    const open = () => {
      es = new EventSource(lastSeq >= 0 ? `/api/stream?since=${lastSeq}` : "/api/stream");
      es.onopen = () => setConn("live");
      es.onmessage = (m) => {
        const ev = JSON.parse(m.data) as TPEvent;
        if (ev.seq <= lastSeq) return;
        lastSeq = ev.seq;
        setLastEventAt(Date.now());
        setEvents((prev) => (prev.length > 600 ? [...prev.slice(-500), ev] : [...prev, ev]));
        listeners.current.forEach((fn) => { try { fn(ev); } catch { /* listener error */ } });
        soon();
      };
      es.onerror = () => {
        if (closed) return;
        setConn("reconnecting");
        es?.close();
        retry = window.setTimeout(open, 2000);
      };
    };
    api.status().then((s) => { lastSeq = s.seq; open(); }).catch(() => { open(); });
    return () => { closed = true; es?.close(); if (retry) clearTimeout(retry); };
  }, [soon]);

  useEffect(() => { if (backendDown) setConn("down"); }, [backendDown]);

  const onEvent = useCallback((fn: (e: TPEvent) => void) => {
    listeners.current.add(fn);
    return () => { listeners.current.delete(fn); };
  }, []);

  const runJob = useCallback(async (start: () => Promise<Job>) => {
    setJobError(null);
    let j: Job;
    try { j = await start(); } catch (e) {
      const err = e as ApiError;
      setJobError({ code: err.code, message: err.message, hint: err.hint });
      return null;
    }
    stopJob.current?.();
    setJob(j); setJobEvents([]);
    return await new Promise<Job>((resolve) => {
      stopJob.current = followJob(j.id, (ev) => setJobEvents((p) => [...p, ev]), (done) => {
        setJob(done);
        if (done.status === "error" && done.error) setJobError(done.error);
        refresh();
        resolve(done);
      });
    });
  }, [refresh]);

  return (
    <Ctx.Provider value={{ status, aps, sensors, config, events, conn, lastEventAt, backendDown, refresh, onEvent, job, jobEvents,
      jobError, clearJobError: () => setJobError(null), runJob }}>
      {children}
    </Ctx.Provider>
  );
}

export function useHashRoute(): [string, string[]] {
  const parse = () => (window.location.hash.replace(/^#\/?/, "") || "overview").split("/");
  const [parts, setParts] = useState<string[]>(parse);
  useEffect(() => {
    const on = () => { setParts(parse()); window.scrollTo({ top: 0 }); };
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return [parts[0], parts.slice(1)];
}

/** Speak alarms through the browser, with a short siren first (the laptop is the display and the speaker).
 *  Browsers allow sound only after the page has been clicked once since it loaded, so this returns whether
 *  audio is unlocked; the header button says so when it is not. */
export function useBrowserVoice(enabled: boolean): boolean {
  const { onEvent } = useTP();
  const [armed, setArmed] = useState(alarm.armed);
  useEffect(() => {
    if (!enabled) return;
    if (alarm.armed) { setArmed(true); return; }
    const unlock = () => {
      alarm.arm().then((ok) => setArmed(ok));
      try { window.speechSynthesis?.cancel(); window.speechSynthesis?.speak(new SpeechSynthesisUtterance(" ")); } catch { /* no speech */ }
    };
    document.addEventListener("pointerdown", unlock, { once: true });
    document.addEventListener("keydown", unlock, { once: true });
    return () => { document.removeEventListener("pointerdown", unlock); document.removeEventListener("keydown", unlock); };
  }, [enabled]);
  useEffect(() => {
    if (!enabled) return;
    const say = (s: string, delay: number) => window.setTimeout(() => {
      if (!("speechSynthesis" in window)) return;
      const u = new SpeechSynthesisUtterance(s); u.rate = 1.0; window.speechSynthesis.speak(u);
    }, delay);
    return onEvent((e) => {
      const ssid = (e.ssid ?? "").replace(/[-_]+/g, " ");
      if (e.event_type === "alarm") {
        const conf = e.verdict === "CONFIRMED_EVIL_TWIN";
        const why = e.data?.reason_short ?? "";
        if (alarm.armed) alarm.start(conf ? "CONFIRMED_EVIL_TWIN" : "SUSPICIOUS", conf ? 4 : 2);
        say((e.mode === "simulated" ? "Simulated. " : "") + (conf
          ? `Alert. Confirmed evil twin on network ${ssid}. ${why}` : `Warning. Suspicious access point on network ${ssid}. ${why}`),
          alarm.armed ? (conf ? 2100 : 1100) : 0);
      } else if (e.event_type === "incident_acknowledged") {
        alarm.stop();
        say("Alert acknowledged.", 0);
      } else if (e.event_type === "incident_resolved") {
        alarm.stop();
        say(`Incident resolved on network ${ssid}.`, 0);
      } else if (e.event_type === "alert_test") {
        if (alarm.armed) alarm.start(e.verdict === "CONFIRMED_EVIL_TWIN" ? "CONFIRMED_EVIL_TWIN" : "SUSPICIOUS", 2);
        say("TwinProof alert test.", alarm.armed ? 1500 : 0);
      }
    });
  }, [enabled, onEvent]);
  return armed;
}
