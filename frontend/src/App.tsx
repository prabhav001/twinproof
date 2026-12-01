import { alarm } from "./lib/alarm";
import { useEffect, useState } from "react";
import { Lamp, Logo } from "./components/common";
import { TPProvider, useBrowserVoice, useHashRoute, useTP } from "./lib/store";
import Overview from "./pages/Overview";
import Ops from "./pages/Ops";
import Demo from "./pages/Demo";
import APDetailPage from "./pages/APDetail";
import IncidentPage from "./pages/Incident";
import Hardware from "./pages/Hardware";
import Validation from "./pages/Validation";
import History from "./pages/History";
import Tour from "./pages/Tour";
import Mobile from "./pages/Mobile";

const NAV = [
  ["overview", "Overview"],
  ["ops", "Operations"],
  ["demo", "Live demo"],
  ["hardware", "Hardware"],
  ["validation", "Validation"],
  ["history", "Incidents"],
  ["tour", "Walkthrough"],
] as const;

const VOICE_KEY = "tp-browser-voice";

function TopBar({ page }: { page: string }) {
  const { status, backendDown, conn } = useTP();
  const lvl = status?.level;
  const [voice, setVoice] = useState(() => { try { return localStorage.getItem(VOICE_KEY) === "1"; } catch { return false; } });
  const voiceArmed = useBrowserVoice(voice);
  useEffect(() => { try { localStorage.setItem(VOICE_KEY, voice ? "1" : "0"); } catch { /* storage unavailable */ } }, [voice]);
  return (
    <header className={`topbar lvl-${lvl ?? "NONE"}`}>
      <div className="topbar-inner">
        <a className="brand" href="#/overview" aria-label="TwinProof home">
          <Logo />
          <span>
            <div className="brand-name">TwinProof</div>
            <div className="brand-sub">EVIL-TWIN DETECTION, ARDUINO UNO Q</div>
          </span>
        </a>
        <nav className="nav" aria-label="Main">
          {NAV.map(([id, label]) => (
            <a key={id} href={`#/${id}`} className={page === id ? "active" : ""}>{label}</a>
          ))}
        </nav>
        <div className="topbar-right">
          {backendDown ? (
            <span className="chip adv"><span className="chip-label">UNO Q offline</span></span>
          ) : (
            <>
              <span className={`chip ${status?.mode === "simulated" ? "replay" : "live"}`} title="Data source">
                {status?.mode === "simulated" ? "Simulated RF" : "Live RF"}
              </span>
              <a href="#/ops" className={`chip ${lvl === "CONFIRMED_EVIL_TWIN" ? "adv" : lvl === "SUSPICIOUS" ? "sus" : "clean"}`} style={{ textDecoration: "none", fontWeight: 600 }}>
                {lvl === "CONFIRMED_EVIL_TWIN" ? "Evil twin confirmed" : lvl === "SUSPICIOUS" ? "Suspicious AP" : lvl ? "Normal" : "…"}
              </a>
              <span className="row xs mute" style={{ gap: 6 }} title="Live event stream from the UNO Q">
                <Lamp color={conn === "live" ? "green" : conn === "reconnecting" ? "yellow" : "red"} pulse={conn !== "live"} />
                <span className="chip-label">{conn === "live" ? "Connected" : conn === "reconnecting" ? "Reconnecting" : "Offline"}</span>
              </span>
              <button className={`btn sm ${voice ? "dark" : ""}`} title="Siren and spoken alerts from this computer's speakers"
                onClick={() => { if (!voice) alarm.arm(); setVoice(!voice); }}>
                {voice ? (voiceArmed ? "Voice on" : "Voice on: click anywhere") : "Voice off"}</button>
              <a className="btn sm" href="#/m">Phone app</a>
            </>
          )}
        </div>
      </div>
    </header>
  );
}

function Routes() {
  const [page, rest] = useHashRoute();
  if (page === "m") return <Mobile sub={rest} />;
  return (
    <>
      <TopBar page={page} />
      <main className="rails">
        {page === "ops" ? <Ops /> : page === "demo" ? <Demo /> : page === "ap" ? <APDetailPage bssid={rest[0] ?? ""} />
          : page === "incident" ? <IncidentPage id={rest[0] ?? ""} /> : page === "hardware" ? <Hardware />
          : page === "validation" ? <Validation /> : page === "history" ? <History /> : page === "tour" ? <Tour /> : <Overview />}
      </main>
    </>
  );
}

export default function App() {
  return (
    <TPProvider>
      <Routes />
    </TPProvider>
  );
}
