import { fmt } from "../lib/api";
import { CLASS_LABEL, VerdictBadge } from "../components/common";
import { useIncidents } from "./Ops";

export default function History() {
  const list = useIncidents();
  const download = () => {
    const blob = new Blob([JSON.stringify(list, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `twinproof-incidents-${new Date().toISOString().slice(0, 19)}.json`;
    a.click();
  };
  return (
    <>
      <section className="pad" style={{ paddingBottom: 24 }}>
        <h1 className="h1">Incidents</h1>
        <p className="lede" style={{ fontSize: 16 }}>Stored on the UNO Q's eMMC: verdicts, evidence, canary results, timings and a small evidence capture of the suspect's
          beacons. Only frames of protected SSIDs are ever kept.</p>
        <button className="btn" style={{ marginTop: 14 }} onClick={download}>⬇ Export JSON</button>
      </section>
      <section className="band pad">
        <div className="panel">
          <div className="tbl-wrap">
            <table className="tbl">
              <thead><tr><th>Opened</th><th>Verdict</th><th>BSSID</th><th>Classification</th><th>Evidence</th><th>Canary</th><th>Status</th></tr></thead>
              <tbody>
                {list.map((i) => (
                  <tr key={i.id} className="click" onClick={() => (window.location.hash = `#/incident/${i.id}`)}>
                    <td className="xs mono">{fmt.dateTime(i.opened)}{i.mode === "simulated" && <div><span className="chip mono replay" style={{ height: 18 }}>Simulated</span></div>}</td>
                    <td><VerdictBadge v={i.max_verdict} /></td>
                    <td className="mono small">{i.bssid}<div className="xs mute">{i.ssid}</div></td>
                    <td className="small">{CLASS_LABEL[i.classification] ?? i.classification}</td>
                    <td className="xs mono">{i.codes.join(", ")}</td>
                    <td className="xs mono">{i.verification?.result ?? "-"}</td>
                    <td className="xs">{i.resolved ? `resolved, ${i.resolved.reason}` : i.ack ? `acknowledged (${i.ack.via})` : <b style={{ color: "var(--adv-ink)" }}>open</b>}</td>
                  </tr>
                ))}
                {!list.length && <tr><td colSpan={7} className="mute">No incidents yet.</td></tr>}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </>
  );
}
