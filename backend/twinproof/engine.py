"""TwinProof engine: sources -> fingerprints -> evidence -> verdicts -> incidents -> one event stream.

Threads
  ingest   drains the observation queue into per-BSSID fingerprints
  tick     1 Hz: evaluates every protected BSSID, opens/escalates/resolves incidents, publishes events,
           keeps the MCU in step, triggers canary verification
Sources
  live       AWUS1900 monitor capture (tcpdump) + ESP32-S3 nodes on USB serial + canary on wlan0
  simulated  SimWorld: synthetic frames and ESP32 summaries through the same parsers (stamped SIMULATED)
"""
from __future__ import annotations

import logging
import queue
import threading
import time
from typing import Optional

from . import config as cfgmod
from .alerts import Ntfy, Voice
from .camera import Camera
from .capture import MonitorCapture
from .detection import Assessment, DetectionConfig, Detector, ProtectedNetwork
from .dot11 import Frame
from .events import EventBus
from .fingerprint import APState
from .jobs import JobManager, StepError
from .mcu import MCULink, UdpRelayMCU
from .ml import RFSignatureModel
from .models import Observation, SEVERITY_ORDER, new_id
from .pcap import write_pcap
from .sensors import ESP32Manager, SensorNode
from .simworld import SIM_LAB_CERT_SHA, SimWorld
from .store import Store
from .verification import CanaryService, LiveCanary, RemoteCanary, CanaryRouter

log = logging.getLogger("twinproof.engine")
RANK = {"NORMAL": 0, "SUSPICIOUS": 1, "CONFIRMED_EVIL_TWIN": 2}


class Engine:
    def __init__(self, cfg: Optional[dict] = None):
        self.cfg = cfg or cfgmod.load()
        self.store = Store(self.cfg["data_dir"])
        self.bus = EventBus(self.store)
        self.phones: dict[str, dict] = {}            # connected TwinProof Alarm apps (api.stream)
        self.jobs = JobManager()
        d = self.cfg["detection"]
        self.detector = Detector(DetectionConfig(clone_confirm_s=d["clone_confirm_s"], rf_p_threshold=d["rf_p_threshold"],
                                                 min_beacons_unknown=d["min_beacons_unknown"]))
        self.mode = self.cfg.get("source", "live")
        self.started = time.time()
        self.lock = threading.RLock()
        self.q: "queue.Queue[Observation]" = queue.Queue(maxsize=20000)
        self.aps: dict[str, APState] = {}
        self.assess: dict[str, Assessment] = {}
        self.incidents: dict[str, dict] = {}            # open incidents by id
        self.by_bssid: dict[str, str] = {}              # bssid -> open incident id
        self.networks: dict[str, ProtectedNetwork] = {}
        self.model = RFSignatureModel()
        self.learning: Optional[dict] = None
        self.dropped = 0
        self.obs_count = 0
        self.level = "NORMAL"
        self._sys_key = None
        self._stop = threading.Event()
        self.capture: Optional[MonitorCapture] = None
        self.esp: Optional[ESP32Manager] = None
        self.sim: Optional[SimWorld] = None
        self.source_error: Optional[str] = None
        self.settings = self.store.get("settings", {"auto_verify": d["auto_verify"]})

        self.voice = Voice(self.cfg["voice"])
        self.ntfy = Ntfy(self.cfg["ntfy"], self.cfg["site"]["public_url"])
        self.camera = Camera(self.cfg["camera"])
        mc = self.cfg["mcu"]
        if mc.get("driver", "udp-relay") == "udp-relay":
            self.mcu = UdpRelayMCU(mc.get("udp", "127.0.0.1:5006"), mc.get("enabled", True))
        else:
            self.mcu = MCULink(mc["socket"], self.ack_all_from_button, mc.get("enabled", True))
        self.bus.add_sink("voice", self.voice.sink)
        self.bus.add_sink("ntfy", self.ntfy.sink)
        cc = self.cfg["canary"]
        live_canary = None
        if cc.get("enabled"):
            remotes = [RemoteCanary(u, self.cfg["lab"]["agent_token"], float(cc.get("timeout_s", 25)))
                       for u in cc.get("fallback_agents", [])]
            live_canary = CanaryRouter(LiveCanary(cc["interface"], cc), remotes, cc.get("backend", "auto"))
        self.canary = CanaryService(live_canary, self._sim_canary, self._on_verification)
        self._load_baseline()

    # ================================================================== lifecycle
    def start(self) -> None:
        threading.Thread(target=self._ingest, daemon=True, name="ingest").start()
        threading.Thread(target=self._tick_loop, daemon=True, name="tick").start()
        self.mcu.start()
        self._start_source(self.mode)
        self.bus.publish("system_started", mode=self.mode, message=f"TwinProof started ({self.mode} source)")

    def stop(self) -> None:
        self._stop.set()
        self._stop_source()
        self.mcu.stop()

    def _keep(self, f: Frame) -> bool:
        """Privacy filter: only protected SSIDs, approved BSSIDs, and deauths naming tracked BSSIDs."""
        if f.kind == "beacon":
            if f.ssid in self.networks:
                return True
            return any(f.bssid in n.approved for n in self.networks.values())
        return f.bssid in self.aps or any(f.bssid in n.approved for n in self.networks.values())

    def _start_source(self, mode: str) -> None:
        self.source_error = None
        protected = list(self.networks)
        cap = self.cfg["capture"]
        if mode == "simulated":
            lab = self.cfg["_lab"]
            lab["_protected"] = protected
            self.esp = ESP32Manager(self.cfg["sensors"], protected, self.cfg["sensor_channels"], self.submit, self._on_sensor)
            for n in self.esp.nodes.values():
                n.status, n.mode, n.fw, n.chip, n.port = "connected", "simulated", "team sniffer (simulated)", "ESP32 (simulated)", "sim"
                n.channel = self.cfg["sensor_channels"].get(n.id) if not isinstance(self.cfg["sensor_channels"].get(n.id), list) else None
            self.sim = SimWorld(lab, self.cfg["sensors"], cap["channels"], cap["dwell_ms"], self.cfg["sensor_channels"],
                                self.submit, self._sim_esp, self._keep, cap["sensor_id"])
            self.sim.start()
            if lab.get("profiles", {}).get("trusted-ent"):
                self.sim.set_profile("trusted", "trusted-ent")
        else:
            self.esp = ESP32Manager(self.cfg["sensors"], protected, self.cfg["sensor_channels"], self.submit, self._on_sensor)
            self.esp.start()
            self.capture = MonitorCapture(cap["interface"], cap["channels"], cap["dwell_ms"], self.submit, self._keep, cap["sensor_id"])
            try:
                self.capture.start()
            except Exception as exc:
                self.source_error = f"AWUS1900 capture not running: {exc}"
                log.warning(self.source_error)

    def _stop_source(self) -> None:
        if self.capture:
            self.capture.stop()
            self.capture = None
        if self.esp:
            self.esp.stop()
            self.esp = None
        if self.sim:
            self.sim.stop()
            self.sim = None

    def set_mode(self, mode: str) -> dict:
        if mode not in ("live", "simulated"):
            raise StepError("bad_mode", "mode must be live or simulated")
        if mode == self.mode:
            return self.status()
        with self.lock:
            self._stop_source()
            for iid in list(self.incidents):
                self._resolve(iid, "source switched", "system")
            self.aps.clear()
            self.assess.clear()
            self.mode = mode
            self._load_baseline()
        self._start_source(mode)
        self.bus.publish("mode_changed", mode=mode, message=f"Source switched to {mode}")
        return self.status()

    def _sim_esp(self, sid: str, m: dict, t: float) -> None:
        if self.esp and sid in self.esp.nodes:
            self.esp.handle(self.esp.nodes[sid], m, t, mode="simulated")

    # ================================================================== baseline
    def _bkey(self) -> str:
        return f"baseline:{self.mode}"

    def _load_baseline(self) -> None:
        stored = self.store.get(self._bkey(), {})
        self.networks = {}
        for n in self.cfg["protected_networks"]:
            net = ProtectedNetwork(ssid=n["ssid"], expected_security=n["expected_security"],
                                   expected_channels=n.get("expected_channels", []), verify=n.get("verify", {}))
            s = stored.get("networks", {}).get(n["ssid"], {})
            net.approved = s.get("approved", {})
            self.networks[net.ssid] = net
        self.model = RFSignatureModel()
        self.model.load(stored.get("model", {}))

    def _save_baseline(self) -> None:
        self.store.put(self._bkey(), {"networks": {s: {"approved": n.approved} for s, n in self.networks.items()},
                                      "model": self.model.to_json(), "saved": time.time()})

    def verify_cfg(self, ssid: str) -> dict:
        net = self.networks.get(ssid)
        v = dict(net.verify) if net else {}
        if self.mode == "simulated":
            ent = dict(v.get("enterprise", {}))
            ent["server_cert_sha256"] = SIM_LAB_CERT_SHA
            v["enterprise"] = ent
        return v

    def baseline(self) -> dict:
        return {"mode": self.mode, "networks": [n.to_json() for n in self.networks.values()], "model": self.model.status(),
                "profiles": {b: p.to_json() for b, p in self.model.profiles.items()}}

    def approve(self, bssid: str, label: str = "", vectors: Optional[list] = None) -> dict:
        with self.lock:
            ap = self.aps.get(bssid)
            if not ap:
                raise StepError("unknown_bssid", f"{bssid} is not being observed.")
            net = self.networks.get(ap.ssid)
            if not net:
                raise StepError("not_protected", f"{ap.ssid} is not a protected network.")
            ident = ap.identity()
            rec = {"bssid": bssid, "label": label or f"AP {len(net.approved) + 1}", "security": ident["security"],
                   "ie_sig": ident["ie_sig"], "rsn_hash": ident["rsn_hash"], "beacon_interval": ident["beacon_interval"],
                   "channels": ident["channels"], "rates": ident["rates"], "vendor": ident["vendor"], "phy": ident["phy"],
                   "country": ident["country"], "sec_detail": ident["sec_detail"], "approved_at": time.time(),
                   "skew": {sid: min(tr.values(), key=lambda e: e["se_ppm"]) for sid, tr in ap.skews().items()},
                   "rssi": {k: round(v, 1) for k, v in ap.rssi_vector(time.time()).items()}}
            net.approved[bssid] = rec
            if vectors:
                self.model.fit(bssid, vectors)
            self.detector.forget(bssid)
            self._save_baseline()
            inc = self.by_bssid.get(bssid)
            if inc:
                self._resolve(inc, "AP approved into the baseline by the operator", "operator")
        self.bus.publish("baseline_updated", ssid=net.ssid, bssid=bssid, mode=self.mode, message=f"{bssid} approved as {rec['label']}")
        return rec

    def purge_state(self, reason: str) -> None:
        """Resolve open incidents and forget all live AP state (fingerprints, tracks, canary results)."""
        with self.lock:
            for iid in list(self.incidents):
                self._resolve(iid, reason, "lab reset")
            for b in list(self.aps):
                self.detector.forget(b)
            self.aps.clear()
            self.assess.clear()
            self.canary.latest.clear()
        self.bus.publish("state_reset", mode=self.mode, message=reason)

    def remove_approved(self, bssid: str) -> None:
        with self.lock:
            for net in self.networks.values():
                net.approved.pop(bssid, None)
            self.model.profiles.pop(bssid, None)
            self._save_baseline()
        self.bus.publish("baseline_updated", bssid=bssid, mode=self.mode, message=f"{bssid} removed from the baseline")

    def clear_baseline(self) -> None:
        with self.lock:
            for net in self.networks.values():
                net.approved = {}
            self.model.profiles = {}
            self._save_baseline()
        self.bus.publish("baseline_updated", mode=self.mode, message="Baseline cleared")

    def learn(self, seconds: float = 25.0, auto_approve: bool = True, only: Optional[list[str]] = None):
        """LEARN as a background job (dashboard button)."""
        return self.jobs.submit("learn", "Learn trusted baseline", lambda job: self.learn_core(job, seconds, auto_approve, only))

    def learn_core(self, job, seconds: float, auto_approve: bool = True, only: Optional[list[str]] = None,
                   stage_prefix: str = "") -> dict:
        """Observe the protected SSIDs, then approve what was seen and fit the RF signatures.

        Run it only while the lab contains trusted APs alone: everything heard is approved."""
        sp = stage_prefix
        if not stage_prefix:
            job.plan([("observe", f"Observe the protected networks for {seconds:.0f} s"),
                      ("fingerprint", "Build fingerprints and RF signatures"), ("approve", "Store the approved baseline")])
        job.emit(sp + "observe", "start", f"Listening on channels {', '.join(map(str, self.cfg['capture']['channels']))} with "
                                          f"{1 + len(self.cfg['sensors'])} receivers")
        vectors: dict[str, list] = {}
        self.learning = {"started": time.time(), "seconds": seconds}
        self.bus.publish("learning", mode=self.mode, message=f"Learning baseline for {seconds:.0f} s", seconds=seconds)
        t_end = time.time() + seconds
        try:
            while time.time() < t_end:
                job.sleep(1.0)
                now = time.time()
                with self.lock:
                    for b, ap in self.aps.items():
                        if ap.ssid in self.networks and now - ap.last_seen < 5 and (only is None or b in only):
                            v = ap.rssi_vector(now, 5)
                            if v:
                                vectors.setdefault(b, []).append(v)
                left = max(0, t_end - now)
                job.emit(sp + "observe", "progress", f"{len(vectors)} BSSID(s) heard, {left:.0f} s left",
                         heard={b: len(v) for b, v in vectors.items()})
        finally:
            self.learning = None
        job.emit(sp + "observe", "done", f"Heard {len(vectors)} BSSID(s) on the protected SSID(s)")
        if not stage_prefix:
            job.emit("fingerprint", "start", "Fitting per-AP Gaussian RF signatures")
        approved = []
        for b, vs in vectors.items():
            ap = self.aps.get(b)
            if not ap or ap.beacons < 10:
                continue
            if auto_approve:
                rec = self.approve(b, vectors=vs)
                prof = self.model.profiles.get(b)
                approved.append({"bssid": b, "label": rec["label"], "security": rec["security"], "samples": len(vs),
                                 "sensors": prof.sensors if prof else [], "skew": rec["skew"]})
        if not stage_prefix:
            job.emit("fingerprint", "done", f"{len(approved)} RF signature(s) fitted")
            job.emit("approve", "done", f"Baseline now has {sum(len(n.approved) for n in self.networks.values())} approved BSSID(s)")
        return {"approved": approved}

    # ================================================================== ingest
    def submit(self, ob: Observation) -> None:
        try:
            self.q.put_nowait(ob)
        except queue.Full:
            self.dropped += 1

    def _ingest(self) -> None:
        while not self._stop.is_set():
            try:
                ob = self.q.get(timeout=0.5)
            except queue.Empty:
                continue
            with self.lock:
                self.obs_count += 1
                ap = self.aps.get(ob.bssid)
                if ob.kind == "beacon":
                    ssid = ob.ssid
                    if not ssid:                            # hidden-SSID beacon of an approved BSSID
                        ssid = next((s for s, n in self.networks.items() if ob.bssid in n.approved), None)
                    if ssid is None or ssid not in self.networks:
                        continue
                    if ap is None:
                        ap = self.aps[ob.bssid] = APState(ob.bssid, ssid)
                        approved = ob.bssid in self.networks[ssid].approved
                        self.bus.publish("ap_discovered", ssid=ssid, bssid=ob.bssid, channel=ob.channel, rssi=ob.rssi,
                                         sensor_id=ob.sensor, mode=ob.mode, verdict="NORMAL" if approved else None,
                                         message=f"{'Approved' if approved else 'New'} BSSID {ob.bssid} on '{ssid}' (ch {ob.channel})")
                    ap.ssid = ssid
                    ap.add(ob)
                elif ap is not None:
                    ap.add(ob)

    # ================================================================== tick
    def _tick_loop(self) -> None:
        while not self._stop.is_set():
            t0 = time.time()
            try:
                self._tick(t0)
            except Exception:
                log.exception("tick")
            self._stop.wait(max(0.2, 1.0 - (time.time() - t0)))

    def _tick(self, now: float) -> None:
        resolve_after = self.cfg["detection"]["resolve_after_s"]
        with self.lock:
            for b, ap in list(self.aps.items()):
                net = self.networks.get(ap.ssid)
                if net is None:
                    continue
                if now - ap.last_seen > 600:
                    del self.aps[b]
                    self.assess.pop(b, None)
                    self.detector.forget(b)
                    continue
                inc_id = self.by_bssid.get(b)
                if now - ap.last_seen > resolve_after:
                    if inc_id:
                        self._resolve(inc_id, f"AP no longer observed for {resolve_after} s", "auto")
                    self.assess.pop(b, None)
                    continue
                ver = self.canary.latest.get(b)
                a = self.detector.evaluate(ap, net, self.model, now, ver)
                prev = self.assess.get(b)
                self.assess[b] = a
                if prev is None or prev.verdict != a.verdict:
                    self.bus.publish("verdict_changed", ssid=a.ssid, bssid=b, verdict=a.verdict, channel=ap.latest.get("channel"),
                                     rssi=ap.best_rssi(now), mode=ap.mode, confidence=a.strength, incident_id=inc_id,
                                     severity="critical" if a.verdict == "CONFIRMED_EVIL_TWIN" else "high" if a.verdict == "SUSPICIOUS" else "info",
                                     evidence=[{"code": e.code, "title": e.title, "severity": e.severity} for e in a.evidence],
                                     message=f"{b}: {prev.verdict if prev else 'NEW'} → {a.verdict} ({a.classification})",
                                     classification=a.classification)
                if a.verdict != "NORMAL":
                    self._update_incident(ap, a, now)
                elif inc_id and self.incidents.get(inc_id, {}).get("verdict") != "CONFIRMED_EVIL_TWIN":
                    inc = self.incidents[inc_id]
                    if now - inc["updated"] > 10:
                        self._resolve(inc_id, "Evidence cleared: the AP now matches the baseline", "auto")
            self._system_status(now)

    # ================================================================== incidents
    def _update_incident(self, ap: APState, a: Assessment, now: float) -> None:
        b = ap.bssid
        iid = self.by_bssid.get(b)
        new = iid is None
        if new:
            iid = new_id("INC")
            self.by_bssid[b] = iid
            self.incidents[iid] = {
                "id": iid, "bssid": b, "ssid": a.ssid, "opened": now, "updated": now, "verdict": "NORMAL", "max_verdict": "NORMAL",
                "classification": a.classification, "strength": a.strength, "evidence": [], "codes": [], "verification": None,
                "ack": None, "resolved": None, "channel": ap.latest.get("channel"), "rssi": None, "sensors": [], "mode": ap.mode,
                "timeline": [], "alarms": [], "first_observed": ap.first_seen, "evidence_pcap": False, "snapshot": False,
                "latency": {"first_observed": ap.first_seen}}
            self._timeline(iid, now, "incident", f"Incident opened for {b} on '{a.ssid}'")
        inc = self.incidents[iid]
        inc["updated"] = now
        inc["classification"], inc["strength"], inc["classes"] = a.classification, a.strength, a.classes
        inc["channel"], inc["rssi"] = ap.latest.get("channel"), ap.rssi_vector(now)
        inc["sensors"] = sorted(ap.sensors)
        old_codes = set(inc["codes"])
        inc["evidence"] = [e.public() for e in a.evidence]
        inc["codes"] = [e.code for e in a.evidence]
        for e in a.evidence:
            if e.code not in old_codes:
                self._timeline(iid, now, "evidence", e.title, severity=e.severity, code=e.code)
                self.bus.publish("evidence_added", ssid=a.ssid, bssid=b, incident_id=iid, severity=e.severity, mode=ap.mode,
                                 evidence=[e.public()], message=e.title, verdict=a.verdict)
        if RANK[a.verdict] > RANK[inc["max_verdict"]]:
            inc["max_verdict"] = a.verdict
            inc["latency"][a.verdict] = now
            alarm_id = f"{iid}:{a.verdict}"
            inc["alarms"].append({"id": alarm_id, "t": now, "verdict": a.verdict})
            if inc["ack"]:
                inc["ack"] = None                              # a new, higher alarm needs a new acknowledgement
            self._timeline(iid, now, "verdict", f"Verdict: {a.verdict.replace('_', ' ')}", verdict=a.verdict)
            top = [e for e in a.evidence if SEVERITY_ORDER[e.severity] >= 2][:2]
            self.bus.publish("alarm", ssid=a.ssid, bssid=b, incident_id=iid, alarm_id=alarm_id, verdict=a.verdict,
                             severity="critical" if a.verdict == "CONFIRMED_EVIL_TWIN" else "high", channel=inc["channel"],
                             rssi=ap.best_rssi(now), sensor_id=",".join(inc["sensors"]), confidence=a.strength, mode=ap.mode,
                             evidence=[{"code": e.code, "title": e.title, "severity": e.severity, "category": e.category,
                                        "detail": e.detail} for e in a.evidence],
                             verification_status=(inc["verification"] or {}).get("result"), acknowledgement_status="unacknowledged",
                             message=f"{a.verdict.replace('_', ' ')}: {b} on '{a.ssid}'",
                             reason_short=". ".join(e.title for e in top), classification=a.classification)
            self._write_evidence(iid, ap)
            if a.verdict == "CONFIRMED_EVIL_TWIN":
                threading.Thread(target=self._snapshot, args=(iid,), daemon=True).start()
            elif a.verdict == "SUSPICIOUS" and self.settings.get("auto_verify") and ap.identity()["security"] != "OPEN":
                threading.Thread(target=self._auto_verify, args=(b, iid), daemon=True).start()
        inc["verdict"] = a.verdict
        self.store.save_incident(inc)

    def _timeline(self, iid: str, t: float, kind: str, text: str, **kw) -> None:
        inc = self.incidents.get(iid)
        if inc is not None:
            inc["timeline"].append({"t": t, "kind": kind, "text": text, **kw})

    def _write_evidence(self, iid: str, ap: APState) -> None:
        frames = list(ap.raw)
        if frames:
            try:
                write_pcap(self.store.evidence_path(iid), frames)
                self.incidents[iid]["evidence_pcap"] = len(frames)
            except OSError:
                log.exception("evidence pcap")

    def _snapshot(self, iid: str) -> None:
        jpg = self.camera.snapshot()
        if jpg:
            self.store.snapshot_path(iid).write_bytes(jpg)
            with self.lock:
                inc = self.incidents.get(iid) or self.store.incident(iid)
                if inc:
                    inc["snapshot"] = True
                    self.store.save_incident(inc)

    def _auto_verify(self, bssid: str, iid: str) -> None:
        time.sleep(float(self.cfg["detection"].get("auto_verify_delay_s", 6)))
        with self.lock:
            if self.by_bssid.get(bssid) != iid or iid not in self.incidents:
                return
            last = self.canary.latest.get(bssid)
            if last and last["status"] != "done":
                return
            if last and last.get("finished") and time.time() - last["finished"] < 120:
                return
        try:
            self.verify(bssid, trigger="auto")
        except StepError:
            pass

    def acknowledge(self, iid: str, via: str = "dashboard", who: str = "operator") -> dict:
        with self.lock:
            inc = self.incidents.get(iid)
            if not inc:
                stored = self.store.incident(iid)
                if not stored:
                    raise StepError("not_found", f"incident {iid} not found")
                return stored
            if not inc["ack"]:
                inc["ack"] = {"t": time.time(), "via": via, "by": who, "verdict": inc["verdict"]}
                self._timeline(iid, time.time(), "ack", f"Acknowledged via {via}")
                self.store.save_incident(inc)
                self.bus.publish("incident_acknowledged", ssid=inc["ssid"], bssid=inc["bssid"], incident_id=iid, verdict=inc["verdict"],
                                 acknowledgement_status="acknowledged", mode=inc["mode"],
                                 alarm_id=inc["alarms"][-1]["id"] if inc["alarms"] else None,
                                 message=f"Acknowledged via {via}", via=via)
            return inc

    def ack_all_from_button(self) -> None:
        for iid in list(self.incidents):
            self.acknowledge(iid, via="UNO Q button", who="bench")

    def resolve(self, iid: str, how: str = "operator") -> dict:
        with self.lock:
            if iid not in self.incidents:
                raise StepError("not_found", f"open incident {iid} not found")
            return self._resolve(iid, "Resolved by the operator", how)

    def _resolve(self, iid: str, reason: str, how: str) -> dict:
        inc = self.incidents.pop(iid, None)
        if not inc:
            return {}
        if self.by_bssid.get(inc["bssid"]) == iid:
            self.by_bssid.pop(inc["bssid"], None)
        now = time.time()
        inc["resolved"] = {"t": now, "reason": reason, "how": how}
        self._timeline(iid, now, "resolved", reason)
        inc["updated"] = now
        self.store.save_incident(inc)
        self.detector.forget(inc["bssid"])
        self.bus.publish("incident_resolved", ssid=inc["ssid"], bssid=inc["bssid"], incident_id=iid, verdict="NORMAL",
                         acknowledgement_status="acknowledged" if inc["ack"] else "unacknowledged", mode=inc["mode"],
                         message=reason, previous_verdict=inc["max_verdict"], how=how)
        return inc

    # ================================================================== verification
    def verify(self, bssid: str, trigger: str = "operator") -> dict:
        with self.lock:
            ap = self.aps.get(bssid)
            if not ap:
                raise StepError("unknown_bssid", f"{bssid} is not being observed.")
            sec = ap.identity()["security"] or ""
            ssid, ch, mode = ap.ssid, ap.latest.get("channel"), ap.mode
        rec = self.canary.request(bssid, ssid, sec, self.verify_cfg(ssid), ch, "simulated" if mode == "simulated" else "live")
        rec["trigger"] = trigger
        return rec

    def _sim_canary(self, rec: dict, net_verify: dict, ch) -> None:
        if not self.sim:
            raise RuntimeError("simulated source is not running")
        self.sim.canary_backend(rec, net_verify, ch)

    def _on_verification(self, rec: dict) -> None:
        iid = self.by_bssid.get(rec["bssid"])
        with self.lock:
            inc = self.incidents.get(iid) if iid else None
            if inc is not None:
                inc["verification"] = {k: v for k, v in rec.items() if k != "_t0"}
                if rec["status"] == "running":
                    inc["latency"]["verify_start"] = rec["started"]
                    self._timeline(iid, time.time(), "verify", "Canary verification started on wlan0" +
                                   (" (simulated)" if rec["mode"] == "simulated" else ""))
                else:
                    inc["latency"]["verify_end"] = rec["finished"]
                    self._timeline(iid, time.time(), "verify", f"Canary result: {rec['result']}", result=rec["result"])
                self.store.save_incident(inc)
        if rec["status"] == "done":
            self.store.save_verification({k: v for k, v in rec.items() if k != "_t0"})
        self.bus.publish("verification_started" if rec["status"] == "running" else "verification_result", ssid=rec["ssid"],
                         bssid=rec["bssid"], incident_id=iid, mode=rec["mode"], verification_status=rec.get("result") or rec["status"],
                         severity="critical" if rec.get("result") in ("cert_mismatch", "ca_untrusted", "psk_handshake_failed") else "info",
                         message=rec.get("summary") or "Canary verification started", verification=
                         {k: rec.get(k) for k in ("id", "result", "summary", "expected", "observed", "duration_s", "phases")})

    # ================================================================== status
    def _on_sensor(self, node: SensorNode) -> None:
        self.bus.publish("sensor_status", sensor_id=node.id, mode=node.mode, message=f"{node.label}: {node.status}",
                         status=node.status, port=node.port)

    def sensors(self) -> list[dict]:
        now = time.time()
        cap = self.capture.status() if self.capture else None
        alfa = {"id": self.cfg["capture"]["sensor_id"], "label": "UNO Q with AWUS1900 (monitor mode)",
                "kind": "RTL8814AU, rtw88, monitor", "position": self.cfg.get("unoq_position", [1.5, 1.0]),
                "mode": self.mode}
        if self.mode == "simulated":
            alfa.update(status="connected", channel=self.sim.alfa_channel(now) if self.sim else None, frames=self.obs_count)
        elif cap:
            alfa.update(status="connected" if cap["running"] and not cap["error"] else "error", channel=cap["channel"],
                        frames=cap["frames"], kept=cap["kept"], other_aps_seen=cap["other_aps_seen"], error=cap["error"],
                        last_obs_age_s=round(now - cap["last_frame"], 1) if cap["last_frame"] else None)
        else:
            alfa.update(status="error", error=self.source_error)
        return [alfa] + (self.esp.status(now) if self.esp else [])

    def _system_status(self, now: float) -> None:
        lvl = "NORMAL"
        for inc in self.incidents.values():
            if RANK[inc["verdict"]] > RANK[lvl]:
                lvl = inc["verdict"]
        top = [i for i in self.incidents.values() if i["verdict"] == lvl and lvl != "NORMAL"]
        silenced = bool(top) and all(i["ack"] for i in top)
        self.level = lvl
        key = (lvl, silenced, len(self.incidents), self.mode)
        self.mcu.set_state(lvl if not self.learning else "LEARNING", silenced, self.mode == "simulated")
        if key != self._sys_key:
            self._sys_key = key
            self.bus.publish("system_status", verdict=lvl, mode=self.mode, acknowledgement_status="acknowledged" if silenced else
                             ("unacknowledged" if top else None), message=f"System {lvl.replace('_', ' ')}",
                             open_incidents=len(self.incidents), silenced=silenced)

    def status(self) -> dict:
        now = time.time()
        with self.lock:
            trusted_seen = sum(1 for b, a in self.assess.items() if a.approved and a.verdict == "NORMAL")
            susp = sum(1 for a in self.assess.values() if a.verdict == "SUSPICIOUS")
            conf = sum(1 for a in self.assess.values() if a.verdict == "CONFIRMED_EVIL_TWIN")
            top = [i for i in self.incidents.values() if i["verdict"] == self.level and self.level != "NORMAL"]
            sens = self.sensors()
            last = next((e for e in reversed(self.bus.ring) if e["event_type"] in
                         ("alarm", "verdict_changed", "incident_resolved", "verification_result", "ap_discovered")), None)
            return {"level": self.level, "mode": self.mode, "silenced": bool(top) and all(i["ack"] for i in top),
                    "trusted_aps": trusted_seen, "approved_total": sum(len(n.approved) for n in self.networks.values()),
                    "suspicious": susp, "confirmed": conf, "open_incidents": len(self.incidents),
                    "sensors_active": sum(1 for s in sens if s.get("status") == "connected"), "sensors_total": len(sens),
                    "latest_event": last, "uptime_s": round(now - self.started), "observations": self.obs_count,
                    "dropped": self.dropped, "learning": self.learning, "source_error": self.source_error,
                    "protected": list(self.networks), "auto_verify": self.settings.get("auto_verify"),
                    "canary_busy": self.canary.busy, "seq": self.bus.seq, "server_time": now,
                    "job": self.jobs.current.public() if self.jobs.current else None}

    def ap_list(self) -> list[dict]:
        now = time.time()
        out = []
        with self.lock:
            for b, ap in self.aps.items():
                a = self.assess.get(b)
                ident = ap.identity()
                out.append({"bssid": b, "ssid": ap.ssid, "channel": ap.latest.get("channel"), "security": ident["security"],
                            "best_rssi": ap.best_rssi(now), "rssi": {k: round(v, 1) for k, v in ap.rssi_vector(now).items()},
                            "approved": a.approved if a else b in self.networks.get(ap.ssid, ProtectedNetwork("", "")).approved,
                            "label": self.networks[ap.ssid].approved.get(b, {}).get("label") if ap.ssid in self.networks else None,
                            "verdict": a.verdict if a else "NORMAL", "classification": a.classification if a else "observing",
                            "strength": a.strength if a else "", "evidence_count": len(a.evidence) if a else 0,
                            "last_seen_s": round(now - ap.last_seen, 1), "first_seen": ap.first_seen, "beacons": ap.beacons,
                            "sensors": sorted(ap.sensors), "incident_id": self.by_bssid.get(b), "mode": ap.mode,
                            "stale": now - ap.last_seen > self.cfg["detection"]["resolve_after_s"]})
        out.sort(key=lambda x: (-RANK[x["verdict"]], not x["approved"], x["bssid"]))
        return out

    def ap_detail(self, bssid: str) -> dict:
        now = time.time()
        with self.lock:
            ap = self.aps.get(bssid)
            if not ap:
                raise StepError("not_found", f"{bssid} is not being observed")
            net = self.networks.get(ap.ssid)
            a = self.assess.get(bssid)
            ref = net.approved.get(bssid) if net else None
            exemplar = ref or (next(iter(net.approved.values())) if net and net.approved else None)
            pub = ap.public(now)
            score = None
            vec = ap.rssi_vector(now)
            if self.model.profiles and len(vec) >= 2:
                score = (self.model.self_score(bssid, vec) if ref else self.model.best_match(vec, list(net.approved) if net else None))
            return {"ap": pub, "assessment": a.public() if a else None, "expected": exemplar, "expected_is_self": bool(ref),
                    "network": net.to_json() if net else None, "rssi_history": ap.rssi_history(), "rf_score": score,
                    "verification": self.canary.latest.get(bssid), "incident_id": self.by_bssid.get(bssid),
                    "deauth_10s": ap.recent_deauth(now), "model": self.model.status()}
