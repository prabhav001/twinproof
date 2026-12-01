"""Lab control and scenario runner.

The scenario controller drives the *test infrastructure* (Raspberry Pi lab agents running hostapd, or
the simulated RF environment) and keeps the ground-truth labels of what it switched on.  It never tells
the detection engine what is malicious: it only watches the engine's verdicts and scores them against
the ground truth.  Each run is stored with measured timestamps; the Validation page aggregates them.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Callable, Optional

from .jobs import Job, StepError
from .models import new_id

SCENARIOS = [
    {"id": "A", "title": "Normal network", "short": "Trusted AP only",
     "setup": "Trusted AP 1 broadcasting TwinProof_Lab_Ent (WPA2-Enterprise).",
     "expect": "Trusted AP NORMAL. No alerts.", "ground_truth": {"trusted": "NORMAL"}, "physical": True},
    {"id": "B", "title": "Duplicate SSID", "short": "Impostor copies name + security",
     "setup": "Impostor AP starts with the same SSID and security, its own BSSID and a rogue RADIUS certificate.",
     "expect": "Impostor SUSPICIOUS within seconds: unregistered BSSID, fingerprint and RF position differ.",
     "ground_truth": {"trusted": "NORMAL", "twin": "SUSPICIOUS+"}, "physical": True, "profile": "twin-ent"},
    {"id": "C", "title": "Security downgrade", "short": "Impostor advertises an OPEN network",
     "setup": "Impostor AP broadcasts TwinProof_Lab_Ent as an open network.",
     "expect": "SUSPICIOUS with a security-downgrade finding. The canary reports 'not applicable': an open AP has no identity to verify.",
     "ground_truth": {"trusted": "NORMAL", "twin": "SUSPICIOUS+"}, "physical": True, "profile": "twin-open"},
    {"id": "D", "title": "Enterprise certificate check", "short": "Canary proves the RADIUS cert is not ours",
     "setup": "Impostor with copied certificate names but a different key. The canary on wlan0 probes it.",
     "expect": "SUSPICIOUS → canary: certificate hash ≠ pinned lab cert → CONFIRMED EVIL TWIN.",
     "ground_truth": {"trusted": "NORMAL", "twin": "CONFIRMED_EVIL_TWIN"}, "physical": True, "profile": "twin-ent"},
    {"id": "E", "title": "Two legitimate APs", "short": "Same SSID, both approved",
     "setup": "Trusted AP 2 joins on channel 6 and is registered in the baseline (as IT would).",
     "expect": "Both NORMAL. A shared SSID alone never raises an alert.",
     "ground_truth": {"trusted": "NORMAL", "trusted2": "NORMAL"}, "physical": True},
    {"id": "F", "title": "Cloned BSSID", "short": "Impostor copies the trusted BSSID too",
     "setup": "Impostor sets its MAC to Trusted AP 1's BSSID on the same channel.",
     "expect": "Identity fields are identical, so TwinProof relies on physics: two TSF clocks, two sequence counters, "
               "doubled beacon rate, clock skew → CONFIRMED (physical proof).",
     "ground_truth": {"trusted+twin": "CONFIRMED_EVIL_TWIN"}, "physical": True, "profile": "twin-clone"},
    {"id": "H", "title": "Cloned BSSID, other channel", "short": "Copies the trusted BSSID on channel 6",
     "setup": "Impostor sets its MAC to Trusted AP 1's BSSID but broadcasts on channel 6 (team scenario D1).",
     "expect": "SUSPICIOUS within seconds: one BSSID announces channels 1 and 6 at the same time (the channel-1 and channel-6 "
               "sensors each hear one of them). CONFIRMED once two TSF clocks are proven.",
     "ground_truth": {"trusted+twin": "SUSPICIOUS+"}, "physical": True, "profile": "twin-clone-ch6"},
    {"id": "I", "title": "WPA2-Personal impostor", "short": "Same name, switched to a shared password",
     "setup": "Impostor broadcasts TwinProof_Lab_Ent with WPA2-Personal and its own passphrase (team scenario B).",
     "expect": "SUSPICIOUS: the network is Enterprise, the impostor advertises Personal (a different trust model). "
               "The canary does not run a PSK handshake (it would expose handshake material).",
     "ground_truth": {"trusted": "NORMAL", "twin": "SUSPICIOUS+"}, "physical": True, "profile": "twin-psk"},
    {"id": "G", "title": "Deauthentication flood", "short": "Simulation only",
     "setup": "Simulated forged deauthentication frames naming Trusted AP 1. Not run on real hardware (lab safety rule).",
     "expect": "Deauth flood evidence on the trusted BSSID; SUSPICIOUS.", "ground_truth": {"trusted": "SUSPICIOUS+"},
     "physical": False},
]


class LabControl:
    """Talks to the Raspberry Pi lab agents.  A role may list several Pis ("agents"): the first that
    answers is used, and if it cannot start a profile the next one takes over (the Pi 4 is the hot
    spare impostor).  Stopping a role stops it on every Pi, so a spare never keeps broadcasting."""

    def __init__(self, engine, lab: dict, token: str, timeout: float):
        self.engine = engine
        self.lab = lab
        self.token = token
        self.timeout = timeout
        self.active: dict[str, int] = {}

    @property
    def roles(self) -> dict:
        return self.lab.get("roles", {})

    def agents(self, role: str) -> list[str]:
        r = self.roles[role]
        lst = r.get("agents") or ([r["agent"]] if r.get("agent") else [])
        return [str(u).rstrip("/") for u in lst]

    def _order(self, role: str) -> list[str]:
        lst = self.agents(role)
        i = self.active.get(role, 0) % max(1, len(lst))
        return lst[i:] + lst[:i]

    def _http_url(self, role: str, url: str, method: str, path: str, body: Optional[dict] = None,
                  timeout: Optional[float] = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url + path, data=data, method=method,
                                     headers={"Content-Type": "application/json", "X-Lab-Token": self.token})
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as exc:
            raise StepError("agent_error", f"{self.roles[role]['title']} agent at {url}: HTTP {exc.code} "
                                           f"{exc.read()[:300].decode(errors='replace')}")
        except Exception as exc:
            raise StepError("agent_unreachable", f"{self.roles[role]['title']} agent at {url} is not reachable: {exc}",
                            "Check the Pi is powered, on the lab Ethernet switch, and running twinproof-lab-agent.")

    def _http(self, role: str, method: str, path: str, body: Optional[dict] = None) -> dict:
        """GET-style call on the first agent of the role that answers."""
        first: Optional[StepError] = None
        for url in self._order(role):
            try:
                out = self._http_url(role, url, method, path, body)
                self.active[role] = self.agents(role).index(url)
                return out
            except StepError as exc:
                if exc.code != "agent_unreachable":
                    raise
                first = first or exc
        raise first or StepError("no_agent", f"No agent configured for {role}")

    def set_profile(self, role: str, profile: Optional[str]) -> dict:
        if self.engine.mode == "simulated":
            if not self.engine.sim:
                raise StepError("no_sim", "Simulated RF environment is not running.")
            return self.engine.sim.set_profile(role, profile)
        if profile is None:
            res, ok = None, False
            for url in self.agents(role):               # stop on every Pi of the role
                try:
                    r = self._http_url(role, url, "POST", "/stop", {}, timeout=min(self.timeout, 6))
                    ok = True
                    if url == self._order(role)[0] or res is None:
                        res = r
                except StepError:
                    pass
            if not ok:
                raise StepError("agent_unreachable", f"No {self.roles[role]['title']} agent answered.",
                                "Check the Pis are powered and on the lab switch.")
            return res or {}
        body = {"profile": profile}
        mac = str(self.lab["profiles"].get(profile, {}).get("mac", "native"))
        if mac.startswith("clone:"):
            src = self._http(mac.split(":", 1)[1], "GET", "/status")
            if not src.get("bssid"):
                raise StepError("clone_source_off", f"Cannot clone: {mac.split(':', 1)[1]} AP is not broadcasting.")
            body["mac"] = src["bssid"]
        errors = []
        for url in self._order(role):
            try:
                r = self._http_url(role, url, "POST", "/profile", body, timeout=max(self.timeout, 20))
                self.active[role] = self.agents(role).index(url)
                if errors:
                    r["failover"] = errors
                    self.engine.bus.publish("lab_failover", mode=self.engine.mode, severity="medium",
                                            message=f"{self.roles[role]['title']}: switched to the spare Pi at {url}",
                                            errors=errors)
                return r
            except StepError as exc:
                errors.append(exc.message)
                try:
                    self._http_url(role, url, "POST", "/stop", {}, timeout=4)     # never leave a half-started AP
                except StepError:
                    pass
        if all("not reachable" in e for e in errors):
            raise StepError("agent_unreachable", " | ".join(errors)[:600],
                            "Check the Pi is powered, its Ethernet cable is in the switch, and twinproof-lab-agent is running.")
        raise StepError("agent_error", " | ".join(errors)[:600],
                        "Run the self-test on that Pi: sudo python3 /opt/twinproof-lab/twinproof_lab_agent.py --selftest")

    def status(self) -> dict:
        if self.engine.mode == "simulated":
            st = self.engine.sim.status() if self.engine.sim else {}
            return {r: dict(st.get(r, {"running": False}), title=v["title"], hardware="simulated", reachable=True)
                    for r, v in self.roles.items()}
        out = {}
        jobs = [(r, url) for r in self.roles for url in self._order(r)]

        def one(job):
            r, url = job
            try:
                s = self._http_url(r, url, "GET", "/status", timeout=1.5)
                s["reachable"] = True
            except StepError as exc:
                s = {"reachable": False, "error": exc.message, "running": False}
            s["agent"] = url
            return job, s
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=max(1, len(jobs))) as ex:
            got = dict(ex.map(one, jobs))
        for r, v in self.roles.items():
            pis = []
            chosen = None
            for url in self._order(r):
                s = got[(r, url)]
                pis.append(s)
                if chosen is None and s["reachable"]:
                    chosen = s
            running = [p for p in pis if p.get("running")]
            if running:
                s = dict(running[0])
            elif chosen:
                s = dict(chosen)
            else:
                s = dict(pis[0]) if pis else {"reachable": False, "running": False}
            s["title"], s["hardware"] = v["title"], v.get("hardware")
            s["pis"] = [{"agent": p["agent"], "reachable": p["reachable"], "running": bool(p.get("running")),
                         "profile": p.get("profile"), "error": p.get("error")} for p in pis]
            out[r] = s
        return out

    def truth(self) -> dict[str, dict]:
        """bssid -> {role, label} for every running lab AP (ground truth; evaluation only)."""
        out = {}
        for role, s in self.status().items():
            if s.get("running") and s.get("bssid"):
                prof = self.lab["profiles"].get(s.get("profile") or "", {})
                out.setdefault(s["bssid"].lower(), []).append({"role": role, "label": prof.get("label", "unknown"),
                                                               "profile": s.get("profile")})
        return out

    def reset(self, job: Optional[Job] = None) -> dict:
        res = {}
        if self.engine.sim:
            self.engine.sim.deauth_until = 0.0              # stop any simulated deauth flood
        for role in ("twin", "trusted2"):
            if role in self.roles:
                try:
                    res[role] = self.set_profile(role, None)
                except StepError as exc:
                    res[role] = {"error": exc.message}
        time.sleep(3.0 if self.engine.mode == "live" else 0.5)     # let in-flight beacons of stopped APs drain
        res["trusted"] = self.set_profile("trusted", "trusted-ent")
        self.engine.purge_state("Lab reset")
        return res


# ====================================================================== runner
class ScenarioRunner:
    def __init__(self, engine, lab: LabControl):
        self.engine = engine
        self.lab = lab

    def _wait(self, job: Job, stage: str, pred: Callable[[], Optional[str]], timeout: float, waiting: str) -> Optional[str]:
        t_end = time.time() + timeout
        last = 0.0
        while time.time() < t_end:
            r = pred()
            if r:
                return r
            if time.time() - last > 2:
                job.emit(stage, "progress", f"{waiting}, {t_end - time.time():.0f} s left")
                last = time.time()
            job.sleep(0.25)
        return None

    def _verdict(self, bssid: str) -> str:
        a = self.engine.assess.get(bssid)
        return a.verdict if a else "UNSEEN"

    def _ensure_baseline(self, job: Job, roles: list[str]) -> None:
        st = self.lab.status()
        need = [st[r]["bssid"].lower() for r in roles if st.get(r, {}).get("bssid")]
        net = next(iter(self.engine.networks.values()))
        missing = [b for b in need if b not in net.approved]
        if not missing:
            job.emit("baseline", "done", f"Baseline already contains {', '.join(need)}")
            return
        job.emit("baseline", "start", f"Registering trusted AP(s) {', '.join(missing)} — observing them first")
        ok = self._wait(job, "baseline", lambda: "ok" if all(b in self.engine.aps and self.engine.aps[b].beacons >= 20 for b in missing) else None,
                        60, "waiting for beacons from the trusted AP(s)")
        if not ok:
            raise StepError("trusted_not_heard", "The trusted AP was not heard.",
                            "Check that Trusted AP 1 is powered and broadcasting, and the AWUS1900 capture is running (Hardware page).")
        self.engine.learn_core(job, 20, True, missing, stage_prefix="baseline-")
        titles = {st[r]["bssid"].lower(): self.lab.roles[r]["title"] for r in roles if st.get(r, {}).get("bssid")}
        for b in missing:
            if b in net.approved:
                net.approved[b]["label"] = titles.get(b, net.approved[b]["label"])
        self.engine._save_baseline()
        job.emit("baseline", "done", f"Baseline: {len(net.approved)} approved BSSID(s)")

    def run(self, sid: str) -> Job:
        sc = next((s for s in SCENARIOS if s["id"] == sid), None)
        if not sc:
            raise StepError("unknown_scenario", f"scenario {sid} not found")
        if not sc["physical"] and self.engine.mode != "simulated":
            raise StepError("simulation_only", f"Scenario {sid} runs only in the simulated source (lab safety rule).",
                            "Switch the source to Simulated on the Demo page.")
        return self.engine.jobs.submit("scenario", f"Scenario {sid}, {sc['title']}", lambda job: self._run(job, sc))

    def _run(self, job: Job, sc: dict) -> dict:
        e = self.engine
        run = {"id": new_id("RUN"), "scenario": sc["id"], "title": sc["title"], "mode": e.mode, "started": time.time(),
               "steps": [], "truth": {}, "outcome": {}, "latency": {}, "alarms_on_trusted": 0, "pass": None, "notes": []}
        sid = sc["id"]
        stages = [("prepare", "Prepare the lab (trusted AP on, impostor off)"), ("baseline", "Trusted baseline present")]
        same_bssid = sid in ("F", "H")
        if sid in ("B", "C", "D", "F", "H", "I"):
            stages += [("inject", f"Switch on impostor profile '{sc['profile']}'"), ("observe", "First beacon from the impostor"),
                       ("detect", "Detection verdict")]
            if sid == "D":
                stages += [("verify", "Canary verification on wlan0"), ("confirm", "Confirmed verdict")]
            if sid in ("F", "H"):
                stages += [("confirm", "Physical-layer confirmation")]
        elif sid == "E":
            stages += [("inject", "Switch on Trusted AP 2"), ("register", "Register AP 2 in the baseline"), ("watch", "Watch 20 s for false alarms")]
        elif sid == "G":
            stages += [("inject", "Start simulated deauthentication flood"), ("detect", "Detection verdict")]
        else:
            stages += [("watch", "Watch 20 s for false alarms")]
        stages += [("score", "Score against ground truth")]
        job.plan(stages)
        e.bus.publish("scenario_started", mode=e.mode, message=f"Scenario {sid}: {sc['title']}", scenario=sid, job_id=job.id)

        # ---------------- prepare
        job.emit("prepare", "start", "Resetting the lab")
        res = self.lab.reset(job)
        job.emit("prepare", "done", f"Trusted AP 1 on ({res['trusted'].get('bssid', '?')}); impostor and AP 2 off")
        trusted_bssid = (res["trusted"].get("bssid") or "").lower()
        job.sleep(2.0)
        # ---------------- baseline
        self._ensure_baseline(job, ["trusted"])
        net = next(iter(e.networks.values()))
        approved_before = set(net.approved)
        seq0 = e.bus.seq
        t_inject = None
        twin_bssid = None

        if sid in ("B", "C", "D", "F", "H", "I"):
            prof = sc["profile"]
            job.emit("inject", "start", f"Starting {prof}")
            r = self.lab.set_profile("twin", prof)
            t_inject = time.time()
            twin_bssid = (r.get("bssid") or "").lower()
            job.emit("inject", "done", f"Impostor up: BSSID {twin_bssid} ch {r.get('channel')}")
            run["truth"] = {trusted_bssid: "trusted"} if not same_bssid else {}
            if not same_bssid:
                run["truth"][twin_bssid] = "evil_twin"
            else:
                run["truth"][twin_bssid] = "trusted+evil_twin (same BSSID)"
            if not same_bssid:
                got = self._wait(job, "observe", lambda: "ok" if twin_bssid in e.aps else None, 45, "listening for the impostor")
                if not got:
                    raise StepError("twin_not_heard", "The impostor AP was not heard within 45 s.",
                                    "Check its agent status and channel; the AWUS1900 hops channels 1 and 6.")
                run["latency"]["first_observed"] = e.aps[twin_bssid].first_seen
                job.emit("observe", "done", f"First beacon {e.aps[twin_bssid].first_seen - t_inject:.1f} s after switch-on "
                                            f"(includes hostapd start-up)")
            else:
                job.emit("observe", "done", "Same BSSID as the trusted AP: its beacons merge into the trusted AP's record")
            target = twin_bssid
            want = "SUSPICIOUS"
            got = self._wait(job, "detect", lambda: self._verdict(target) if self._verdict(target) in ("SUSPICIOUS", "CONFIRMED_EVIL_TWIN") else None,
                             90 if same_bssid else 60, "waiting for a verdict")
            if not got:
                run["outcome"][target] = self._verdict(target)
                job.emit("detect", "error", f"No alert within the time limit (verdict {self._verdict(target)})")
            else:
                inc = e.incidents.get(e.by_bssid.get(target, ""), {})
                run["latency"]["suspicious"] = inc.get("latency", {}).get("SUSPICIOUS") or time.time()
                a = e.assess[target]
                job.emit("detect", "done", f"{got.replace('_', ' ')}, {a.strength}, " +
                         ", ".join(ev.code for ev in a.evidence[:5]))
            if sid == "D":
                job.emit("verify", "start", "Running the canary against the suspect")
                last = e.canary.latest.get(target)
                if not last or last.get("status") != "done":
                    if not last or last.get("status") not in ("queued", "running"):
                        e.verify(target, trigger="scenario")
                v = self._wait(job, "verify", lambda: (e.canary.latest.get(target) or {}).get("result")
                               if (e.canary.latest.get(target) or {}).get("status") == "done" else None, 60, "canary running")
                rec = e.canary.latest.get(target) or {}
                if v:
                    run["latency"]["verify_start"], run["latency"]["verify_end"] = rec.get("started"), rec.get("finished")
                    job.emit("verify", "done", f"{v}: {rec.get('summary', '')[:160]}")
                else:
                    job.emit("verify", "error", "No canary result in 60 s")
                got = self._wait(job, "confirm", lambda: "ok" if self._verdict(target) == "CONFIRMED_EVIL_TWIN" else None, 15, "waiting for confirmation")
                if got:
                    run["latency"]["confirmed"] = e.incidents.get(e.by_bssid.get(target, ""), {}).get("latency", {}).get("CONFIRMED_EVIL_TWIN") or time.time()
                    job.emit("confirm", "done", "CONFIRMED EVIL TWIN")
                else:
                    job.emit("confirm", "error", f"Not confirmed (verdict {self._verdict(target)})")
            if same_bssid:
                got = self._wait(job, "confirm", lambda: "ok" if self._verdict(target) == "CONFIRMED_EVIL_TWIN" else None, 60,
                                 "accumulating TSF tracks / clock skew")
                if got:
                    run["latency"]["confirmed"] = time.time()
                    job.emit("confirm", "done", "CONFIRMED, two independent clocks behind one BSSID")
                elif sid == "H" and self._verdict(target) == "SUSPICIOUS":
                    job.emit("confirm", "done", "SUSPICIOUS (one BSSID on two channels); two clocks not proven in 60 s")
                else:
                    job.emit("confirm", "error", f"Not confirmed (verdict {self._verdict(target)})")
            run["outcome"][target] = self._verdict(target)
            if not same_bssid:
                run["outcome"][trusted_bssid] = self._verdict(trusted_bssid)
        elif sid == "E":
            job.emit("inject", "start", "Starting trusted2-ent")
            r = self.lab.set_profile("trusted2", "trusted2-ent")
            t2 = (r.get("bssid") or "").lower()
            job.emit("inject", "done", f"Trusted AP 2 up: {t2} ch {r.get('channel')}")
            run["truth"] = {trusted_bssid: "trusted", t2: "trusted"}
            job.emit("register", "start", "Registering AP 2 (IT adds a new access point)")
            self._ensure_baseline(job, ["trusted", "trusted2"])
            job.emit("register", "done", "AP 2 approved")
            seq0 = e.bus.seq
            for s in range(20):
                job.sleep(1.0)
                if s % 4 == 0:
                    job.emit("watch", "progress", f"{20 - s} s left, AP1 {self._verdict(trusted_bssid)}, AP2 {self._verdict(t2)}")
            run["outcome"] = {trusted_bssid: self._verdict(trusted_bssid), t2: self._verdict(t2)}
            job.emit("watch", "done", f"AP1 {run['outcome'][trusted_bssid]}, AP2 {run['outcome'][t2]}")
        elif sid == "G":
            run["truth"] = {trusted_bssid: "trusted (attacked)"}
            job.emit("inject", "start", "Simulated forged deauthentication frames")
            e.sim.start_deauth("trusted", 20)
            t_inject = time.time()
            job.emit("inject", "done", "Flood running for 20 s (simulated)")
            got = self._wait(job, "detect", lambda: "ok" if any(ev.code == "DEAUTH_FLOOD" for ev in (e.assess.get(trusted_bssid).evidence if e.assess.get(trusted_bssid) else [])) else None, 30, "counting deauth frames")
            run["outcome"][trusted_bssid] = self._verdict(trusted_bssid)
            e.sim.deauth_until = 0.0
            if got:
                run["latency"]["suspicious"] = time.time()
                job.emit("detect", "done", "DEAUTH_FLOOD evidence on the trusted BSSID (flood stopped)")
            else:
                job.emit("detect", "error", "No deauth evidence")
        else:
            run["truth"] = {trusted_bssid: "trusted"}
            for s in range(20):
                job.sleep(1.0)
                if s % 4 == 0:
                    job.emit("watch", "progress", f"{20 - s} s left, trusted AP {self._verdict(trusted_bssid)}")
            run["outcome"] = {trusted_bssid: self._verdict(trusted_bssid)}
            job.emit("watch", "done", f"Trusted AP {run['outcome'][trusted_bssid]}")

        # ---------------- score
        alarms = [ev for ev in e.bus.since(seq0) if ev["event_type"] == "alarm"]
        trusted_set = {b for b, lab in run["truth"].items() if lab == "trusted"}
        run["alarms_on_trusted"] = sum(1 for ev in alarms if ev["bssid"] in trusted_set)
        run["alarms"] = [{"bssid": ev["bssid"], "verdict": ev["verdict"], "t": ev["t"]} for ev in alarms]
        if t_inject:
            run["latency"]["inject"] = t_inject
        L = run["latency"]
        if L.get("first_observed") and L.get("suspicious"):
            L["detect_from_first_beacon_s"] = round(L["suspicious"] - L["first_observed"], 2)
        if t_inject and L.get("suspicious"):
            L["detect_from_switch_on_s"] = round(L["suspicious"] - t_inject, 2)
        if L.get("verify_start") and L.get("verify_end"):
            L["verify_duration_s"] = round(L["verify_end"] - L["verify_start"], 2)
        if L.get("suspicious") and L.get("confirmed"):
            L["confirm_after_suspicious_s"] = round(L["confirmed"] - L["suspicious"], 2)
        exp = {"A": lambda o: all(v == "NORMAL" for v in o.values()),
               "B": lambda o: o.get(twin_bssid) in ("SUSPICIOUS", "CONFIRMED_EVIL_TWIN") and o.get(trusted_bssid) == "NORMAL",
               "C": lambda o: o.get(twin_bssid) in ("SUSPICIOUS", "CONFIRMED_EVIL_TWIN") and o.get(trusted_bssid) == "NORMAL",
               "D": lambda o: o.get(twin_bssid) == "CONFIRMED_EVIL_TWIN" and o.get(trusted_bssid) == "NORMAL",
               "E": lambda o: all(v == "NORMAL" for v in o.values()),
               "F": lambda o: o.get(twin_bssid) == "CONFIRMED_EVIL_TWIN",
               "H": lambda o: o.get(twin_bssid) in ("SUSPICIOUS", "CONFIRMED_EVIL_TWIN"),
               "I": lambda o: o.get(twin_bssid) in ("SUSPICIOUS", "CONFIRMED_EVIL_TWIN") and o.get(trusted_bssid) == "NORMAL",
               "G": lambda o: any(v in ("SUSPICIOUS", "CONFIRMED_EVIL_TWIN") for v in o.values())}[sid]
        run["pass"] = bool(exp(run["outcome"])) and (run["alarms_on_trusted"] == 0 or sid in ("F", "G", "H"))
        run["finished"] = time.time()
        run["duration_s"] = round(run["finished"] - run["started"], 1)
        e.store.save_run(run)
        job.emit("score", "done" if run["pass"] else "error",
                 f"{'PASS' if run['pass'] else 'FAIL'}, outcome " + ", ".join(f"{b[-8:]}={v}" for b, v in run["outcome"].items())
                 + f", alarms on trusted APs: {run['alarms_on_trusted']}")
        e.bus.publish("scenario_finished", mode=e.mode, message=f"Scenario {sid} {'passed' if run['pass'] else 'failed'}",
                      scenario=sid, run_id=run["id"], passed=run["pass"])
        return run


def metrics(runs: list[dict]) -> dict:
    """Aggregate measured results, separately per mode.  Nothing here is a target or an estimate."""
    out = {}
    for mode in ("live", "simulated"):
        rs = [r for r in runs if r["mode"] == mode]
        attack = [r for r in rs if r["scenario"] in ("B", "C", "D", "F", "H", "I")]
        benign = [r for r in rs if r["scenario"] in ("A", "E")]
        det = [r for r in attack if any(v in ("SUSPICIOUS", "CONFIRMED_EVIL_TWIN") for b, v in r["outcome"].items()
                                        if "evil_twin" in str(r["truth"].get(b, "")))]
        dconf = [r for r in rs if r["scenario"] == "D"]
        lat = [r["latency"]["detect_from_first_beacon_s"] for r in rs if r["latency"].get("detect_from_first_beacon_s") is not None]
        lat_on = [r["latency"]["detect_from_switch_on_s"] for r in rs if r["latency"].get("detect_from_switch_on_s") is not None]
        ver = [r["latency"]["verify_duration_s"] for r in rs if r["latency"].get("verify_duration_s") is not None]
        conf_lat = [r["latency"]["confirm_after_suspicious_s"] for r in rs if r["latency"].get("confirm_after_suspicious_s") is not None]

        def st(v):
            if not v:
                return None
            s = sorted(v)
            return {"n": len(s), "min": round(s[0], 2), "median": round(s[len(s) // 2], 2), "max": round(s[-1], 2),
                    "mean": round(sum(s) / len(s), 2), "values": [round(x, 2) for x in v[-50:]]}
        by = {}
        for r in rs:
            b = by.setdefault(r["scenario"], {"runs": 0, "passed": 0})
            b["runs"] += 1
            b["passed"] += 1 if r["pass"] else 0
        out[mode] = {"runs": len(rs), "attack_runs": len(attack), "detected": len(det),
                     "detection_rate": (len(det) / len(attack)) if attack else None,
                     "benign_runs": len(benign), "false_alarm_runs": sum(1 for r in benign if r["alarms_on_trusted"] > 0),
                     "false_alarms": sum(r["alarms_on_trusted"] for r in benign),
                     "confirmations": sum(1 for r in dconf if any(v == "CONFIRMED_EVIL_TWIN" for v in r["outcome"].values())),
                     "confirm_runs": len(dconf), "detect_latency_s": st(lat), "detect_from_switch_on_s": st(lat_on),
                     "verify_duration_s": st(ver), "confirm_after_suspicious_s": st(conf_lat), "by_scenario": by}
    return out
