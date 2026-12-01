"""HTTP API (Starlette) + SSE event stream + the built dashboard/mobile app.

Starlette is used directly (FastAPI is built on it) to keep the board's dependency list to Debian
packages: python3-starlette, python3-uvicorn, python3-numpy, python3-yaml.
"""
from __future__ import annotations

import asyncio
import json
import logging
import math
import os
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path

from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response, StreamingResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from . import config as cfgmod
from .discovery import Beacon
from .engine import Engine
from .hwcheck import run_checks
from .jobs import Busy, StepError
from .lab import SCENARIOS, LabControl, ScenarioRunner, metrics

log = logging.getLogger("twinproof.api")
BSSID_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,40}$")


def _clean(o):
    if isinstance(o, float):
        return o if math.isfinite(o) else None
    if isinstance(o, dict):
        return {str(k): _clean(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_clean(v) for v in o]
    if isinstance(o, (bytes, bytearray)):
        return None
    if isinstance(o, set):
        return [_clean(v) for v in o]
    return o


class J(JSONResponse):
    def render(self, content) -> bytes:
        return json.dumps(_clean(content), default=str, separators=(",", ":")).encode()


ENGINE: Engine | None = None
RUNNER: ScenarioRunner | None = None


def eng() -> Engine:
    assert ENGINE is not None
    return ENGINE


def _bssid(req: Request) -> str:
    b = req.path_params["bssid"].lower()
    if not BSSID_RE.match(b):
        raise HTTPException(400, "bad BSSID")
    return b


def _id(req: Request, key: str = "iid") -> str:
    v = req.path_params[key]
    if not ID_RE.match(v):
        raise HTTPException(400, "bad id")
    return v


async def _body(req: Request) -> dict:
    try:
        b = await req.json()
        return b if isinstance(b, dict) else {}
    except Exception:
        return {}


# ====================================================================== status
async def health(req):
    e = eng()
    return J({"ok": True, "mode": e.mode, "version": "1.0", "uptime_s": round(time.time() - e.started), "config": e.cfg.get("_path")})


async def status(req):
    return J(eng().status())


async def config_public(req):
    e = eng()
    c = cfgmod.public(e.cfg)
    c["lab_roles"] = e.cfg["_lab"].get("roles", {})
    c["lab_profiles"] = {k: {kk: vv for kk, vv in v.items() if kk not in ("label", "passphrase")} for k, v in e.cfg["_lab"].get("profiles", {}).items()}
    c["sim_layout"] = {"sensors": e.cfg["_lab"].get("simulation", {}).get("sensors", {}),
                       "devices": {k: {"position": v.get("position")} for k, v in e.cfg["_lab"].get("simulation", {}).get("devices", {}).items()}}
    return J(c)


async def aps(req):
    return J(eng().ap_list())


async def ap_detail(req):
    return J(eng().ap_detail(_bssid(req)))


async def sensors(req):
    return J(eng().sensors())


async def hardware(req):
    e = eng()
    return J({"checks": await asyncio.to_thread(run_checks, e), "t": time.time(), "mode": e.mode})


# ====================================================================== events
def _sse(ev: dict) -> str:
    return f"id: {ev['seq']}\ndata: {json.dumps(_clean(ev), default=str, separators=(',', ':'))}\n\n"


async def stream(req: Request):
    e = eng()
    raw = req.query_params.get("since") or req.headers.get("last-event-id")
    try:
        since = int(raw) if raw is not None else -1
    except ValueError:
        since = -1
    q = e.bus.subscribe()
    phone = None
    if req.query_params.get("client") == "android":            # the TwinProof Alarm app (android/)
        phone = f"{req.client.host if req.client else '?'}:{id(q)}"
        e.phones[phone] = {"name": str(req.query_params.get("name", "Android phone"))[:40],
                           "ip": req.client.host if req.client else "?", "since": time.time(),
                           "version": str(req.query_params.get("v", ""))[:12]}

    async def gen():
        last = since if since >= 0 else e.bus.seq
        try:
            yield "retry: 2000\n\n"
            if since >= 0:
                for ev in e.bus.since(since):
                    last = ev["seq"]
                    yield _sse(ev)
            yield f": connected seq={last}\n\n"
            while True:
                if await req.is_disconnected():
                    return
                try:
                    ev = await asyncio.wait_for(q.get(), 15)
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
                    continue
                if ev["seq"] <= last:
                    continue
                last = ev["seq"]
                yield _sse(ev)
        finally:
            e.bus.unsubscribe(q)
            if phone:
                e.phones.pop(phone, None)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"})


async def events(req):
    e = eng()
    since = int(req.query_params.get("since", "-1"))
    if since >= 0:
        return J(e.bus.since(since)[-1000:])
    n = min(1000, int(req.query_params.get("n", "300")))
    return J(e.bus.recent(n))


# ====================================================================== incidents
async def incidents(req):
    e = eng()
    with e.lock:
        open_ = {i["id"]: i for i in e.incidents.values()}
    stored = e.store.incidents(300)
    out = [open_.get(i["id"], i) for i in stored]
    for i in open_.values():
        if i["id"] not in {x["id"] for x in out}:
            out.insert(0, i)
    return J(out)


async def incident(req):
    e = eng()
    iid = _id(req)
    inc = e.incidents.get(iid) or e.store.incident(iid)
    if not inc:
        raise HTTPException(404, "incident not found")
    return J(inc)


async def incident_ack(req):
    b = await _body(req)
    via = str(b.get("via", "dashboard"))[:30]
    return J(eng().acknowledge(_id(req), via=via))


async def incident_resolve(req):
    return J(eng().resolve(_id(req)))


async def incident_pcap(req):
    p = eng().store.evidence_path(_id(req))
    if not p.is_file():
        raise HTTPException(404, "no evidence capture")
    return FileResponse(p, media_type="application/vnd.tcpdump.pcap", filename=p.name)


async def incident_snapshot(req):
    p = eng().store.snapshot_path(_id(req))
    if not p.is_file():
        raise HTTPException(404, "no snapshot")
    return FileResponse(p, media_type="image/jpeg")


async def ack_all(req):
    b = await _body(req)
    e = eng()
    for iid in list(e.incidents):
        e.acknowledge(iid, via=str(b.get("via", "dashboard"))[:30])
    return J(e.status())


# ====================================================================== baseline / verify
async def baseline(req):
    return J(eng().baseline())


async def baseline_learn(req):
    b = await _body(req)
    secs = float(b.get("seconds", 25))
    if not 5 <= secs <= 300:
        raise HTTPException(400, "seconds must be 5-300")
    return J(eng().learn(secs, bool(b.get("auto_approve", True))).public())


async def baseline_approve(req):
    b = await _body(req)
    bssid = str(b.get("bssid", "")).lower()
    if not BSSID_RE.match(bssid):
        raise HTTPException(400, "bad BSSID")
    return J(eng().approve(bssid, str(b.get("label", ""))[:40]))


async def baseline_remove(req):
    eng().remove_approved(_bssid(req))
    return J(eng().baseline())


async def baseline_clear(req):
    eng().clear_baseline()
    return J(eng().baseline())


async def verify(req):
    return J(eng().verify(_bssid(req)))


async def verifications(req):
    e = eng()
    return J({"current": [v for v in e.canary.history if v["status"] != "done"], "history": e.store.verifications(100)})


# ====================================================================== lab & scenarios
async def scenarios(req):
    e = eng()
    return J({"scenarios": SCENARIOS, "mode": e.mode, "profiles": list(e.cfg["_lab"].get("profiles", {}))})


async def scenario_run(req):
    sid = req.path_params["sid"].upper()
    return J(RUNNER.run(sid).public())


async def lab_status(req):
    return J(await asyncio.to_thread(eng().labctl.status))


async def lab_reset(req):
    e = eng()
    res = await asyncio.to_thread(e.labctl.reset)
    return J(res)


async def lab_profile(req):
    b = await _body(req)
    e = eng()
    role, prof = b.get("role"), b.get("profile")
    if role not in e.cfg["_lab"].get("roles", {}):
        raise HTTPException(400, "unknown role")
    if prof is not None and prof not in e.cfg["_lab"].get("profiles", {}):
        raise HTTPException(400, "unknown profile")
    return J(await asyncio.to_thread(e.labctl.set_profile, role, prof))


async def runs(req):
    return J(eng().store.runs(500))


async def runs_clear(req):
    b = await _body(req)
    eng().store.clear_runs(b.get("mode"))
    return J({"ok": True})


async def metrics_ep(req):
    e = eng()
    m = metrics(e.store.runs(1000))
    m["model"] = e.model.status()
    m["pipeline"] = {"observations": e.obs_count, "dropped": e.dropped,
                     "capture": e.capture.status() if e.capture else None}
    return J(m)


# ====================================================================== jobs
async def job(req):
    j = eng().jobs.get(req.path_params["jid"])
    if not j:
        raise HTTPException(404, "job not found")
    return J(j.public())


async def job_events(req: Request):
    j = eng().jobs.get(req.path_params["jid"])
    if not j:
        raise HTTPException(404, "job not found")

    async def gen():
        sent = 0
        while True:
            if await req.is_disconnected():
                return
            while sent < len(j.events):
                yield f"data: {json.dumps(_clean(j.events[sent]), default=str)}\n\n"
                sent += 1
            if j.status != "running" and sent >= len(j.events):
                yield f"event: end\ndata: {json.dumps(_clean(j.public()), default=str)}\n\n"
                return
            await asyncio.sleep(0.1)
    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


async def job_cancel(req):
    return J({"cancelled": eng().jobs.cancel_current()})


# ====================================================================== settings / misc
async def set_mode(req):
    b = await _body(req)
    return J(await asyncio.to_thread(eng().set_mode, str(b.get("mode", ""))))


async def settings(req):
    e = eng()
    if req.method == "POST":
        b = await _body(req)
        if "auto_verify" in b:
            e.settings["auto_verify"] = bool(b["auto_verify"])
        e.store.put("settings", e.settings)
    return J(e.settings)


async def alert_test(req):
    b = await _body(req)
    e = eng()
    ev = e.bus.publish("alert_test", severity="info", mode=e.mode, message="Alert test from " + str(b.get("via", "dashboard"))[:30],
                       verdict=str(b.get("verdict", "SUSPICIOUS")) if b.get("verdict") in ("SUSPICIOUS", "CONFIRMED_EVIL_TWIN") else "SUSPICIOUS")
    if hasattr(e.mcu, "flash"):
        e.mcu.flash(ev["verdict"], 4.0)                   # the LED matrix shows the test too
    return J(ev)


async def camera_mjpg(req):
    cam = eng().camera
    boundary = "tpframe"

    def gen():
        for f in cam.frames_iter():
            yield (f"--{boundary}\r\nContent-Type: image/jpeg\r\nContent-Length: {len(f)}\r\n\r\n").encode() + f + b"\r\n"
    if not cam.resolve_device():
        raise HTTPException(404, "no camera")
    return StreamingResponse(gen(), media_type=f"multipart/x-mixed-replace; boundary={boundary}",
                             headers={"Cache-Control": "no-cache"})


async def camera_snapshot(req):
    jpg = await asyncio.to_thread(eng().camera.snapshot)
    if not jpg:
        raise HTTPException(404, "no camera frame")
    return Response(jpg, media_type="image/jpeg", headers={"Cache-Control": "no-store"})


async def mcu_status(req):
    return J(eng().mcu.status)


# ====================================================================== app
DIST = cfgmod.REPO / "frontend" / "dist"


async def spa(req: Request):
    path = req.path_params.get("path", "")
    f = (DIST / path).resolve()
    if path and f.is_file() and DIST.resolve() in f.parents:
        return FileResponse(f)
    idx = DIST / "index.html"
    if idx.is_file():
        return FileResponse(idx, headers={"Cache-Control": "no-cache"})
    return Response("TwinProof backend is running. Build the frontend (frontend/README) to get the dashboard.", media_type="text/plain")


async def on_step_error(req, exc: StepError):
    return J({"code": exc.code, "message": exc.message, "hint": exc.hint}, status_code=409)


async def on_busy(req, exc: Busy):
    return J({"code": "busy", "message": str(exc), "hint": ""}, status_code=423)


async def on_http(req, exc: HTTPException):
    return J({"code": str(exc.status_code), "message": exc.detail, "hint": ""}, status_code=exc.status_code)


@asynccontextmanager
async def lifespan(app):
    global ENGINE, RUNNER
    e = Engine()
    e.labctl = LabControl(e, e.cfg["_lab"], e.cfg["lab"]["agent_token"], float(e.cfg["lab"].get("timeout_s", 8)))
    RUNNER = ScenarioRunner(e, e.labctl)
    ENGINE = e
    e.start()
    e.beacon = None
    if e.cfg.get("discovery", {}).get("enabled", True):
        e.beacon = Beacon(e, int(e.cfg["server"]["port"]))
        e.beacon.start()
    log.info("TwinProof started: mode=%s data=%s", e.mode, e.cfg["data_dir"])
    yield
    if e.beacon:
        e.beacon.stop()
    e.stop()


R = Route
routes = [
    R("/api/health", health), R("/api/status", status), R("/api/config", config_public),
    R("/api/aps", aps), R("/api/aps/{bssid}", ap_detail), R("/api/sensors", sensors), R("/api/hardware", hardware),
    R("/api/stream", stream), R("/api/events", events),
    R("/api/incidents", incidents), R("/api/incidents/ack-all", ack_all, methods=["POST"]),
    R("/api/incidents/{iid}", incident), R("/api/incidents/{iid}/ack", incident_ack, methods=["POST"]),
    R("/api/incidents/{iid}/resolve", incident_resolve, methods=["POST"]), R("/api/incidents/{iid}/evidence.pcap", incident_pcap),
    R("/api/incidents/{iid}/snapshot.jpg", incident_snapshot),
    R("/api/baseline", baseline), R("/api/baseline/learn", baseline_learn, methods=["POST"]),
    R("/api/baseline/approve", baseline_approve, methods=["POST"]), R("/api/baseline/clear", baseline_clear, methods=["POST"]),
    R("/api/baseline/{bssid}", baseline_remove, methods=["DELETE"]),
    R("/api/verify/{bssid}", verify, methods=["POST"]), R("/api/verifications", verifications),
    R("/api/scenarios", scenarios), R("/api/scenarios/{sid}/run", scenario_run, methods=["POST"]),
    R("/api/lab", lab_status), R("/api/lab/reset", lab_reset, methods=["POST"]), R("/api/lab/profile", lab_profile, methods=["POST"]),
    R("/api/runs", runs), R("/api/runs/clear", runs_clear, methods=["POST"]), R("/api/metrics", metrics_ep),
    R("/api/jobs/{jid}", job), R("/api/jobs/{jid}/events", job_events), R("/api/jobs/cancel", job_cancel, methods=["POST"]),
    R("/api/mode", set_mode, methods=["POST"]), R("/api/settings", settings, methods=["GET", "POST"]),
    R("/api/alerts/test", alert_test, methods=["POST"]), R("/api/camera.mjpg", camera_mjpg),
    R("/api/camera/snapshot.jpg", camera_snapshot), R("/api/mcu", mcu_status),
    R("/{path:path}", spa),
]

app = Starlette(routes=routes, lifespan=lifespan,
                exception_handlers={StepError: on_step_error, Busy: on_busy, HTTPException: on_http},
                middleware=[Middleware(CORSMiddleware, allow_origins=["http://127.0.0.1:5173", "http://localhost:5173"],
                                       allow_methods=["*"], allow_headers=["*"])])


def run() -> None:
    import uvicorn
    cfg = cfgmod.load()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    uvicorn.run(app, host=cfg["server"]["host"], port=int(cfg["server"]["port"]), log_level="info", access_log=False)
