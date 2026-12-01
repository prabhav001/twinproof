"""Bench camera -> MJPEG for the dashboard's live view of the test bench.

Source: a USB webcam on the board (device "auto" or /dev/videoN), or, to keep USB load off the UNO Q,
a webcam on a lab Pi streaming MJPEG over the lab Ethernet (device "http://192.168.50.14:8781/bench.mjpg",
lab/pi-agent/cam_stream.sh).  The camera is not used for detection.

ffmpeg asks the camera for its native MJPEG stream and copies it without re-encoding, so the A53
cores spend almost nothing on video.  One producer, any number of viewers; the camera is released 20 s
after the last viewer leaves.  A still frame is attached to every confirmed incident as evidence.
"""
from __future__ import annotations

import glob
import os
import shutil
import subprocess
import threading
import time
from typing import Optional


def video_devices() -> list[dict]:
    out = []
    for p in sorted(glob.glob("/sys/class/video4linux/video*")):
        name = ""
        try:
            name = open(os.path.join(p, "name")).read().strip()
        except OSError:
            pass
        idx = 0
        try:
            idx = int(open(os.path.join(p, "index")).read().strip())
        except (OSError, ValueError):
            pass
        out.append({"device": "/dev/" + os.path.basename(p), "name": name, "index": idx})
    return out


class Camera:
    def __init__(self, cfg: dict):
        self.enabled = cfg.get("enabled", True)
        self.device = cfg.get("device", "auto")
        self.size = f"{cfg.get('width', 640)}x{cfg.get('height', 480)}"
        self.fps = str(cfg.get("fps", 15))
        self.frame: Optional[bytes] = None
        self.frame_t = 0.0
        self.frames = 0
        self.viewers = 0
        self.last_viewer = 0.0
        self.error: Optional[str] = None
        self.proc: Optional[subprocess.Popen] = None
        self._lock = threading.Lock()
        self._cond = threading.Condition()

    @property
    def networked(self) -> bool:
        return str(self.device).startswith("http")

    def resolve_device(self) -> Optional[str]:
        if self.networked:
            return self.device
        if self.device != "auto":
            return self.device if os.path.exists(self.device) else None
        # prefer a capture node of a USB camera (index 0 of a device, name not 'qcom'/'venus')
        cands = [d for d in video_devices() if d["index"] == 0 and not any(k in d["name"].lower() for k in ("venus", "qcom", "camss", "iris"))]
        return cands[0]["device"] if cands else None

    def status(self) -> dict:
        return {"enabled": self.enabled, "device": self.resolve_device(), "networked": self.networked,
                "running": self._net_running if self.networked else bool(self.proc and self.proc.poll() is None),
                "viewers": self.viewers, "frames": self.frames, "last_frame_age_s": round(time.time() - self.frame_t, 1) if self.frame_t else None,
                "error": self.error, "ffmpeg": shutil.which("ffmpeg"), "devices": video_devices()}

    _net_running = False

    def _alive(self) -> bool:
        return self._net_running if self.networked else bool(self.proc and self.proc.poll() is None)

    def _net_reader(self) -> None:
        import urllib.request
        buf = b""
        try:
            with urllib.request.urlopen(self.device, timeout=6) as r:
                while self._net_running:
                    chunk = r.read1(65536) if hasattr(r, "read1") else r.read(65536)
                    if not chunk:
                        break
                    buf += chunk
                    while True:
                        s = buf.find(b"\xff\xd8")
                        e = buf.find(b"\xff\xd9", s + 2)
                        if s < 0 or e < 0:
                            break
                        with self._cond:
                            self.frame = buf[s:e + 2]
                            self.frame_t = time.time()
                            self.frames += 1
                            self._cond.notify_all()
                        buf = buf[e + 2:]
                    if len(buf) > 4_000_000:
                        buf = b""
                    if self.viewers == 0 and time.time() - self.last_viewer > 20:
                        break
        except Exception as exc:                       # noqa: BLE001
            self.error = f"camera stream {self.device}: {exc}"
        finally:
            self._net_running = False
            with self._cond:
                self._cond.notify_all()

    def _start(self) -> bool:
        if self.networked:
            if not self.enabled:
                self.error = "camera disabled"
                return False
            if not self._net_running:
                self._net_running = True
                self.error = None
                self.last_viewer = time.time()
                threading.Thread(target=self._net_reader, daemon=True, name="camera-net").start()
            return True
        if self.proc and self.proc.poll() is None:
            return True
        dev = self.resolve_device()
        ff = shutil.which("ffmpeg")
        if not (self.enabled and dev and ff):
            self.error = "camera disabled" if not self.enabled else ("no camera found" if not dev else "ffmpeg not installed")
            return False
        cmd = [ff, "-hide_banner", "-loglevel", "error", "-f", "v4l2", "-input_format", "mjpeg", "-video_size", self.size,
               "-framerate", self.fps, "-i", dev, "-c:v", "copy", "-f", "mjpeg", "pipe:1"]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        threading.Thread(target=self._reader, daemon=True, name="camera").start()
        threading.Thread(target=self._reaper, daemon=True, name="camera-idle").start()
        self.error = None
        return True

    def _reader(self) -> None:
        buf = b""
        proc = self.proc
        assert proc and proc.stdout
        while proc.poll() is None:
            chunk = proc.stdout.read(65536)
            if not chunk:
                break
            buf += chunk
            while True:
                s = buf.find(b"\xff\xd8")
                e = buf.find(b"\xff\xd9", s + 2)
                if s < 0 or e < 0:
                    break
                with self._cond:
                    self.frame = buf[s:e + 2]
                    self.frame_t = time.time()
                    self.frames += 1
                    self._cond.notify_all()
                buf = buf[e + 2:]
            if len(buf) > 4_000_000:
                buf = b""
        if proc.stderr:
            err = proc.stderr.read().decode(errors="replace").strip()
            if err:
                self.error = err[-300:]

    def _reaper(self) -> None:
        while self.proc and self.proc.poll() is None:
            time.sleep(5)
            if self.viewers == 0 and time.time() - self.last_viewer > 20:
                self.proc.terminate()

    def frames_iter(self):
        with self._lock:
            ok = self._start()
        if not ok:
            return
        self.viewers += 1
        last = 0.0
        try:
            while True:
                with self._cond:
                    self._cond.wait(timeout=2.0)
                    f, t = self.frame, self.frame_t
                if f is None or t == last:
                    if not self._alive():
                        return
                    continue
                last = t
                yield f
        finally:
            self.viewers -= 1
            self.last_viewer = time.time()

    def snapshot(self, timeout: float = 4.0) -> Optional[bytes]:
        if self.frame and time.time() - self.frame_t < 2:
            return self.frame
        with self._lock:
            if not self._start():
                return None
        self.last_viewer = time.time()
        deadline = time.time() + timeout
        start_t = self.frame_t
        while time.time() < deadline:
            with self._cond:
                self._cond.wait(timeout=0.5)
            if self.frame and self.frame_t != start_t:
                return self.frame
        return self.frame
