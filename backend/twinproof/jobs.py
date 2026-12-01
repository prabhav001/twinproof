"""Background jobs with a live event log (same pattern as the UWB Security Lab).

Long operations — learning the baseline, running a scenario, a canary verification — run as jobs.
The dashboard follows a job's stage events over SSE and renders them as a step list.
"""
from __future__ import annotations

import threading
import time
import traceback
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Optional


class Busy(RuntimeError):
    pass


class StepError(RuntimeError):
    def __init__(self, code: str, message: str, hint: str = ""):
        super().__init__(message)
        self.code, self.message, self.hint = code, message, hint


@dataclass
class Job:
    id: str
    kind: str
    title: str = ""
    status: str = "running"
    events: list = field(default_factory=list)
    result: Optional[dict] = None
    error: Optional[dict] = None
    started: float = field(default_factory=time.time)
    cancel: threading.Event = field(default_factory=threading.Event)

    def emit(self, stage: str, state: str, message: str, **data: Any) -> None:
        ev = {"seq": len(self.events), "t": round(time.time() - self.started, 3),
              "time": datetime.now().isoformat(timespec="milliseconds"), "stage": stage, "state": state, "message": message}
        if data:
            ev["data"] = data
        self.events.append(ev)

    def plan(self, stages: list[tuple[str, str]]) -> None:
        self.emit("plan", "info", "plan", stages=stages)

    def sleep(self, s: float) -> None:
        if self.cancel.wait(s):
            raise StepError("cancelled", "Cancelled by the operator.")

    def public(self) -> dict:
        return {"id": self.id, "kind": self.kind, "title": self.title, "status": self.status, "events": self.events,
                "result": self.result, "error": self.error, "started": self.started}


class JobManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.jobs: dict[str, Job] = {}
        self.current: Optional[Job] = None

    def get(self, jid: str) -> Optional[Job]:
        return self.jobs.get(jid)

    @property
    def busy(self) -> bool:
        return self.current is not None

    def submit(self, kind: str, title: str, fn: Callable[[Job], dict]) -> Job:
        with self._lock:
            if self.current is not None:
                raise Busy(f"'{self.current.title}' is still running. Wait for it or cancel it.")
            job = Job(id=uuid.uuid4().hex[:12], kind=kind, title=title)
            self.jobs[job.id] = job
            self.current = job

        def runner() -> None:
            try:
                job.result = fn(job)
                job.status = "done"
            except StepError as exc:
                job.status = "error"
                job.error = {"code": exc.code, "message": exc.message, "hint": exc.hint}
                job.emit("error", "error", exc.message, code=exc.code, hint=exc.hint)
            except Exception as exc:
                job.status = "error"
                job.error = {"code": "unexpected", "message": f"{type(exc).__name__}: {exc}", "hint": "See the server log.",
                             "traceback": traceback.format_exc()}
                job.emit("error", "error", job.error["message"], code="unexpected")
            finally:
                job.emit("end", "info", job.status)
                with self._lock:
                    self.current = None

        threading.Thread(target=runner, name=f"job-{kind}", daemon=True).start()
        return job

    def cancel_current(self) -> bool:
        if self.current:
            self.current.cancel.set()
            return True
        return False
