"""Thread-safe local service with real and synthetic evidence kept separate."""
from collections import deque
from datetime import datetime, timezone
from threading import RLock
import time
from .audit import Ledger
from .engine import Detector
from .lab import Lab

def utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

class Service:
    def __init__(self, sensor=None):
        self.lock = RLock()
        self.sensor = sensor
        self.detectors = {"lab": Detector(), "live": Detector()}
        self.lab = Lab()
        self.ledger = Ledger()
        self.series = deque(maxlen=90)
        self.alerts = deque(maxlen=100)
        self.latest = {}
        self.total = {"lab": 0, "live": 0}
        self.incidents = {"lab": 0, "live": 0}
        self.last_level = {"lab": "normal", "live": "normal"}
        self.auto = True
        self.health = "not configured" if sensor is None else "waiting"

    def start(self, scenario):
        with self.lock:
            if self.lab.active:
                raise ValueError("scenario already running")
            self.lab.start(scenario)
            self.detectors["lab"] = Detector()
            self.last_level["lab"] = "normal"
            self.latest.pop("lab", None)
            self.ledger.append({"time": utc(), "source": "lab", "type": "scenario_started", "scenario": scenario})

    def set_auto(self, value):
        if type(value) is not bool:
            raise ValueError("auto must be boolean")
        with self.lock:
            self.auto = value
            self.ledger.append({"time": utc(), "source": "lab", "type": "policy", "auto": value})

    def accept(self, source, event):
        with self.lock:
            result = self.detectors[source].add(event)
            entry = result.to_dict()
            self.latest[source] = entry
            self.total[source] += event.changed + event.renamed + event.removed + event.created
            point = {"time": utc(), "source": source, "score": result.score, "files": event.changed + event.renamed + event.removed + event.created}
            self.series.append(point)
            self.ledger.append({**point, "type": "observation", "finding": entry})
            if result.severity in {"high","critical"} and result.severity != self.last_level[source]:
                self.incidents[source] += 1
                self.alerts.appendleft({**point, "severity": result.severity, "message": result.recommendation, "action": "review required"})
            self.last_level[source] = result.severity
            if source == "lab" and self.auto and result.complete and result.severity == "critical" and self.lab.contain():
                self.ledger.append({"time": utc(), "source": source, "type": "simulated_containment", "skipped_batches": self.lab.skipped})
                self.alerts.appendleft({**point, "severity": "critical", "message": "Simulation paused; later synthetic batches blocked.", "action": "lab contained"})

    def tick(self):
        with self.lock:
            event = self.lab.tick(time.monotonic())
            if event:
                self.accept("lab", event)
        if self.sensor:
            try:
                observed = self.sensor.poll()
                with self.lock:
                    self.health = "healthy" if observed.complete else "degraded"
                    self.accept("live", observed)
            except (OSError, ValueError):
                with self.lock:
                    self.health = "degraded"

    def status(self):
        with self.lock:
            return {"version": "8.0.0", "latest": self.latest.copy(), "series": list(self.series), "alerts": list(self.alerts),
                    "total": self.total.copy(), "incidents": self.incidents.copy(), "sensor": {"status": self.health, "scope": "directory metadata only", "files": self.sensor.files if self.sensor else 0},
                    "lab": {"scenario": self.lab.scenario, "active": self.lab.active, "contained": self.lab.contained, "skipped_batches": self.lab.skipped, "auto": self.auto},
                    "audit_count": self.ledger.total}

    def report(self):
        with self.lock:
            return {"generated_at": utc(), "version": "8.0.0", "status": self.status(), **self.ledger.export()}
