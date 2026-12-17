"""Deterministic, explainable scoring; not a probability or malware verdict."""
from dataclasses import asdict, dataclass
from collections import deque

@dataclass(frozen=True)
class Signal:
    at: float
    changed: int = 0
    renamed: int = 0
    removed: int = 0
    created: int = 0
    suspicious_suffix: int = 0
    canary_changed: bool = False
    complete: bool = True

    def __post_init__(self):
        import math
        if not isinstance(self.at, (int, float)) or not math.isfinite(self.at):
            raise ValueError("invalid timestamp")
        for field in ("changed", "renamed", "removed", "created", "suspicious_suffix"):
            val = getattr(self, field)
            if type(val) is not int or val < 0:
                raise ValueError("counts must be nonnegative integers")
        if self.suspicious_suffix > self.renamed + self.created:
            raise ValueError("suffix count exceeds renamed/created files")

@dataclass(frozen=True)
class Finding:
    score: int
    severity: str
    evidence: tuple
    complete: bool
    recommendation: str

    def to_dict(self):
        return asdict(self)

class Detector:
    """10-second trailing window, bounded storage. Time is supplied by caller."""
    def __init__(self, window=10.0):
        if window <= 0:
            raise ValueError("window must be positive")
        self.window = window
        self.events = deque()
        self.last_at = None

    def add(self, event: Signal) -> Finding:
        if self.last_at is not None and event.at < self.last_at:
            raise ValueError("out-of-order event")
        self.last_at = event.at
        self.events.append(event)
        while self.events and self.events[0].at <= event.at - self.window:
            self.events.popleft()
        # If an integration floods the detector, flag evidence as incomplete.
        overflow = len(self.events) > 600
        if overflow:
            self.events.popleft()
        changed = sum(e.changed + e.renamed + e.removed for e in self.events)
        renamed = sum(e.renamed for e in self.events)
        removed = sum(e.removed for e in self.events)
        suffix = sum(e.suspicious_suffix for e in self.events)
        canary = any(e.canary_changed for e in self.events)
        complete = not overflow and all(e.complete for e in self.events)
        # Saturating contribution per signal family: quantity alone cannot trigger containment.
        evidence = []
        def add(name, value, weight):
            if weight:
                evidence.append({"signal": name, "observed": value, "points": weight})
        add("File-change burst", changed, min(30, changed))
        add("Rename burst", renamed, min(20, renamed * 2))
        add("Suspicious suffix", suffix, min(25, suffix * 5))
        add("File removals", removed, min(10, removed))
        add("Canary changed", canary, 35 if canary else 0)
        score = min(100, sum(e["points"] for e in evidence))
        severity = "critical" if score >= 70 else "high" if score >= 45 else "watch" if score >= 20 else "normal"
        if not complete:
            recommendation = "Telemetry incomplete; verify sensor coverage before taking action."
        elif severity == "critical":
            recommendation = "Escalate to incident response; verify evidence and coordinate isolation."
        elif severity == "high":
            recommendation = "Review recent process activity and verify the affected scope."
        elif severity == "watch":
            recommendation = "Monitor activity; distinguish legitimate bulk file operations."
        else:
            recommendation = "No urgent action indicated by the observed signals."
        return Finding(score, severity, tuple(evidence), complete, recommendation)
