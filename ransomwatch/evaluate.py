"""Reproducible fixture-based evaluation; not a field accuracy estimate."""
import json
from .lab import SCENARIOS
from .engine import Detector, Signal

def evaluate():
    results = []
    for name, rows in SCENARIOS.items():
        detector = Detector()
        findings = [detector.add(Signal(i,*row)) for i,row in enumerate(rows)]
        index = next((i for i,f in enumerate(findings) if f.severity=="critical"), None)
        results.append({"scenario":name,"expected_critical":name=="ransomware","observed_critical":index is not None,"peak_score":max(f.score for f in findings),"first_critical_batch":None if index is None else index+1})
    return {"scope":"three hand-crafted synthetic fixtures; not a performance estimate", "results":results}
if __name__ == "__main__":
    print(json.dumps(evaluate(),indent=2))
