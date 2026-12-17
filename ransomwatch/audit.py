"""Hash-chained, bounded in-memory session ledger; export verifies consistency."""
import hashlib
import json

def digest(record):
    return hashlib.sha256(json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()

class Ledger:
    def __init__(self, limit=10000):
        self.records = []
        self.limit = limit
        self.dropped = 0
        self.anchor = "0" * 64
        self.total = 0

    def append(self, entry):
        self.total += 1
        previous = self.records[-1]["hash"] if self.records else self.anchor
        body = {"sequence": self.total, "previous": previous, **entry}
        self.records.append({**body, "hash": digest(body)})
        if len(self.records) > self.limit:
            self.anchor = self.records.pop(0)["hash"]
            self.dropped += 1

    def export(self):
        return {"anchor": self.anchor, "dropped": self.dropped, "records": list(self.records)}

def verify(report):
    previous = report["anchor"]
    sequence = report["dropped"] + 1
    for record in report["records"]:
        body = {k:v for k,v in record.items() if k != "hash"}
        if body["previous"] != previous or body["sequence"] != sequence or digest(body) != record["hash"]:
            return False
        previous, sequence = record["hash"], sequence + 1
    return True
