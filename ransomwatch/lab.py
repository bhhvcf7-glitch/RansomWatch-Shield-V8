"""Synthetic telemetry only: no encryption, no file changes and no arbitrary PIDs."""
from .engine import Signal

SCENARIOS = {
    "normal": [(2,0,0,1,0,False),(1,0,0,1,0,False),(3,1,0,2,0,False),(0,0,0,0,0,False)],
    "backup": [(18,0,0,25,0,False),(22,0,0,30,0,False),(15,0,0,20,0,False),(0,0,0,0,0,False)],
    "ransomware": [(2,0,0,1,0,False),(8,4,0,0,2,False),(18,9,2,0,6,True),(26,12,4,0,10,True),(30,15,5,0,12,True),(20,10,2,0,8,True)],
}

class Lab:
    def __init__(self):
        self.scenario = "normal"
        self.index = 0
        self.active = False
        self.contained = False
        self.skipped = 0

    def start(self, scenario):
        if scenario not in SCENARIOS:
            raise ValueError("unknown scenario")
        self.scenario, self.index = scenario, 0
        self.active, self.contained, self.skipped = True, False, 0

    def tick(self, at):
        if not self.active:
            return None
        rows = SCENARIOS[self.scenario]
        if self.index >= len(rows):
            self.active = False
            return None
        row = rows[self.index]
        self.index += 1
        return Signal(at, *row)

    def contain(self):
        if not self.active or self.contained:
            return False
        self.skipped = len(SCENARIOS[self.scenario]) - self.index
        self.active, self.contained = False, True
        return True
