import unittest
from ransomwatch.engine import Detector, Signal
from ransomwatch.lab import Lab, SCENARIOS
from ransomwatch.service import Service
from ransomwatch.audit import Ledger, verify

class DetectionTests(unittest.TestCase):
    def test_normal(self):
        self.assertEqual(Detector().add(Signal(1, 2)).severity, "normal")

    def test_volume_alone_not_critical(self):
        self.assertEqual(Detector().add(Signal(1, 10000)).score, 30)

    def test_correlated_burst(self):
        finding = Detector().add(Signal(1, 20, 12, 3, 0, 8, True))
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.score, 100)
        self.assertTrue(finding.complete)
        self.assertEqual(len(finding.evidence), 5)

    def test_expiry(self):
        detector = Detector()
        detector.add(Signal(0, 24, 10, 0, 0, 8, True))
        self.assertEqual(detector.add(Signal(10)).score, 0)

    def test_out_of_order(self):
        detector = Detector()
        detector.add(Signal(2))
        with self.assertRaises(ValueError):
            detector.add(Signal(1))

    def test_invalid_counts(self):
        for args in [(1,-1), (1,0,0,0,0,1), (float("nan"),0), (1,True)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                Signal(*args)

    def test_incomplete(self):
        finding = Detector().add(Signal(1, 50, 20, 0, 0, 10, True, False))
        self.assertFalse(finding.complete)
        self.assertIn("incomplete", finding.recommendation)

    def test_ledger_integrity(self):
        ledger = Ledger(limit=2)
        for i in range(4):
            ledger.append({"type":"event","value":i})
        report = ledger.export()
        self.assertTrue(verify(report))
        self.assertEqual(report["dropped"], 2)
        report["records"][0]["value"] = -1
        self.assertFalse(verify(report))

class ContainmentTests(unittest.TestCase):
    def test_synthetic_containment(self):
        s = Service()
        s.start("ransomware")
        for i in range(1,10):
            event = s.lab.tick(i)
            if event:
                s.accept("lab", event)
        self.assertTrue(s.lab.contained)
        self.assertEqual(s.lab.skipped, 3)
        self.assertTrue(verify(s.report()))
        self.assertTrue(any(row["type"] == "simulated_containment" for row in s.report()["records"]))

    def test_backup_does_not_contain(self):
        s = Service()
        s.start("backup")
        for i in range(1,10):
            event = s.lab.tick(i)
            if event: s.accept("lab", event)
        self.assertFalse(s.lab.contained)
        self.assertEqual(s.incidents["lab"], 0)

    def test_live_never_contains(self):
        s = Service()
        s.start("normal")
        s.accept("live", Signal(1,50,20,0,0,10,True))
        self.assertFalse(s.lab.contained)
        self.assertTrue(s.lab.active)
        self.assertEqual(s.incidents["live"], 1)

    def test_policy_disabled(self):
        s = Service()
        s.set_auto(False)
        s.start("ransomware")
        for i in range(1,10):
            event = s.lab.tick(i)
            if event: s.accept("lab",event)
        self.assertFalse(s.lab.contained)
        self.assertGreater(s.incidents["lab"], 0)

    def test_incomplete_cannot_contain(self):
        s = Service()
        s.start("ransomware")
        s.accept("lab", Signal(1,50,20,0,0,10,True,False))
        self.assertFalse(s.lab.contained)

    def test_invalid_scenario(self):
        with self.assertRaises(ValueError): Lab().start("not-real")

    def test_concurrent_scenario_rejected(self):
        s = Service()
        s.start("normal")
        with self.assertRaises(ValueError): s.start("backup")

if __name__ == "__main__": unittest.main()
