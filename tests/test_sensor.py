import os
import tempfile
import unittest
from pathlib import Path
from ransomwatch.sensor import snapshot, diff, CANARY

class SensorTests(unittest.TestCase):
    def test_diff_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            file = root / "file.txt"
            file.write_text("a")
            old = snapshot(root)
            file.write_text("longer string")
            (root / "new.txt").write_text("a")
            result = diff(old, snapshot(root), 1)
            self.assertEqual(result.changed, 1)
            self.assertEqual(result.created, 1)

    def test_rename(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            file = root / "a.txt"; file.write_text("test")
            old = snapshot(root)
            file.rename(root / "a.locked")
            result = diff(old, snapshot(root), 1)
            self.assertEqual(result.renamed, 1)
            self.assertEqual(result.suspicious_suffix, 1)
            self.assertEqual(result.removed, 0)

    def test_canary(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            file = root / CANARY; file.write_text("marker")
            old = snapshot(root); file.unlink()
            self.assertTrue(diff(old, snapshot(root), 1).canary_changed)

    def test_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a").touch(); (root / "b").touch()
            partial = snapshot(root, limit=1)
            self.assertFalse(partial.complete)
            result = diff(snapshot(root), partial, 1)
            self.assertFalse(result.complete)
            self.assertEqual(result.removed, 0)

    def test_root_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertFalse(snapshot(Path(directory) / "missing").complete)

    def test_symlink_not_scanned(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as other:
            root = Path(directory)
            (Path(other) / "private.txt").touch()
            try: (root / "link").symlink_to(other, target_is_directory=True)
            except (OSError, NotImplementedError): self.skipTest("symlink creation unavailable")
            self.assertEqual(snapshot(root).files, {})

if __name__ == "__main__": unittest.main()
