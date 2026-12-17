"""Read-only directory metadata sensor. No process attribution or file contents."""
from pathlib import Path
from dataclasses import dataclass
import os
import stat
import time
from .engine import Signal

SUFFIXES = {".locked", ".encrypted", ".crypt", ".ransom"}
CANARY = "ransomwatch-canary.txt"

@dataclass(frozen=True)
class Metadata:
    size: int
    mtime_ns: int
    identity: tuple

@dataclass
class Snapshot:
    files: dict
    complete: bool
    error_count: int

def snapshot(root: Path, limit=5000) -> Snapshot:
    files, errors, visited = {}, 0, 0
    stack = [root]
    try:
        root_stat = root.lstat()
        if (not stat.S_ISDIR(root_stat.st_mode) or stat.S_ISLNK(root_stat.st_mode)
            or getattr(root_stat, "st_file_attributes", 0) & 0x400):
            return Snapshot({}, False, 1)
    except OSError:
        return Snapshot({}, False, 1)
    while stack:
        directory = stack.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    visited += 1
                    if visited > limit:
                        return Snapshot(files, False, errors + 1)
                    try:
                        # DirEntry.stat returns zero file IDs on Windows; use os.stat
                        # for stable identity-based rename correlation on both platforms.
                        st = os.stat(entry.path, follow_symlinks=False)
                        # Skip symlinks and Windows reparse points.
                        if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
                            continue
                        if stat.S_ISDIR(st.st_mode):
                            stack.append(Path(entry.path))
                        elif stat.S_ISREG(st.st_mode):
                            key = Path(entry.path).relative_to(root).as_posix()
                            files[key] = Metadata(st.st_size, st.st_mtime_ns, (st.st_dev, st.st_ino))
                    except OSError:
                        errors += 1
        except OSError:
            errors += 1
    return Snapshot(files, errors == 0, errors)

def diff(old: Snapshot, new: Snapshot, at: float) -> Signal:
    if not old.complete or not new.complete:
        return Signal(at, complete=False)
    a, b = old.files, new.files
    deleted, created = set(a) - set(b), set(b) - set(a)
    # Match a rename only when the same stable identity is unique on both sides.
    from collections import Counter
    old_counts = Counter(m.identity for m in a.values())
    new_counts = Counter(m.identity for m in b.values())
    dest = {b[k].identity: k for k in created if b[k].identity[1] and new_counts[b[k].identity] == 1}
    renames = {}
    for k in deleted:
        identity = a[k].identity
        if old_counts[identity] == 1 and identity in dest:
            renames[k] = dest[identity]
    removed = deleted - set(renames)
    additions = created - set(renames.values())
    changed = {k for k in set(a) & set(b) if a[k] != b[k]}
    suspicious = sum(Path(k).suffix.lower() in SUFFIXES for k in additions | set(renames.values()))
    canary = any(Path(k).name == CANARY for k in changed | deleted)
    return Signal(at, len(changed), len(renames), len(removed), len(additions), suspicious, canary)

class DirectorySensor:
    def __init__(self, root: Path):
        self.root = root.resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("select a directory")
        self.previous = snapshot(self.root)
        self.files = len(self.previous.files)

    def poll(self):
        current = snapshot(self.root)
        self.files = len(current.files)
        result = diff(self.previous, current, time.monotonic())
        self.previous = current
        return result
