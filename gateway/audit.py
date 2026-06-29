"""Chain 7: hash-chained JSONL audit log.

Implemented inline (chain 7 is small enough to do myself while agents cook).
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from gateway.types import AuditEntry


class AuditLog:
    """Append-only JSONL audit log with SHA-256 hash chain for tamper-evidence.

    Each entry includes prev_hash = sha256(previous_entry.to_json()).
    Verify integrity by replaying and comparing hashes.
    """

    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path) if path else None
        self._last_hash: str = ""
        self._load_last_hash()

    def _load_last_hash(self) -> None:
        if self.path and self.path.exists():
            with self.path.open("r", encoding="utf-8") as f:
                last_line = ""
                for line in f:
                    if line.strip():
                        last_line = line
                if last_line:
                    try:
                        last = json.loads(last_line)
                        self._last_hash = last.get("entry_hash", "")
                    except json.JSONDecodeError:
                        self._last_hash = ""

    def append(self, entry: AuditEntry) -> str:
        """Append an entry. Returns its hash."""
        entry.prev_hash = self._last_hash
        # Build canonical form WITHOUT entry_hash so verify can recompute it
        # the same way after popping the stored hash. (to_json() would
        # include entry_hash's default "" value, which would diverge from
        # the verify-side recompute.)
        d = entry.__dict__.copy()
        d.pop("entry_hash", None)
        canonical = json.dumps(d, sort_keys=True, default=str)
        entry.entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(entry.to_json() + "\n")
                f.flush()
        self._last_hash = entry.entry_hash
        return entry.entry_hash

    def verify(self) -> tuple[bool, int]:
        """Replay the log and verify the hash chain. Returns (ok, count)."""
        if not self.path or not self.path.exists():
            return True, 0
        prev_hash = ""
        count = 0
        with self.path.open("r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                entry = json.loads(line)
                stored_hash = entry.pop("entry_hash", "")
                expected = hashlib.sha256(
                    json.dumps(entry, sort_keys=True, default=str).encode("utf-8")
                ).hexdigest()
                if stored_hash != expected or entry.get("prev_hash") != prev_hash:
                    return False, count
                prev_hash = stored_hash
                count += 1
        return True, count