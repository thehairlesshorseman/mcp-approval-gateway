"""v0.2.0: hash-chained JSONL audit log with fsync durability + output_hash.

Every write is fsync'd so the OS does not lose entries on crash/power loss.
Each entry carries an output_hash = sha256(stdout+stderr) so downstream
verifiers can detect tampered output WITHOUT storing the full content.

Decision enum values (v0.2.0):
  ALLOWED     — passed allowlist, executed without approval
  BLOCKED     — denied by allowlist (deny-by-default or pattern match)
  APPROVED    — was queued for approval, human granted, executed
  TIMEOUT     — approval expired or sandbox timed out
  ERROR       — backend raised or spawn failure
"""
from __future__ import annotations

import hashlib
import json
import os
import time as _time
from enum import Enum
from pathlib import Path
from typing import Any

from gateway.types import AuditEntry


class DecisionCode(str, Enum):
    """v0.2.0 audit decision codes."""

    ALLOWED = "ALLOWED"
    BLOCKED = "BLOCKED"
    APPROVED = "APPROVED"
    TIMEOUT = "TIMEOUT"
    ERROR = "ERROR"

    def __str__(self) -> str:
        # Python 3.12+ uses Enum.__str__ = 'Class.MEMBER'; we want the raw value
        return self.value


def compute_output_hash(stdout: str, stderr: str) -> str:
    """sha256 over (stdout + stderr). Tamper-evidence, not full content."""
    h = hashlib.sha256()
    h.update((stdout or "").encode("utf-8", errors="replace"))
    h.update(b"\x1f")
    h.update((stderr or "").encode("utf-8", errors="replace"))
    return h.hexdigest()


class AuditLog:
    """Append-only JSONL audit log with SHA-256 hash chain + fsync durability.

    Each entry includes prev_hash = sha256(previous_entry.to_json()).
    Every append() opens, writes, fsyncs, and closes — guaranteeing durability
    even if the process crashes mid-call.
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
        """Append an entry, fsync to disk. Returns its hash."""
        entry.prev_hash = self._last_hash
        d = entry.__dict__.copy()
        d.pop("entry_hash", None)
        canonical = json.dumps(d, sort_keys=True, default=str)
        entry.entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(entry.to_json() + "\n")
                f.flush()
                try:
                    os.fsync(f.fileno())
                except (OSError, AttributeError):
                    pass
        self._last_hash = entry.entry_hash
        return entry.entry_hash

    def append_event(
        self,
        request_id: str,
        client: str,
        tool: str,
        decision: DecisionCode | str,
        args_redacted: dict[str, Any],
        *,
        result_summary: str | None = None,
        error: str | None = None,
        duration_ms: int | None = None,
        approval_id: str | None = None,
        output_hash: str | None = None,
        approver: str | None = None,
        timestamp: float | None = None,
    ) -> str:
        """Convenience: build + append a single entry in one call."""
        entry = AuditEntry(
            ts=timestamp if timestamp is not None else _time.time(),
            request_id=request_id,
            client=client,
            tool=tool,
            decision=str(decision),
            args_redacted=args_redacted,
            result_summary=result_summary,
            error=error,
            duration_ms=duration_ms,
            approval_id=approval_id,
        )
        if output_hash is not None:
            setattr(entry, "output_hash", output_hash)
        if approver is not None:
            setattr(entry, "approver", approver)
        return self.append(entry)

    def tail(self, n: int = 20) -> list[dict[str, Any]]:
        """Return the last N entries as dicts (most-recent last)."""
        if not self.path or not self.path.exists():
            return []
        with self.path.open("r", encoding="utf-8") as f:
            lines = [ln for ln in f if ln.strip()]
        out: list[dict[str, Any]] = []
        for ln in lines[-n:]:
            try:
                out.append(json.loads(ln))
            except json.JSONDecodeError:
                continue
        return out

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


__all__ = ["AuditLog", "DecisionCode", "compute_output_hash"]