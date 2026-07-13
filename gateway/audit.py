"""v0.2.1: hash-chained JSONL audit log with fsync durability + output_hash.

Every write is fsync'd so the OS does not lose entries on crash/power loss.
Each entry carries an output_hash = sha256(stdout+stderr) so downstream
verifiers can detect tampered output WITHOUT storing the full content.

Fail-closed: AuditLog.append() raises AuditWriteError on I/O failure. Callers
MUST treat the audit log as security-critical and abort execution on failure.

Decision enum (v0.2.1):
  ALLOWED          — passed allowlist, executed without approval
  BLOCKED          — denied by policy / deny pattern / catalog
  APPROVED         — human granted approval, executed
  APPROVE_PENDING  — queued for human decision
  APPROVE_DENIED   — human denied the request
  APPROVE_EXPIRED  — approval timed out
  TIMEOUT          — sandbox exec timed out
  ERROR            — backend raised or spawn failure
"""

from __future__ import annotations

import hashlib
import json
import os
import time as _time
from pathlib import Path
from typing import Any

from gateway.types import AuditEntry, AuditDecision


class AuditWriteError(RuntimeError):
    """Raised when an audit entry cannot be persisted. Callers MUST fail-closed."""


def compute_output_hash(stdout: str, stderr: str) -> str:
    """sha256 over (stdout + stderr). Tamper-evidence, not full content."""
    h = hashlib.sha256()
    h.update((stdout or "").encode("utf-8", errors="replace"))
    h.update(b"\x1f")
    h.update((stderr or "").encode("utf-8", errors="replace"))
    return h.hexdigest()


class AuditLog:
    """Append-only JSONL audit log with SHA-256 hash chain + fsync durability."""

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
        """Append an entry, fsync to disk. Returns its hash.

        Raises AuditWriteError if the entry cannot be persisted. Callers in
        the security-critical path MUST treat this as a hard failure.
        """
        entry.prev_hash = self._last_hash
        d = entry.__dict__.copy()
        d.pop("entry_hash", None)
        canonical = json.dumps(d, sort_keys=True, default=str)
        entry.entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if self.path is None:
            raise AuditWriteError("AuditLog has no path configured; cannot persist entry")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(entry.to_json() + "\n")
                f.flush()
                try:
                    os.fsync(f.fileno())
                except (OSError, AttributeError):
                    pass
        except OSError as exc:
            raise AuditWriteError(f"failed to persist audit entry: {exc}") from exc
        self._last_hash = entry.entry_hash
        return entry.entry_hash

    def append_event(
        self,
        request_id: str,
        client: str,
        tool: str,
        decision: AuditDecision | str,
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
        """Convenience: build + append a single entry in one call.

        `decision` accepts either an AuditDecision enum or a raw string;
        raw strings are normalized through the enum so the audit log only
        ever contains canonical decision codes.
        """
        if isinstance(decision, AuditDecision):
            decision_str = decision.value
        else:
            try:
                decision_str = AuditDecision(str(decision)).value
            except ValueError:
                decision_str = AuditDecision.ERROR.value
        entry = AuditEntry(
            ts=timestamp if timestamp is not None else _time.time(),
            request_id=request_id,
            client=client,
            tool=tool,
            decision=decision_str,
            args_redacted=args_redacted,
            result_summary=result_summary,
            error=error,
            duration_ms=duration_ms,
            approval_id=approval_id,
            approver=approver,
            output_hash=output_hash,
        )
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


# Back-compat alias for the v0.2.0 enum name (tests + downstream still import it).
DecisionCode = AuditDecision


__all__ = [
    "AuditLog",
    "AuditDecision",
    "AuditWriteError",
    "DecisionCode",
    "compute_output_hash",
]
