"""Chain 9: subprocess sandbox with timeout enforcement and signal-based kill.

The whole point: shell.exec goes through here so we can kill runaway commands,
restrict working directories, and audit cleanly. We never raise on subprocess
errors — everything is captured in SandboxResult so the upstream layer can
audit + respond without try/except gymnastics.
"""

from __future__ import annotations

import os
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass
class SandboxResult:
    """Outcome of a single sandboxed command execution."""

    stdout: str
    stderr: str
    returncode: int
    duration_ms: int
    timed_out: bool = False
    error: str | None = None  # captured exception message, if any


class Sandbox:
    """Subprocess isolation with timeout + signal-based termination.

    On timeout: terminate() → wait 5s → kill(). Cross-platform via
    subprocess.Popen (terminate()/kill() work on both Windows and POSIX).
    """

    KILL_GRACE_SECONDS = 5.0

    def __init__(
        self,
        default_timeout_ms: int = 30000,
        default_cwd: str | None = None,
        allowed_cwds: Optional[list[str]] = None,
    ) -> None:
        self.default_timeout_ms = default_timeout_ms
        self.default_cwd = default_cwd
        self.allowed_cwds = allowed_cwds

    def run(
        self,
        command: str,
        *,
        timeout_ms: int | None = None,
        cwd: str | None = None,
    ) -> SandboxResult:
        """Execute command with timeout enforcement. Never raises on subprocess errors."""
        effective_timeout_ms = timeout_ms if timeout_ms is not None else self.default_timeout_ms
        effective_cwd = cwd if cwd is not None else self.default_cwd
        effective_cwd = self._enforce_cwd(effective_cwd)

        started = time.monotonic()
        try:
            proc = subprocess.Popen(
                command,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=effective_cwd,
                text=True,
                env=os.environ.copy(),
            )
        except Exception as exc:  # noqa: BLE001
            duration_ms = int((time.monotonic() - started) * 1000)
            return SandboxResult(
                stdout="",
                stderr="",
                returncode=-1,
                duration_ms=duration_ms,
                timed_out=False,
                error=f"failed to spawn: {exc}",
            )

        try:
            stdout, stderr = proc.communicate(timeout=effective_timeout_ms / 1000.0)
            duration_ms = int((time.monotonic() - started) * 1000)
            return SandboxResult(
                stdout=stdout or "",
                stderr=stderr or "",
                returncode=proc.returncode,
                duration_ms=duration_ms,
                timed_out=False,
            )
        except subprocess.TimeoutExpired:
            return self._handle_timeout(proc, started)

    def _handle_timeout(self, proc: subprocess.Popen, started: float) -> SandboxResult:
        """SIGTERM → grace period → SIGKILL. Capture whatever output we got."""
        try:
            proc.terminate()
            try:
                stdout, stderr = proc.communicate(timeout=self.KILL_GRACE_SECONDS)
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout, stderr = proc.communicate(timeout=2.0)
            duration_ms = int((time.monotonic() - started) * 1000)
            return SandboxResult(
                stdout=stdout or "",
                stderr=(stderr or "") + "\n[sandbox] killed after timeout",
                returncode=proc.returncode if proc.returncode is not None else -1,
                duration_ms=duration_ms,
                timed_out=True,
            )
        except Exception as exc:  # noqa: BLE001
            duration_ms = int((time.monotonic() - started) * 1000)
            return SandboxResult(
                stdout="",
                stderr=f"sandbox error during kill: {exc}",
                returncode=-1,
                duration_ms=duration_ms,
                timed_out=True,
                error=str(exc),
            )

    def _enforce_cwd(self, cwd: str | None) -> str | None:
        """If allowed_cwds configured, validate the cwd against the allowlist."""
        if self.allowed_cwds is None:
            return cwd
        if cwd is None:
            return cwd  # No explicit cwd — pass through (no constraint applies)
        abs_cwd = str(Path(cwd).resolve())
        for allowed in self.allowed_cwds:
            try:
                if Path(abs_cwd) == Path(allowed).resolve():
                    return abs_cwd
            except OSError:
                continue
        raise PermissionError(f"cwd {cwd!r} not in allowed_cwds {self.allowed_cwds!r}")


__all__ = ["Sandbox", "SandboxResult"]
