"""v0.2.0: subprocess sandbox with env scrubbing + cwd jail + timeout.

Key hardening vs v0.1.0:
  - env_passthrough: list of env var NAMES to forward; everything else is dropped.
    Default = {"PATH", "LANG", "LC_ALL", "TZ", "HOME", "TMPDIR", "TMP", "TEMP"}.
    AWS_*, GITHUB_*, GH_*, *_TOKEN, SECRET, KEY, PASSWORD are NEVER in default.
  - allowed_cwds: cwd MUST resolve to one of these, else PermissionError.
  - max_buffer_bytes: hard cap on combined stdout+stderr; truncation flagged.
  - Hard timeout via subprocess.Popen + signal/TerminateProcess.
"""
from __future__ import annotations

import os
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


DEFAULT_ENV_PASSTHROUGH = frozenset(
    {"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "HOME", "TMPDIR", "TMP", "TEMP"}
)


@dataclass
class SandboxResult:
    """Outcome of a single sandboxed command execution."""

    stdout: str
    stderr: str
    returncode: int
    duration_ms: int
    timed_out: bool = False
    error: str | None = None
    truncated: bool = False
    output_bytes: int = 0


class Sandbox:
    """Subprocess isolation with timeout, env scrubbing, cwd jail.

    env_passthrough:
        Only these env var NAMES are forwarded to the child. Everything else
        from os.environ is dropped. PATH is included by default for shell
        resolution. AWS_*, GITHUB_*, *_TOKEN, etc. are NEVER passed unless
        the operator explicitly opts in.

    allowed_cwds:
        If set, cwd MUST resolve to one of these. Otherwise run() raises
        PermissionError BEFORE spawning anything.

    max_buffer_bytes:
        Cap on combined stdout+stderr. If exceeded, output is truncated and
        truncated=True. Default 10 MiB.
    """

    KILL_GRACE_SECONDS = 5.0
    DEFAULT_MAX_BUFFER = 10 * 1024 * 1024  # 10 MiB

    def __init__(
        self,
        default_timeout_ms: int = 30000,
        default_cwd: str | None = None,
        allowed_cwds: Optional[list[str]] = None,
        env_passthrough: Optional[list[str]] = None,
        max_buffer_bytes: int = DEFAULT_MAX_BUFFER,
    ) -> None:
        self.default_timeout_ms = default_timeout_ms
        self.default_cwd = default_cwd
        self.allowed_cwds = allowed_cwds
        self.env_passthrough = (
            frozenset(env_passthrough) if env_passthrough else DEFAULT_ENV_PASSTHROUGH
        )
        self.max_buffer_bytes = max_buffer_bytes

    def run(
        self,
        command: str,
        *,
        timeout_ms: int | None = None,
        cwd: str | None = None,
        env: Optional[dict[str, str]] = None,
    ) -> SandboxResult:
        """Execute command with timeout + env scrub + cwd jail."""
        effective_timeout_ms = (
            timeout_ms if timeout_ms is not None else self.default_timeout_ms
        )
        effective_cwd = cwd if cwd is not None else self.default_cwd
        effective_cwd = self._enforce_cwd(effective_cwd)
        effective_env = self._scrub_env(env)

        started = time.monotonic()
        try:
            proc = subprocess.Popen(
                command,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=effective_cwd,
                text=True,
                env=effective_env,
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
            truncated, out_bytes, stdout, stderr = self._cap_output(stdout, stderr)
            return SandboxResult(
                stdout=stdout,
                stderr=stderr,
                returncode=proc.returncode,
                duration_ms=duration_ms,
                timed_out=False,
                truncated=truncated,
                output_bytes=out_bytes,
            )
        except subprocess.TimeoutExpired:
            return self._handle_timeout(proc, started)

    def _scrub_env(self, explicit_env: Optional[dict[str, str]]) -> dict[str, str]:
        if explicit_env is not None:
            return dict(explicit_env)
        return {k: v for k, v in os.environ.items() if k in self.env_passthrough}

    def _cap_output(self, stdout: str, stderr: str) -> tuple[bool, int, str, str]:
        out_bytes = len((stdout or "").encode("utf-8")) + len(
            (stderr or "").encode("utf-8")
        )
        if out_bytes <= self.max_buffer_bytes:
            return False, out_bytes, stdout or "", stderr or ""
        budget = self.max_buffer_bytes
        if stdout:
            stdout_bytes = stdout.encode("utf-8")
            if len(stdout_bytes) > budget:
                stdout = stdout_bytes[:budget].decode("utf-8", errors="replace")
                return True, self.max_buffer_bytes, stdout, ""
            stdout = stdout_bytes.decode("utf-8", errors="replace")
            budget -= len(stdout_bytes)
        else:
            stdout = ""
        if stderr:
            stderr_bytes = stderr.encode("utf-8")
            keep = min(len(stderr_bytes), budget)
            stderr = stderr_bytes[:keep].decode("utf-8", errors="replace")
        else:
            stderr = ""
        return True, self.max_buffer_bytes, stdout, stderr

    def _handle_timeout(self, proc: subprocess.Popen, started: float) -> SandboxResult:
        try:
            proc.terminate()
            try:
                stdout, stderr = proc.communicate(timeout=self.KILL_GRACE_SECONDS)
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout, stderr = proc.communicate(timeout=2.0)
            duration_ms = int((time.monotonic() - started) * 1000)
            truncated, out_bytes, stdout, stderr = self._cap_output(stdout, stderr)
            return SandboxResult(
                stdout=stdout or "",
                stderr=(stderr or "") + "\n[sandbox] killed after timeout",
                returncode=proc.returncode if proc.returncode is not None else -1,
                duration_ms=duration_ms,
                timed_out=True,
                truncated=truncated,
                output_bytes=out_bytes,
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
        if self.allowed_cwds is None:
            return cwd
        if cwd is None:
            return cwd
        abs_cwd = str(Path(cwd).resolve())
        for allowed in self.allowed_cwds:
            try:
                if Path(abs_cwd) == Path(allowed).resolve():
                    return abs_cwd
            except OSError:
                continue
        raise PermissionError(f"cwd {cwd!r} not in allowed_cwds {self.allowed_cwds!r}")


__all__ = ["Sandbox", "SandboxResult", "DEFAULT_ENV_PASSTHROUGH"]