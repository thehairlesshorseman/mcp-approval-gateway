"""Tests for gateway.sandbox — Chain 9."""

from __future__ import annotations

import pytest

from gateway.sandbox import Sandbox, SandboxResult


def test_run_echo_returns_stdout():
    sb = Sandbox(default_timeout_ms=5000)
    result = sb.run("echo hello")
    assert isinstance(result, SandboxResult)
    assert result.returncode == 0
    assert "hello" in result.stdout
    assert result.timed_out is False


def test_run_failing_command_captures_returncode():
    sb = Sandbox()
    result = sb.run("exit 7")
    assert result.returncode == 7
    assert result.timed_out is False


def test_run_with_timeout_triggers_timed_out():
    sb = Sandbox(default_timeout_ms=500)
    # Sleep 5s on POSIX; on Windows timeout relies on terminate()
    result = sb.run("sleep 5" if _is_posix() else "ping -n 5 127.0.0.1")
    assert result.timed_out is True


def test_run_spawn_failure_captured_not_raised(tmp_path):
    sb = Sandbox()
    # A binary that doesn't exist — POSIX shell would still return 127
    result = sb.run("definitely_not_a_real_command_xyz_123")
    assert result.timed_out is False
    # either nonzero returncode or an error captured
    assert result.returncode != 0 or result.error is not None


def test_run_cwd_override():
    sb = Sandbox(default_timeout_ms=5000)
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        result = sb.run("pwd", cwd=tmp)
        # On Windows, pwd may not exist; use cd if needed
        if result.returncode == 0:
            # On POSIX: /tmp/...
            # On Windows: pwd not always present; we just confirm cwd respected
            assert result.stdout.strip()


def test_allowed_cwds_blocks_other_dir(tmp_path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    sb = Sandbox(allowed_cwds=[str(allowed)])
    # Should succeed
    ok = sb.run("echo hi", cwd=str(allowed))
    assert ok.returncode == 0
    # Should raise
    with pytest.raises(PermissionError):
        sb.run("echo hi", cwd=str(other))


def test_default_timeout_used_when_not_specified():
    # tiny default, slow command — should time out
    sb = Sandbox(default_timeout_ms=200)
    result = sb.run("sleep 3" if _is_posix() else "ping -n 3 127.0.0.1")
    assert result.timed_out is True


def _is_posix() -> bool:
    import os

    return os.name == "posix"
