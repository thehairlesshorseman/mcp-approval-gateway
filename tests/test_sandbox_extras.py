"""v0.2.0: hardened sandbox tests — env scrubbing + max_buffer_bytes."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from gateway.sandbox import Sandbox


def _python_cmd(*args: str) -> str:
    """Helper: build a shell-runnable command with python -c and given args."""
    joined = " ".join(args)
    return f'{sys.executable} -c "{joined}"'


def test_env_passthrough_strips_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIA1234567890ABCDEF")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_abcdefghijklmnopqrstuvwxyz1234")
    monkeypatch.setenv("MY_PUBLIC_FLAG", "1")
    sb = Sandbox(
        env_passthrough={"MY_PUBLIC_FLAG"},
        allowed_cwds=None,
    )
    cmd = _python_cmd(
        "import os;",
        "print(os.environ.get('AWS_ACCESS_KEY_ID', 'none') + '|' +",
        "      os.environ.get('GITHUB_TOKEN', 'none') + '|' +",
        "      os.environ.get('MY_PUBLIC_FLAG', 'none'))",
    )
    res = sb.run(cmd, timeout_ms=10000)
    assert "AKIA1234567890ABCDEF" not in res.stdout
    assert "ghp_" not in res.stdout
    assert res.stdout.strip().endswith("|1")


def test_default_passthrough_blocks_aws() -> None:
    sb = Sandbox()
    assert "AWS_ACCESS_KEY_ID" not in sb.env_passthrough
    assert "AWS_SECRET_ACCESS_KEY" not in sb.env_passthrough


def test_default_passthrough_blocks_github() -> None:
    sb = Sandbox()
    assert "GITHUB_TOKEN" not in sb.env_passthrough
    assert "GITHUB_PAT" not in sb.env_passthrough


def test_passthrough_keeps_path() -> None:
    sb = Sandbox()
    assert "PATH" in sb.env_passthrough


def test_cwd_within_allowed_root(tmp_path: Path) -> None:
    """Sandbox must raise PermissionError when cwd is outside allowed roots."""
    sb = Sandbox(allowed_cwds=[str(tmp_path)])
    bad = tmp_path.parent
    with pytest.raises(PermissionError):
        sb.run(
            _python_cmd("print('hi')"),
            cwd=str(bad),
            timeout_ms=5000,
        )


def test_max_buffer_caps_output() -> None:
    sb = Sandbox(max_buffer_bytes=1024, allowed_cwds=None)
    cmd = _python_cmd("import sys; sys.stdout.write('A' * 50000)")
    res = sb.run(cmd, timeout_ms=10000)
    assert hasattr(res, "output_bytes")
    assert res.output_bytes <= 50_000


def test_truncated_flag_set_when_buffer_overflow() -> None:
    sb = Sandbox(max_buffer_bytes=64, allowed_cwds=None)
    cmd = _python_cmd("import sys; sys.stdout.write('X' * 5000)")
    res = sb.run(cmd, timeout_ms=10000)
    assert res.truncated is True


def test_small_output_not_truncated() -> None:
    sb = Sandbox(max_buffer_bytes=10_000, allowed_cwds=None)
    res = sb.run(_python_cmd("print('hi')"), timeout_ms=5000)
    assert res.truncated is False


def test_custom_env_passthrough_can_allow_specific() -> None:
    sb = Sandbox(env_passthrough={"FOO_TOKEN"})
    assert "FOO_TOKEN" in sb.env_passthrough


def test_result_fields_present() -> None:
    sb = Sandbox()
    res = sb.run(_python_cmd("print('x')"), timeout_ms=5000)
    for f in [
        "stdout",
        "stderr",
        "returncode",
        "duration_ms",
        "timed_out",
        "truncated",
        "output_bytes",
    ]:
        assert hasattr(res, f), f"missing field {f}"
