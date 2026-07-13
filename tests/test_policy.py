"""v0.2.1: policy loader + command-policy semantics tests."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from gateway.policy import (
    CommandPolicy,
    DenyPattern,
    Policy,
    UnsafePatternError,
    load_default,
    load_policy,
    load_redaction_patterns,
)


def test_load_default_returns_v021_policy() -> None:
    pol = load_default()
    assert pol.version == "0.2.1"
    assert any(c.command == "ls" for c in pol.commands)
    assert any(c.command == "git" for c in pol.commands)


def test_load_default_has_deny_patterns() -> None:
    pol = load_default()
    assert any("rm" in d.pattern.pattern for d in pol.deny_commands)


def test_load_policy_from_explicit_path(tmp_path: Path) -> None:
    pol_path = tmp_path / "p.json"
    # v0.2.1: every command must have args_pattern
    pol_path.write_text(
        '{"version":"0.2.1","commands":[{"command":"foo","args_pattern":"^foo$"}],"deny":[]}',
        encoding="utf-8",
    )
    pol = load_policy(pol_path)
    assert pol.version == "0.2.1"
    assert pol.commands[0].command == "foo"


def test_is_allowed_simple_command() -> None:
    pol = load_default()
    # cat must be allowed with no args; ls must accept a path arg
    assert pol.is_allowed("cat", [])
    assert pol.is_allowed("ls", ["."])


def test_is_allowed_with_args_in_pattern() -> None:
    pol = load_default()
    assert pol.is_allowed("git", ["status"])
    assert pol.is_allowed("git", ["log", "--oneline"])
    assert not pol.is_allowed("git", ["push", "origin", "master"])
    assert not pol.is_allowed("git", ["rm"])


def test_is_allowed_unknown_command() -> None:
    pol = load_default()
    assert not pol.is_allowed("nmap", ["-sS"])


def test_is_denied_matches_deny_pattern() -> None:
    pol = Policy(
        commands=[CommandPolicy(command="cat", args_pattern=re.compile(r"^cat$"))],
        deny_commands=[DenyPattern(pattern=r"cat\s+/etc/shadow", reason="shadow")],
    )
    matched, reason = pol.is_denied("cat", ["/etc/shadow"])
    assert matched is True
    assert "shadow" in reason
    matched, _ = pol.is_denied("cat", ["/etc/hostname"])
    assert matched is False


def test_requires_approval_for_listed_command() -> None:
    pol = Policy(
        commands=[
            CommandPolicy(
                command="git",
                args_pattern=re.compile(r"^git$"),
                requires_approval=True,
            )
        ],
    )
    assert pol.requires_approval("git", []) is True


def test_requires_approval_false_when_not_listed() -> None:
    pol = Policy(
        commands=[CommandPolicy(command="ls", args_pattern=re.compile(r"^ls$"))],
    )
    assert pol.requires_approval("ls", []) is False


def test_summary_returns_dict() -> None:
    pol = load_default()
    s = pol.summary()
    assert s["version"] == "0.2.1"
    assert isinstance(s["commands"], list)
    assert isinstance(s["deny_patterns"], list)


def test_is_allowed_match_with_pattern() -> None:
    pol = Policy(
        commands=[
            CommandPolicy(
                command="git",
                args_pattern=re.compile(r"^git\s+(status|log)\b.*$"),
            )
        ]
    )
    assert pol.is_allowed("git", ["status"])
    assert pol.is_allowed("git", ["log", "--oneline"])
    # NOT in regex:
    assert not pol.is_allowed("git", ["push", "origin", "master"])


def test_load_redaction_patterns_returns_zero_when_missing(tmp_path: Path) -> None:
    count = load_redaction_patterns(tmp_path / "nope.json")
    assert count == 0


def test_empty_policy_allows_nothing() -> None:
    pol = Policy()
    assert not pol.is_allowed("ls", [])
    assert not pol.is_allowed("anything", [])


# ---- v0.2.1 hardening regression tests (curator item C4) ----


def test_policy_rejects_missing_args_pattern() -> None:
    """C4 (a): every command in v0.2.1 must have args_pattern."""
    pol_path = Path(__file__).parent.parent / "_tmp_no_args.json"
    pol_path.write_text(
        '{"version":"0.2.1","commands":[{"command":"echo"}],"deny":[]}',
        encoding="utf-8",
    )
    try:
        with pytest.raises(UnsafePatternError):
            load_policy(pol_path)
    finally:
        pol_path.unlink(missing_ok=True)


def test_policy_rejects_shell_metachar_in_pattern() -> None:
    """C4 (b): pattern containing literal `>` (after stripping regex syntax)
    is rejected."""
    pol_path = Path(__file__).parent.parent / "_tmp_meta.json"
    pol_path.write_text(
        '{"version":"0.2.1","commands":[{"command":"echo","args_pattern":"^echo .+ > .+$"}],"deny":[]}',
        encoding="utf-8",
    )
    try:
        with pytest.raises(UnsafePatternError):
            load_policy(pol_path)
    finally:
        pol_path.unlink(missing_ok=True)


def test_policy_blocks_echo_redirect_to_file() -> None:
    """C4 (a): `echo X > /etc/foo` must be blocked at policy level."""
    pol = load_default()
    assert not pol.is_allowed("echo", ["X > /etc/foo"])
    assert pol.is_allowed("echo", ["hello world"])


def test_policy_blocks_git_command_injection() -> None:
    """C4 (c): `git status ; rm -rf /` must NOT match the git pattern."""
    pol = load_default()
    # The `;` is rejected outright
    assert not pol.is_allowed("git", ["status", ";", "rm", "-rf", "/"])
    assert pol.is_allowed("git", ["status"])


def test_policy_blocks_ls_with_shell_metachars() -> None:
    """C4 (b): ls pattern should reject pipe, semicolon, etc."""
    pol = load_default()
    assert not pol.is_allowed("ls", ["-la", "|", "cat"])
    assert not pol.is_allowed("ls", ["$(rm -rf /)"])
    assert pol.is_allowed("ls", ["-la"])
