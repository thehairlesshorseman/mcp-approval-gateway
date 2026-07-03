"""v0.2.0: policy loader + command-policy semantics tests."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from gateway.policy import (
    CommandPolicy,
    DenyPattern,
    Policy,
    load_default,
    load_policy,
    load_redaction_patterns,
)


def test_load_default_returns_v020_policy() -> None:
    pol = load_default()
    assert pol.version == "0.2.0"
    assert any(c.command == "ls" for c in pol.commands)
    assert any(c.command == "git" for c in pol.commands)


def test_load_default_has_deny_patterns() -> None:
    pol = load_default()
    assert any("rm" in d.pattern.pattern for d in pol.deny_commands)


def test_load_policy_from_explicit_path(tmp_path: Path) -> None:
    pol_path = tmp_path / "p.json"
    pol_path.write_text(
        '{"version":"0.2.0","commands":[{"command":"foo","description":"f"}],"deny":[]}',
        encoding="utf-8",
    )
    pol = load_policy(pol_path)
    assert pol.version == "0.2.0"
    assert pol.commands[0].command == "foo"


def test_is_allowed_simple_command() -> None:
    pol = load_default()
    assert pol.is_allowed("ls", [])
    assert pol.is_allowed("cat", [])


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
        commands=[CommandPolicy(command="cat", description="x")],
        deny_commands=[DenyPattern(pattern=r"cat\s+/etc/shadow", reason="shadow")],
    )
    matched, reason = pol.is_denied("cat", ["/etc/shadow"])
    assert matched is True
    assert "shadow" in reason
    matched, _ = pol.is_denied("cat", ["/etc/hostname"])
    assert matched is False


def test_requires_approval_for_listed_command() -> None:
    pol = Policy(
        commands=[CommandPolicy(command="git", description="x", requires_approval=True)],
    )
    assert pol.requires_approval("git", []) is True


def test_requires_approval_false_when_not_listed() -> None:
    pol = Policy(commands=[CommandPolicy(command="ls", description="x")])
    assert pol.requires_approval("ls", []) is False


def test_summary_returns_dict() -> None:
    pol = load_default()
    s = pol.summary()
    assert s["version"] == "0.2.0"
    assert isinstance(s["commands"], list)
    assert isinstance(s["deny_patterns"], list)


def test_is_allowed_match_with_pattern() -> None:
    pol = Policy(
        commands=[
            CommandPolicy(
                command="git",
                args_pattern=re.compile(r"\bgit\b\s+(status|log)\b"),
            )
        ]
    )
    assert pol.is_allowed("git", ["status"])
    assert pol.is_allowed("git", ["log", "--oneline"])
    # NOT in regex:
    assert not pol.is_allowed("git", ["push", "origin", "master"])


def test_load_redaction_patterns_returns_zero_when_missing(tmp_path: Path) -> None:
    # No file at path → 0 (matches implementation that returns int count)
    count = load_redaction_patterns(tmp_path / "nope.json")
    assert count == 0


def test_empty_policy_allows_nothing() -> None:
    pol = Policy()
    assert not pol.is_allowed("ls", [])
    assert not pol.is_allowed("anything", [])