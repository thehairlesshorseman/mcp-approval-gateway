"""Tests for gateway.allowlist — Chain 6."""

from __future__ import annotations

from gateway.allowlist import Allowlist
from gateway.catalog import Catalog
from gateway.types import CallContext, Decision


def _ctx(tool: str, args: dict) -> CallContext:
    return CallContext(client="test", tool=tool, args=args)


def test_unknown_tool_is_denied(catalog_path):
    cat = Catalog(catalog_path)
    cat.load()
    alw = Allowlist(cat)
    v = alw.evaluate(_ctx("does.not.exist", {}))
    assert v.decision == Decision.DENY


def test_deny_command_pattern_deny_beats_allow(catalog_path):
    cat = Catalog(catalog_path)
    cat.load()
    alw = Allowlist(cat)
    v = alw.evaluate(_ctx("shell.dangerous", {"command": "rm -rf /"}))
    assert v.decision == Decision.DENY
    assert "deny" in v.reason.lower()


def test_allow_list_blocks_unmatched_value(catalog_path):
    """fs.read in fixture has allow=[*.txt, *.md]; a non-matching path is denied."""
    cat = Catalog(catalog_path)
    cat.load()
    alw = Allowlist(cat)
    v = alw.evaluate(_ctx("fs.read", {"path": "/etc/passwd"}))
    assert v.decision == Decision.DENY


def test_allow_list_permits_matching_value(catalog_path):
    cat = Catalog(catalog_path)
    cat.load()
    alw = Allowlist(cat)
    v = alw.evaluate(_ctx("fs.read", {"path": "/tmp/note.md"}))
    assert v.decision == Decision.ALLOW


def test_shell_echo_passes(catalog_path):
    """shell.echo is non-critical, no requires_approval, allow=[*]."""
    cat = Catalog(catalog_path)
    cat.load()
    alw = Allowlist(cat)
    v = alw.evaluate(_ctx("shell.echo", {"command": "echo hi"}))
    assert v.decision == Decision.ALLOW


def test_deny_arg_pattern_deny_beats_allow(catalog_path):
    """fs.write fixture has deny=[*.env, *secret*]."""
    cat = Catalog(catalog_path)
    cat.load()
    alw = Allowlist(cat)
    v = alw.evaluate(_ctx("fs.write", {"path": "/tmp/secret.txt", "content": "x"}))
    assert v.decision == Decision.DENY


def test_fs_write_requires_approval(catalog_path):
    """fs.write has requires_approval=true with safe args."""
    cat = Catalog(catalog_path)
    cat.load()
    alw = Allowlist(cat)
    v = alw.evaluate(_ctx("fs.write", {"path": "/tmp/ok.txt", "content": "x"}))
    assert v.decision == Decision.APPROVE_REQUIRED
