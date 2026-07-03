"""v0.2.0: command allowlist policy loader.

Loads a JSON policy file with shape:
    {
      "version": "0.2.0",
      "commands": [{"command": str, "args_pattern"?: regex_str,
                    "requires_approval"?: bool, "description"?: str}, ...],
      "deny_commands": [{"pattern": regex_str, "reason": str}, ...]
    }

Semantics:
  - allowlist_only: command MUST appear in `commands` to be ALLOWED.
  - deny_commands: checked first; if matched, DENY even if command is allowed.
  - args_pattern: regex matched against the FULL command line (joined args).
  - requires_approval: command allowed but flagged for out-of-band approval.

This module is independent of the existing per-tool Catalog allowlist — it
acts as a SITE-WIDE baseline before per-tool policy is consulted.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional


@dataclass
class CommandPolicy:
    command: str
    args_pattern: Optional[re.Pattern[str]] = None
    requires_approval: bool = False
    description: str = ""


@dataclass
class DenyPattern:
    pattern: re.Pattern[str]
    reason: str = ""

    def __post_init__(self) -> None:
        # Accept raw string patterns from user code and JSON loaders.
        if isinstance(self.pattern, str):
            object.__setattr__(self, "pattern", re.compile(self.pattern))


@dataclass
class Policy:
    """Loaded policy document."""

    version: str = "0.2.0"
    commands: list[CommandPolicy] = field(default_factory=list)
    deny_commands: list[DenyPattern] = field(default_factory=list)
    source_path: Optional[Path] = None

    # ---------- core API ----------

    def is_allowed(self, command: str, args: list[str] | None = None) -> bool:
        """Return True iff the command is in the allowlist AND args pattern matches."""
        full_cmd = command if not args else " ".join([command, *args])
        for cp in self.commands:
            if cp.command == command:
                if cp.args_pattern is None:
                    return True
                if cp.args_pattern.search(full_cmd):
                    return True
        return False

    def requires_approval(self, command: str, args: list[str] | None = None) -> bool:
        """Return True iff command is allowed but flagged requires_approval."""
        full_cmd = command if not args else " ".join([command, *args])
        for cp in self.commands:
            if cp.command == command:
                if cp.requires_approval and (
                    cp.args_pattern is None or cp.args_pattern.search(full_cmd)
                ):
                    return True
        return False

    def is_denied(self, command: str, args: list[str] | None = None) -> tuple[bool, str]:
        """Check deny patterns; return (matched, reason)."""
        full_cmd = command if not args else " ".join([command, *args])
        for dp in self.deny_commands:
            if dp.pattern.search(full_cmd):
                return True, dp.reason or f"matches deny pattern {dp.pattern.pattern}"
        return False, ""

    def summary(self) -> dict:
        """Return a JSON-friendly summary for the policy_list tool."""
        return {
            "version": self.version,
            "source": str(self.source_path) if self.source_path else None,
            "commands": [
                {
                    "command": c.command,
                    "args_pattern": c.args_pattern.pattern if c.args_pattern else None,
                    "requires_approval": c.requires_approval,
                    "description": c.description,
                }
                for c in self.commands
            ],
            "deny_patterns": [
                {"pattern": d.pattern.pattern, "reason": d.reason}
                for d in self.deny_commands
            ],
        }


# ---------- loaders ----------


def load_policy(path: Path | str | None = None) -> Policy:
    """Load policy from a JSON file. Returns empty Policy if path is None."""
    if path is None:
        return Policy()
    p = Path(path)
    if not p.exists():
        return Policy(source_path=p)
    data = json.loads(p.read_text(encoding="utf-8"))
    return _parse_policy(data, source_path=p)


def _parse_policy(data: dict, *, source_path: Optional[Path] = None) -> Policy:
    commands: list[CommandPolicy] = []
    for c in data.get("commands", []):
        cmd = c.get("command")
        if not cmd:
            continue
        ap = c.get("args_pattern")
        compiled = re.compile(ap) if ap else None
        commands.append(
            CommandPolicy(
                command=cmd,
                args_pattern=compiled,
                requires_approval=bool(c.get("requires_approval", False)),
                description=c.get("description", ""),
            )
        )

    deny: list[DenyPattern] = []
    for d in data.get("deny_commands", []):
        pat = d.get("pattern")
        if not pat:
            continue
        deny.append(DenyPattern(pattern=re.compile(pat), reason=d.get("reason", "")))

    return Policy(
        version=data.get("version", "0.2.0"),
        commands=commands,
        deny_commands=deny,
        source_path=source_path,
    )


def default_policy_path() -> Path:
    """Path to the bundled default.json (relative to repo root)."""
    return Path(__file__).resolve().parent.parent / "policy" / "default.json"


def load_default() -> Policy:
    """Convenience: load policy/default.json from the repo root."""
    return load_policy(default_policy_path())


def load_redaction_patterns(path: Path | str | None = None) -> int:
    """Load custom redaction patterns from policy/redaction.json.

    Returns the number of patterns registered. Falls back to 0 if file missing.
    """
    from gateway.redaction import register_custom_pattern

    p = Path(path) if path else Path(__file__).resolve().parent.parent / "policy" / "redaction.json"
    if not p.exists():
        return 0
    data = json.loads(p.read_text(encoding="utf-8"))
    count = 0
    for entry in data.get("patterns", []):
        pat = entry.get("pattern")
        typ = entry.get("type", "CUSTOM")
        if not pat:
            continue
        try:
            register_custom_pattern(pat, typ)
            count += 1
        except re.error:
            continue
    return count


__all__ = [
    "Policy",
    "CommandPolicy",
    "DenyPattern",
    "load_policy",
    "default_policy_path",
    "load_default",
    "load_redaction_patterns",
]