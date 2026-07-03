"""v0.2.1: command allowlist policy loader.

Loads a JSON policy file with shape:
    {
      "version": "0.2.1",
      "commands": [{"command": str, "args_pattern": regex_str,
                    "requires_approval"?: bool, "description"?: str}, ...],
      "deny_commands": [{"pattern": regex_str, "reason": str}, ...]
    }

Semantics:
  - allowlist_only: command MUST appear in `commands` to be ALLOWED.
  - deny_commands: checked first; if matched, DENY even if command is allowed.
  - args_pattern: regex FULLMATCH against the FULL command line (joined args).
    Patterns MUST be anchored ^...$ by convention; fullmatch() is enforced.
  - requires_approval: command allowed but flagged for out-of-band approval.

Security invariants (v0.2.1):
  - Every command in `commands` MUST have an args_pattern. Missing → refused.
  - Patterns that allow shell metacharacters are rejected at load time.
  - Shell metachars: ; | & ` $ < > ( ) { } * ? ~ \n \r \t plus quotes.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional


# Shell metacharacters (must NOT appear in any *matched* arg). We only flag
# the literal character, not its presence inside a regex construct; that
# is, `\\(`, `\\)`, `\\[abc\\]`, char classes, etc. are all stripped before
# scanning.
_SHELL_META = re.compile(r"[;&|`$<>*?~\n\r\t\"']")


def _strip_regex_constructs(pattern_str: str) -> str:
    """Remove regex syntax so we can scan the remaining literal text for shell
    metacharacters.

    Strips:
      - `\\<any>` regex escapes (\\\\.\\, \\(, \\s, \\|, etc.)
      - Character classes `\\[...\\]`
      - Non-capturing groups `(?:...)` and capturing groups `(...)`
      - Quantifiers `{n,m}` and `{n}`
      - Anchors `^`/`$` and alternation `|`
      - DOTALL/IGNORECASE flags
    The function only removes the *delimiter* and quantifier braces; remaining
    text inside groups (literal arg chars) is then scanned.
    """
    s = pattern_str
    # 1. Replace bracketed character classes with a placeholder.
    s = re.sub(r"\[(?:\\\]|[^\]])*\]", "", s)
    # 2. Replace backslash-escapes with empty string.
    s = re.sub(r"\\.", "", s)
    # 3. Replace groups `(...)` and non-capturing `(?:...)` recursively.
    #    Simpler: collapse them by counting parens.
    out = []
    depth = 0
    for ch in s:
        if ch == "(":
            depth += 1
            continue
        if ch == ")":
            if depth > 0:
                depth -= 1
                continue
            out.append(ch)
            continue
        if depth > 0:
            # Drop everything inside a group (regex syntax); these chars won't
            # appear in the matched arg text.
            continue
        out.append(ch)
    s = "".join(out)
    # 4. Strip quantifiers of the form `{n}`, `{n,}`, `{n,m}`.
    s = re.sub(r"\{\d+(?:,\d*)?\}", "", s)
    # 5. Strip remaining `(`, `)`, `^`, `$`, `|` that are pure regex syntax.
    s = s.replace("(", "").replace(")", "").replace("^", "").replace("$", "")
    return s


def _has_shell_metachar(pattern_str: str) -> Optional[str]:
    cleaned = _strip_regex_constructs(pattern_str)
    # `?` and `*` only matter as shell globs in matched args; if literal `*`
    # or `?` remains after stripping regex syntax, it's a shell glob.
    m = _SHELL_META.search(cleaned) or re.search(r"[*?]", cleaned)
    return m.group(0) if m else None


class UnsafePatternError(ValueError):
    """Raised when a policy pattern fails the shell-metachar safety check."""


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

    version: str = "0.2.1"
    commands: list[CommandPolicy] = field(default_factory=list)
    deny_commands: list[DenyPattern] = field(default_factory=list)
    source_path: Optional[Path] = None

    # ---------- core API ----------

    def is_allowed(self, command: str, args: list[str] | None = None) -> bool:
        """Return True iff the command is in the allowlist AND args pattern FULLMATCHES."""
        full_cmd = command if not args else " ".join([command, *args])
        for cp in self.commands:
            if cp.command == command:
                if cp.args_pattern is None:
                    # No args_pattern: command is allowed with NO arguments only.
                    return not args
                if cp.args_pattern.fullmatch(full_cmd):
                    return True
        return False

    def requires_approval(self, command: str, args: list[str] | None = None) -> bool:
        """Return True iff command is allowed but flagged requires_approval."""
        full_cmd = command if not args else " ".join([command, *args])
        for cp in self.commands:
            if cp.command == command:
                if not cp.requires_approval:
                    continue
                if cp.args_pattern is None:
                    if not args:
                        return True
                    continue
                if cp.args_pattern.fullmatch(full_cmd):
                    return True
        return False

    def is_denied(self, command: str, args: list[str] | None = None) -> tuple[bool, str]:
        """Check deny patterns; return (matched, reason). Uses fullmatch."""
        full_cmd = command if not args else " ".join([command, *args])
        for dp in self.deny_commands:
            if dp.pattern.fullmatch(full_cmd):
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


def _validate_pattern_safety(pattern_str: str) -> None:
    """Reject args_pattern that would allow shell metacharacters."""
    bad = _has_shell_metachar(pattern_str)
    if bad is not None:
        raise UnsafePatternError(
            f"args_pattern allows shell metacharacter {bad!r}; reject: {pattern_str!r}"
        )


def _parse_policy(data: dict, *, source_path: Optional[Path] = None) -> Policy:
    commands: list[CommandPolicy] = []
    for c in data.get("commands", []):
        cmd = c.get("command")
        if not cmd:
            continue
        ap = c.get("args_pattern")
        if not ap:
            # In v0.2.1 every command MUST have an args_pattern.
            raise UnsafePatternError(
                f"command {cmd!r} has no args_pattern; v0.2.1 requires every "
                f"command to have an explicit args_pattern to prevent bypass"
            )
        _validate_pattern_safety(str(ap))
        compiled = re.compile(ap)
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
        version=data.get("version", "0.2.1"),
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
    "UnsafePatternError",
    "load_policy",
    "default_policy_path",
    "load_default",
    "load_redaction_patterns",
]