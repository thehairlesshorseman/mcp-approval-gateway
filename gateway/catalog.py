"""Tool catalog: YAML registry of all MCP tools the gateway exposes.

The catalog is the SINGLE source of truth for what tools exist and what their
policy settings are. Adding a new tool = YAML edit + reload. All clients see
the change automatically because they read from this file at connection time.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class ToolSpec:
    """One tool's full spec from the catalog YAML."""

    name: str
    backend: str                       # filesystem | shell | hermes | http
    operation: str = ""                # backend-specific op (read/write/exec/sync)
    risk: str = "low"                  # low | medium | high | critical
    description: str = ""
    args_schema: dict[str, Any] = field(default_factory=dict)

    # Policy knobs
    requires_approval: bool = False
    redaction: list[str] = field(default_factory=list)   # arg names to redact
    allow: list[str] = field(default_factory=list)       # glob patterns for arg values
    deny: list[str] = field(default_factory=list)        # glob patterns (deny beats allow)
    allow_commands: list[str] = field(default_factory=list)  # regex for shell.exec
    deny_commands: list[str] = field(default_factory=list)
    timeout_ms: int = 60000            # default 60s
    extra: dict[str, Any] = field(default_factory=dict)

    def matches_arg(self, key: str, value: str) -> tuple[bool, bool]:
        """Return (matched_allow, matched_deny) for a (key, value) pair.

        Used by Allowlist. allow matches via fnmatch on the value, deny matches
        either fnmatch or special `key: value` syntax in allow list.
        """
        value_str = str(value)
        matched_allow = any(fnmatch.fnmatch(value_str, p) for p in self.allow)
        matched_deny = any(fnmatch.fnmatch(value_str, p) for p in self.deny)
        return matched_allow, matched_deny

    def matches_command(self, command: str) -> tuple[bool, bool]:
        """For shell.exec: (matched_allow_command, matched_deny_command)."""
        allow_hit = any(re.search(p, command) for p in self.allow_commands)
        deny_hit = any(re.search(p, command) for p in self.deny_commands)
        return allow_hit, deny_hit


class Catalog:
    """YAML-backed tool registry with hot-reload."""

    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path) if path else None
        self._tools: dict[str, ToolSpec] = {}

    def load(self, path: Path | str | None = None) -> None:
        """Load catalog from YAML. Raises on parse error."""
        target = Path(path) if path else self.path
        if target is None:
            raise ValueError("No catalog path configured")
        with target.open("r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        tools_raw = data.get("catalog", [])
        self._tools = {t["name"]: ToolSpec(**_normalize(t)) for t in tools_raw}

    def reload(self) -> None:
        """Hot-reload from disk (call after YAML edit)."""
        self.load()

    def get(self, name: str) -> ToolSpec | None:
        return self._tools.get(name)

    def list(self) -> list[ToolSpec]:
        return list(self._tools.values())

    def __contains__(self, name: str) -> bool:
        return name in self._tools

    def __len__(self) -> int:
        return len(self._tools)


def _normalize(raw: dict[str, Any]) -> dict[str, Any]:
    """Convert YAML-friendly keys to ToolSpec kwargs with sane defaults."""
    out = dict(raw)
    # accept both `allow` and `allow_patterns` for ergonomics
    if "allow_patterns" in out and "allow" not in out:
        out["allow"] = out.pop("allow_patterns")
    if "deny_patterns" in out and "deny" not in out:
        out["deny"] = out.pop("deny_patterns")
    return out