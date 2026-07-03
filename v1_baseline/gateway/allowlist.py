"""Chain 6: deny-by-default policy evaluator.

Rules (in priority order):
  1. Tool not in catalog → DENY.
  2. Tool is critical risk and not flagged requires_approval → DENY.
  3. shell.exec: command regex check (deny beats allow; if allow list exists, must match).
  4. Other tools: arg values vs allow/deny lists (deny beats allow).
  5. requires_approval=True → APPROVE_REQUIRED.
  6. Default → ALLOW.
"""

from __future__ import annotations

from gateway.catalog import Catalog, ToolSpec
from gateway.types import CallContext, Decision, PolicyVerdict


class Allowlist:
    """Policy engine. Pure logic, no IO."""

    def __init__(self, catalog: Catalog) -> None:
        self.catalog = catalog

    def evaluate(self, ctx: CallContext) -> PolicyVerdict:
        """Decide what to do with a single tool call."""
        tool_name = ctx.tool
        args = ctx.args or {}

        spec = self.catalog.get(tool_name)
        if spec is None:
            return PolicyVerdict(
                decision=Decision.DENY,
                reason=f"tool {tool_name!r} not in catalog",
                approval_required=False,
            )

        # Rule 2: critical risk MUST require approval
        if spec.risk == "critical" and not spec.requires_approval:
            return PolicyVerdict(
                decision=Decision.DENY,
                reason=f"tool {tool_name!r} is critical risk and not flagged requires_approval",
                approval_required=False,
            )

        # Rule 3: shell.exec command regex check
        if spec.backend == "shell":
            cmd = args.get("command", "")
            if cmd is None:
                cmd = ""
            allow_hit, deny_hit = spec.matches_command(str(cmd))
            if deny_hit:
                return PolicyVerdict(
                    decision=Decision.DENY,
                    reason=f"command {cmd!r} matches deny_commands pattern",
                    approval_required=False,
                )
            if spec.allow_commands and not allow_hit:
                return PolicyVerdict(
                    decision=Decision.DENY,
                    reason=f"command {cmd!r} does not match any allow_commands pattern",
                    approval_required=False,
                )
            if spec.requires_approval:
                return PolicyVerdict(
                    decision=Decision.APPROVE_REQUIRED,
                    reason=f"tool {tool_name!r} requires approval",
                    approval_required=True,
                )
            return PolicyVerdict(decision=Decision.ALLOW, reason="allow command")

        # Rules 2 + 4: arg-level check for non-shell tools
        denied_key, denied_value = _find_denied_arg(spec, args)
        if denied_key is not None:
            return PolicyVerdict(
                decision=Decision.DENY,
                reason=f"arg {denied_key}={denied_value!r} matches deny pattern",
                approval_required=False,
            )

        if spec.allow:
            ok = _has_allowed_arg(spec, args)
            if not ok:
                return PolicyVerdict(
                    decision=Decision.DENY,
                    reason="no arg matches allow list",
                    approval_required=False,
                )

        if spec.requires_approval:
            return PolicyVerdict(
                decision=Decision.APPROVE_REQUIRED,
                reason=f"tool {tool_name!r} requires approval",
                approval_required=True,
            )

        return PolicyVerdict(decision=Decision.ALLOW, reason="passed all checks")


def _find_denied_arg(spec: ToolSpec, args: dict) -> tuple[str | None, str | None]:
    """Return (key, value) for first denied arg, else (None, None)."""
    for key, value in args.items():
        if value is None:
            continue
        matched_allow, matched_deny = spec.matches_arg(key, str(value))
        if matched_deny:
            return key, str(value)
    return None, None


def _has_allowed_arg(spec: ToolSpec, args: dict) -> bool:
    """Check if any arg value matches the allow list."""
    for key, value in args.items():
        if value is None:
            continue
        matched_allow, _ = spec.matches_arg(key, str(value))
        if matched_allow:
            return True
    return False


__all__ = ["Allowlist"]
