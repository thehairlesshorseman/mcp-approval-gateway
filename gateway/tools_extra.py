"""v0.2.0: extra MCP tools: audit_query + policy_list.

These read-only tools expose hardened-gateway internals to MCP clients:
  - audit_query:  tail the recent N entries from the JSONL audit log
  - policy_list:  show the loaded allowlist policy

They never mutate state and are safe to expose in MCP tools/list.
"""
from __future__ import annotations

import json
from typing import Any, Optional

from gateway.audit import AuditLog
from gateway.policy import Policy


AUDIT_QUERY_SCHEMA = {
    "type": "object",
    "properties": {
        "limit": {"type": "integer", "default": 50, "minimum": 1, "maximum": 1000},
        "decision": {"type": "string", "enum": [
            "allow", "deny", "approve-pending", "approve-granted", "approve-denied", "error",
            "ALLOWED", "BLOCKED", "APPROVED", "TIMEOUT", "ERROR",
        ], "default": None},
    },
}


POLICY_LIST_SCHEMA = {
    "type": "object",
    "properties": {},
}


def audit_query_tool(audit: Optional[AuditLog], args: dict) -> dict:
    """Return recent audit entries (most-recent last).

    Args:
        audit:  AuditLog instance (or None → empty result)
        args:   {"limit": int, "decision": optional filter str}
    """
    limit = int(args.get("limit", 50))
    decision_filter = args.get("decision")
    if audit is None:
        return {"content": [{"type": "text", "text": "[]"}], "isError": False, "entries": []}
    entries = audit.tail(n=limit)
    # entries may be list[AuditEntry] (from older API) or list[dict] (v0.2.0)
    serialized: list[dict[str, Any]] = []
    for e in entries:
        if isinstance(e, dict):
            d = {k: v for k, v in e.items() if not k.startswith("_")}
        else:
            d = {k: v for k, vars_dict in [("__dict__", getattr(e, "__dict__", {}))]
                 for k, v in vars_dict.items() if not k.startswith("_")}
        if decision_filter is not None:
            if d.get("decision") == decision_filter:
                serialized.append(d)
        else:
            serialized.append(d)
    text = json.dumps(serialized, default=str, indent=2)
    return {
        "content": [{"type": "text", "text": text}],
        "isError": False,
        "entries": serialized,
    }


def policy_list_tool(policy: Optional[Policy]) -> dict:
    """Return a summary of the loaded command allowlist."""
    if policy is None:
        return {"content": [{"type": "text", "text": "{}"}], "isError": False, "policy": {}}
    summary = policy.summary()
    text = json.dumps(summary, indent=2)
    return {
        "content": [{"type": "text", "text": text}],
        "isError": False,
        "policy": summary,
    }


__all__ = ["audit_query_tool", "policy_list_tool", "AUDIT_QUERY_SCHEMA", "POLICY_LIST_SCHEMA"]
