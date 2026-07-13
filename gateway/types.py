"""Shared data types for the gateway.

Every module imports from here. Treat this as the cross-module contract —
changing a field signature here means updating every chain.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


# ---------- Decision ----------


class Decision(str, Enum):
    """Result of policy evaluation for a single tool call."""

    ALLOW = "allow"  # pass straight through to backend
    DENY = "deny"  # hard reject, never reach backend
    APPROVE_REQUIRED = "approve"  # queue for out-of-band human approval


# ---------- Audit decision codes (v0.2.1 — single source of truth) ----------


class AuditDecision(str, Enum):
    """Audit log decision codes. stdio.py + audit.py both use this."""

    ALLOWED = "ALLOWED"
    BLOCKED = "BLOCKED"
    APPROVED = "APPROVED"
    TIMEOUT = "TIMEOUT"
    ERROR = "ERROR"
    APPROVE_PENDING = "APPROVE_PENDING"  # queued for human decision
    APPROVE_DENIED = "APPROVE_DENIED"  # human denied the request
    APPROVE_EXPIRED = "APPROVE_EXPIRED"  # approval timed out

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.value


# Back-compat alias used by v0.2.0 callers
DecisionCode = AuditDecision


# ---------- Envelopes (cross-module transport) ----------


@dataclass
class CallContext:
    """Everything the policy + audit layers need about a single call.

    The stdio layer fills request_id + client + tool + args.
    Downstream layers add verdict, result, error as they execute.
    """

    request_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: float = field(default_factory=time.time)
    client: str = ""  # who called (Copilot-Cloud, hermes-cli, etc.)
    tool: str = ""  # catalog tool name (e.g. "filesystem.read")
    args: dict[str, Any] = field(default_factory=dict)

    # Filled by policy layer
    verdict: Decision | None = None
    approval_id: str | None = None  # set when verdict == APPROVE_REQUIRED
    deny_reason: str | None = None  # set when verdict == DENY

    # Filled by backend layer after execution
    result: Any | None = None
    error: str | None = None
    duration_ms: int | None = None


@dataclass
class CallResult:
    """What we return to the caller (Copilot / hermes / etc.) over stdio."""

    request_id: str
    ok: bool
    payload: Any | None = None
    error: str | None = None


# ---------- Audit ----------


@dataclass
class AuditEntry:
    """One row of the audit JSONL log."""

    ts: float
    request_id: str
    client: str
    tool: str
    decision: str  # allow | deny | approve | approve-pending | approve-granted | approve-denied
    args_redacted: dict[str, Any]
    result_summary: str | None = None
    error: str | None = None
    duration_ms: int | None = None
    approval_id: str | None = None
    approver: str | None = None  # who granted/denied (if approval)
    output_hash: str | None = None  # sha256(stdout+stderr)
    prev_hash: str = ""  # hash-chained: prev_hash = sha256(prev_entry_json)
    entry_hash: str = ""  # set after construction

    def to_json(self) -> str:
        import json

        d = self.__dict__.copy()
        return json.dumps(d, sort_keys=True, default=str)


# ---------- Approval queue ----------


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    GRANTED = "granted"
    DENIED = "denied"
    EXPIRED = "expired"


@dataclass
class ApprovalRequest:
    """One pending destructive operation waiting for out-of-band approval."""

    approval_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    request_id: str = ""
    created_ts: float = field(default_factory=time.time)
    expires_ts: float = 0.0  # 0 == no expiry
    client: str = ""
    tool: str = ""
    args_redacted: dict[str, Any] = field(default_factory=dict)
    status: ApprovalStatus = ApprovalStatus.PENDING
    decided_ts: float | None = None
    decided_by: str | None = None  # human approver id, e.g. "ryanf@host"
    reason: str | None = None


# ---------- Catalog ----------


@dataclass
class PolicyVerdict:
    """What Allowlist.evaluate() returns for a given tool call."""

    decision: Decision
    reason: str = ""
    approval_required: bool = False  # convenience: True if decision == APPROVE_REQUIRED
