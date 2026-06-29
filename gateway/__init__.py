"""mcp-approval-gateway — approval-gated MCP stdio proxy.

Public surface:
- Gateway: top-level orchestrator (wires stdio + catalog + policy)
- Catalog: tool registry loaded from YAML
- AuditLog: hash-chained JSONL writer
- Allowlist: deny-by-default command matcher
- ApprovalQueue: out-of-band JSONL queue + HTTP API
- Sandbox: subprocess isolation with timeouts + resource caps
"""

from gateway.audit import AuditLog
from gateway.catalog import Catalog, ToolSpec
from gateway.types import (
    ApprovalRequest,
    ApprovalStatus,
    AuditEntry,
    CallContext,
    CallResult,
    Decision,
    PolicyVerdict,
)

__version__ = "0.1.0"

__all__ = [
    "AuditLog",
    "Catalog",
    "ToolSpec",
    "ApprovalRequest",
    "ApprovalStatus",
    "AuditEntry",
    "CallContext",
    "CallResult",
    "Decision",
    "PolicyVerdict",
    "__version__",
]