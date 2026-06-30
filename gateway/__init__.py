"""mcp-approval-gateway — approval-gated MCP stdio proxy.

Public surface:
- Gateway: top-level orchestrator (wires stdio + catalog + policy)
- Catalog: tool registry loaded from YAML
- AuditLog: hash-chained JSONL writer
- Allowlist: deny-by-default command matcher
- ApprovalQueue: out-of-band JSONL queue + HTTP API
- Sandbox: subprocess isolation with timeouts + resource caps
- StdioProxy: JSON-RPC over stdin/stdout, never prompts interactively
"""

from gateway.allowlist import Allowlist
from gateway.approval import ApprovalQueue
from gateway.audit import AuditLog
from gateway.catalog import Catalog, ToolSpec
from gateway.sandbox import Sandbox
from gateway.stdio import StdioProxy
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
    # Core orchestrators
    "StdioProxy",
    "Sandbox",
    # Policy
    "Allowlist",
    "Catalog",
    "ToolSpec",
    # Out-of-band approvals
    "ApprovalQueue",
    "ApprovalRequest",
    "ApprovalStatus",
    # Audit
    "AuditLog",
    "AuditEntry",
    # Types
    "CallContext",
    "CallResult",
    "Decision",
    "PolicyVerdict",
    "__version__",
]
