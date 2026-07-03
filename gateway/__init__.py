"""mcp-approval-gateway — approval-gated MCP stdio proxy.

v0.2.0 release adds:
  - Command allowlist policy loader (gateway.policy)
  - Out-of-band approval transports (gateway.approver)
  - Hardened audit log with fsync + output_hash (gateway.audit)
  - Typed secret redaction placeholders (gateway.redaction)
  - Sandboxed subprocess with env scrubbing (gateway.sandbox)
  - Built-in tools: audit_query, policy_list (gateway.tools_extra)

Public surface:
- Gateway: top-level orchestrator (wires stdio + catalog + policy)
- Catalog: tool registry loaded from YAML
- AuditLog: hash-chained JSONL writer with fsync
- Allowlist: deny-by-default command matcher
- ApprovalQueue: out-of-band JSONL queue + HTTP API
- Approver: high-level facade with pluggable transports
- Sandbox: subprocess isolation with timeouts + resource caps
- StdioProxy: JSON-RPC over stdin/stdout, never prompts interactively
"""

from gateway.allowlist import Allowlist
from gateway.approval import ApprovalQueue
from gateway.approver import (
    Approver,
    FileTransport,
    TelegramTransport,
    Transport,
    WebhookTransport,
)
from gateway.audit import AuditLog, DecisionCode, compute_output_hash
from gateway.catalog import Catalog, ToolSpec
from gateway.policy import Policy, load_default, load_policy
from gateway.sandbox import Sandbox
from gateway.stdio import StdioProxy
from gateway.tools_extra import audit_query_tool, policy_list_tool
from gateway.types import (
    ApprovalRequest,
    ApprovalStatus,
    AuditEntry,
    CallContext,
    CallResult,
    Decision,
    PolicyVerdict,
)

__version__ = "0.2.0"

__all__ = [
    # Core orchestrators
    "StdioProxy",
    "Sandbox",
    # Policy (v0.2.0 command allowlist)
    "Allowlist",
    "Catalog",
    "ToolSpec",
    "Policy",
    "load_default",
    "load_policy",
    # Out-of-band approvals
    "ApprovalQueue",
    "Approver",
    "Transport",
    "FileTransport",
    "WebhookTransport",
    "TelegramTransport",
    "ApprovalRequest",
    "ApprovalStatus",
    # Audit
    "AuditLog",
    "AuditEntry",
    "DecisionCode",
    "compute_output_hash",
    # Built-in tools (v0.2.0)
    "audit_query_tool",
    "policy_list_tool",
    # Types
    "CallContext",
    "CallResult",
    "Decision",
    "PolicyVerdict",
    "__version__",
]
