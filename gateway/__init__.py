"""mcp-approval-gateway — approval-gated MCP stdio proxy.

v0.2.1 release:
  - Real request_id + redact_args in BLOCKED-path audit entries (was "" + raw args)
  - redact_output() plumbed into both caller response and audit summary
  - AuditDecision enum used as single source of truth (no raw decision strings)
  - Approver wired into the APPROVE_REQUIRED path so transports actually gate exec
  - AuditLog.append is fail-closed: refusal to persist = refusal to execute
  - ToolSpec.allowed_cwds plumbed from catalog → Sandbox cwd jail
  - Policy patterns use fullmatch + every command has args_pattern; shell
    metacharacters are rejected at policy-load time
  - WebhookTransport: HMAC out, signature + request_id verify in, SSRF guard
  - FileTransport: 0o600, O_CREAT|O_EXCL, filename = request_id
  - TelegramTransport: env-only token, experimental flag, long-poll getUpdates
  - Redaction: ENV_VAR JSON/YAML forms, tightened _FIELD_HINTS denylist

Public surface:
- Gateway: top-level orchestrator (wires stdio + catalog + policy)
- Catalog: tool registry loaded from YAML
- AuditLog: hash-chained JSONL writer with fsync + fail-closed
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
from gateway.audit import AuditLog, AuditWriteError, DecisionCode, compute_output_hash
from gateway.catalog import Catalog, ToolSpec
from gateway.policy import Policy, load_default, load_policy
from gateway.redaction import redact, redact_args, redact_output
from gateway.sandbox import Sandbox
from gateway.stdio import StdioProxy
from gateway.tools_extra import audit_query_tool, policy_list_tool
from gateway.types import (
    ApprovalRequest,
    ApprovalStatus,
    AuditDecision,
    AuditEntry,
    CallContext,
    CallResult,
    Decision,
    PolicyVerdict,
)

__version__ = "0.2.1"

__all__ = [
    # Core orchestrators
    "StdioProxy",
    "Sandbox",
    # Policy (v0.2.0+ command allowlist)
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
    "AuditDecision",
    "AuditWriteError",
    "DecisionCode",
    "compute_output_hash",
    # Redaction (v0.2.1)
    "redact",
    "redact_args",
    "redact_output",
    # Built-in tools (v0.2.0+)
    "audit_query_tool",
    "policy_list_tool",
    # Types
    "CallContext",
    "CallResult",
    "Decision",
    "PolicyVerdict",
    "__version__",
]
