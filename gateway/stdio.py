"""Chain 3: non-interactive MCP JSON-RPC stdio proxy.

v0.2.1 hardening:
  - Decision enum: AuditDecision used everywhere (no raw strings).
  - BLOCKED-path audit entries use a real request_id + call redact_args().
  - Sandbox stdout/stderr flow through redact_output() before being
    placed in the result dict AND before being summarized for audit.
  - Approver (out-of-band) is wired into the APPROVE_REQUIRED path so
    FileTransport/WebhookTransport/TelegramTransport actually gate
    execution instead of being dead code.
  - AuditLog.append is fail-closed: if the entry cannot be persisted,
    execution is refused (security > availability).
  - _summarize redacts BEFORE truncating so a long stdout never leaks
    a secret that lives past the first 512 chars.
"""
from __future__ import annotations

import json
import logging
import sys
import time
from typing import Any, Optional

from gateway.approval import ApprovalQueue
from gateway.audit import AuditLog, AuditWriteError, compute_output_hash
from gateway.backend import run_filesystem, run_shell
from gateway.catalog import Catalog
from gateway.policy import Policy
from gateway.redaction import redact_args, redact_output
from gateway.tools_extra import audit_query_tool, policy_list_tool
from gateway.types import (
    ApprovalRequest,
    AuditEntry,
    AuditDecision,
    CallContext,
    Decision,
)

logger = logging.getLogger(__name__)


# Built-in v0.2.0/v0.2.1 tools that don't come from the catalog
BUILTIN_TOOLS = {
    "audit_query": {
        "name": "audit_query",
        "description": "Read the last N entries from the JSONL audit log (read-only).",
        "args_schema": {
            "limit": {"kind": "int", "description": "max entries to return (1-1000)"},
            "decision": {"kind": "string", "description": "optional decision filter"},
        },
    },
    "policy_list": {
        "name": "policy_list",
        "description": "Show the loaded v0.2.1 command allowlist policy.",
        "args_schema": {},
    },
}


class StdioProxy:
    """JSON-RPC over stdio. Never writes to stdin. Never blocks on stdin."""

    SERVER_INFO = {
        "name": "mcp-approval-gateway",
        "version": "0.2.1",
    }

    def __init__(
        self,
        catalog: Catalog,
        audit: AuditLog,
        allowlist,  # gateway.allowlist.Allowlist — typed loosely to avoid import cycle
        approval_queue: ApprovalQueue,
        client_name: str = "stdio",
        policy: Optional[Policy] = None,
        approver=None,  # gateway.approver.Approver — optional, replaces queue if set
    ) -> None:
        self.catalog = catalog
        self.audit = audit
        self.allowlist = allowlist
        self.approval_queue = approval_queue
        self.client_name = client_name
        self.sandbox = None  # injected optionally via set_sandbox()
        self.policy = policy  # v0.2.0: command allowlist policy
        self.approver = approver  # v0.2.1: out-of-band approval gate

    def set_sandbox(self, sandbox) -> None:
        """Attach a Sandbox for shell.exec isolation. Optional."""
        self.sandbox = sandbox

    # ---------------- audit helpers (fail-closed) ----------------

    def _audit_safe(self, entry: AuditEntry) -> bool:
        """Persist audit entry; on failure return False so caller can fail-closed."""
        try:
            self.audit.append(entry)
            return True
        except AuditWriteError as exc:
            logger.error("audit write failed (fail-closed): %s", exc)
            return False

    def _audit_event_safe(
        self,
        *,
        request_id: str,
        client: str,
        tool: str,
        decision: AuditDecision | str,
        args_redacted: dict[str, Any],
        result_summary: str | None = None,
        error: str | None = None,
        duration_ms: int | None = None,
        approval_id: str | None = None,
        approver: str | None = None,
        output_hash: str | None = None,
    ) -> bool:
        """Convenience wrapper around audit.append_event that fails closed."""
        try:
            self.audit.append_event(
                request_id=request_id,
                client=client,
                tool=tool,
                decision=decision,
                args_redacted=args_redacted,
                result_summary=result_summary,
                error=error,
                duration_ms=duration_ms,
                approval_id=approval_id,
                approver=approver,
                output_hash=output_hash,
            )
            return True
        except AuditWriteError as exc:
            logger.error("audit write failed (fail-closed): %s", exc)
            return False

    # ---------------- main loop ----------------

    def run(self) -> None:
        """Main loop: read stdin line-by-line, write responses to stdout."""
        logger.info("stdio proxy starting (client=%s)", self.client_name)
        for raw in sys.stdin:
            line = raw.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                self._write_error(None, -32700, f"parse error: {exc}")
                continue
            self._handle_message(msg)
        logger.info("stdio proxy exiting (stdin closed)")

    def handle_line(self, line: str) -> str | None:
        """Single-shot helper for tests. Returns the response line or None for notifications."""
        line = line.strip()
        if not line:
            return None
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            return json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"parse error: {exc}"},
                }
            )
        return self._handle_message_to_str(msg)

    # ---------------- dispatch ----------------

    def _handle_message(self, msg: dict) -> None:
        response = self._handle_message_to_str(msg)
        if response is not None:
            sys.stdout.write(response + "\n")
            sys.stdout.flush()

    def _handle_message_to_str(self, msg: dict) -> str | None:
        method = msg.get("method")
        msg_id = msg.get("id")
        params = msg.get("params") or {}

        # Notifications: no `id`, no response
        if "id" not in msg:
            logger.debug("notification: %s", method)
            return None

        if method == "initialize":
            return self._result_json(
                msg_id,
                {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": self.SERVER_INFO,
                    "capabilities": {"tools": {"listChanged": False}},
                },
            )

        if method == "tools/list":
            return self._handle_tools_list(msg_id)

        if method == "tools/call":
            return self._handle_tools_call(msg_id, params)

        if method == "ping":
            return self._result_json(msg_id, {})

        return self._error_json(msg_id, -32601, f"method not found: {method}")

    def _handle_tools_list(self, msg_id: Any) -> str:
        tools = []
        for spec in self.catalog.list():
            schema = self._args_to_json_schema(spec.args_schema)
            tools.append(
                {
                    "name": spec.name,
                    "description": spec.description or f"{spec.backend}::{spec.operation or 'op'}",
                    "inputSchema": schema,
                }
            )
        for tool_name, spec in BUILTIN_TOOLS.items():
            schema = self._args_to_json_schema(spec["args_schema"])
            tools.append(
                {
                    "name": spec["name"],
                    "description": spec["description"],
                    "inputSchema": schema,
                }
            )
        return self._result_json(msg_id, {"tools": tools})

    def _handle_tools_call(self, msg_id: Any, params: dict) -> str:
        name = params.get("name", "")
        arguments = params.get("arguments") or {}

        # Real request_id up front so every audit row carries it.
        request_id = f"req_{int(time.time() * 1000)}_{abs(hash((name, json.dumps(arguments, sort_keys=True, default=str)))) % 10**8}"

        # Built-in tools (no audit/allowlist gate)
        if name == "audit_query":
            result = audit_query_tool(self.audit, arguments)
            return self._result_json(msg_id, result)
        if name == "policy_list":
            result = policy_list_tool(self.policy)
            return self._result_json(msg_id, result)

        # v0.2.0+ command allowlist policy check FIRST (if loaded).
        # v0.2.1: real request_id + redact_args on BLOCKED path.
        if self.policy is not None and self._is_shell_tool(name, arguments):
            command = arguments.get("command", "")
            # Split argv0 from the raw tail so the policy's per-command
            # allowlist matches `git`, while full_cmd reconstruction keeps
            # the original string (quotes intact) for pattern fullmatch.
            if isinstance(command, str):
                _parts = command.split(None, 1)
            else:
                _parts = list(command)
            _head = _parts[0] if _parts else ""
            args = [_parts[1]] if len(_parts) > 1 else []
            denied, reason = self.policy.is_denied(_head, args)
            if denied:
                args_redacted = redact_args(
                    {"command": command, "args": args, "policy_reason": reason},
                    [],
                )
                ok = self._audit_event_safe(
                    request_id=request_id,
                    client=self.client_name,
                    tool=name,
                    decision=AuditDecision.BLOCKED,
                    args_redacted=args_redacted,
                    error=reason,
                )
                if not ok:
                    return self._error_json(
                        msg_id, -32005, "audit log unwritable; refusing to deny silently"
                    )
                return self._error_json(msg_id, -32004, f"policy denied: {reason}")
            allowed = self.policy.is_allowed(_head, args)
            if not allowed:
                args_redacted = redact_args({"command": command, "args": args}, [])
                ok = self._audit_event_safe(
                    request_id=request_id,
                    client=self.client_name,
                    tool=name,
                    decision=AuditDecision.BLOCKED,
                    args_redacted=args_redacted,
                    error="not in command allowlist",
                )
                if not ok:
                    return self._error_json(
                        msg_id, -32005, "audit log unwritable; refusing to deny silently"
                    )
                return self._error_json(
                    msg_id, -32004, f"policy denied: '{command}' not in command allowlist"
                )

        ctx = CallContext(
            client=self.client_name,
            tool=name,
            args=arguments,
        )
        # Overwrite ctx.request_id so downstream audit rows share the same one.
        ctx.request_id = request_id

        verdict = self.allowlist.evaluate(ctx)
        ctx.verdict = verdict.decision

        spec = self.catalog.get(name)
        redaction_keys = list(spec.redaction) if spec else []
        args_redacted = redact_args(arguments, redaction_keys)

        if verdict.decision == Decision.DENY:
            ctx.deny_reason = verdict.reason
            entry = AuditEntry(
                ts=ctx.timestamp,
                request_id=request_id,
                client=ctx.client,
                tool=ctx.tool,
                decision=AuditDecision.BLOCKED.value,
                args_redacted=args_redacted,
                error=verdict.reason,
            )
            if not self._audit_safe(entry):
                return self._error_json(
                    msg_id, -32005, "audit log unwritable; refusing to deny silently"
                )
            return self._error_json(msg_id, -32004, f"denied: {verdict.reason}")

        if verdict.decision == Decision.APPROVE_REQUIRED:
            req = ApprovalRequest(
                request_id=request_id,
                client=ctx.client,
                tool=ctx.tool,
                args_redacted=args_redacted,
                expires_ts=time.time() + 300,
            )
            approval_id, approver_id, approved = self._gate_approval(req)
            ctx.approval_id = approval_id
            if approved is None:
                # Approval timed out — fail-closed: refuse to execute.
                entry = AuditEntry(
                    ts=ctx.timestamp,
                    request_id=request_id,
                    client=ctx.client,
                    tool=ctx.tool,
                    decision=AuditDecision.APPROVE_EXPIRED.value,
                    args_redacted=args_redacted,
                    approval_id=approval_id,
                    error="approval timed out",
                )
                self._audit_safe(entry)
                return self._error_json(
                    msg_id, -32006, f"approval timed out: {approval_id}"
                )
            if approved is False:
                entry = AuditEntry(
                    ts=ctx.timestamp,
                    request_id=request_id,
                    client=ctx.client,
                    tool=ctx.tool,
                    decision=AuditDecision.APPROVE_DENIED.value,
                    args_redacted=args_redacted,
                    approval_id=approval_id,
                    approver=approver_id,
                    error="denied by approver",
                )
                self._audit_safe(entry)
                return self._error_json(
                    msg_id, -32006, f"approval denied: {approval_id}"
                )
            # Approved → continue execution; record APPROVED audit row.
            entry = AuditEntry(
                ts=ctx.timestamp,
                request_id=request_id,
                client=ctx.client,
                tool=ctx.tool,
                decision=AuditDecision.APPROVED.value,
                args_redacted=args_redacted,
                approval_id=approval_id,
                approver=approver_id,
            )
            if not self._audit_safe(entry):
                return self._error_json(
                    msg_id, -32005, "audit log unwritable; refusing to execute"
                )

        # ALLOW → execute via backend
        try:
            if spec and spec.backend == "filesystem":
                result = run_filesystem(spec.operation, arguments)
            elif spec and spec.backend == "shell":
                if self.sandbox is not None:
                    sb = self.sandbox.run(
                        arguments.get("command", ""),
                        timeout_ms=spec.timeout_ms,
                        cwd=arguments.get("cwd"),
                    )
                    # v0.2.1 C1: redact_output into BOTH result and audit.
                    red_stdout, red_stderr = redact_output(sb.stdout, sb.stderr)
                    result = {
                        "stdout": red_stdout,
                        "stderr": red_stderr,
                        "returncode": sb.returncode,
                        "duration_ms": sb.duration_ms,
                        "timed_out": sb.timed_out,
                    }
                    output_hash = compute_output_hash(red_stdout, red_stderr)
                else:
                    raw = run_shell(
                        arguments.get("command", ""),
                        timeout_ms=spec.timeout_ms,
                        cwd=arguments.get("cwd"),
                    )
                    red_stdout, red_stderr = redact_output(
                        raw.get("stdout", ""), raw.get("stderr", "")
                    )
                    result = {**raw, "stdout": red_stdout, "stderr": red_stderr}
                    output_hash = compute_output_hash(red_stdout, red_stderr)
            else:
                result = {"raw": arguments} if spec else {"raw": arguments}
                output_hash = None
        except Exception as exc:  # noqa: BLE001
            ctx.error = str(exc)
            entry = AuditEntry(
                ts=ctx.timestamp,
                request_id=request_id,
                client=ctx.client,
                tool=ctx.tool,
                decision=AuditDecision.ERROR.value,
                args_redacted=args_redacted,
                error=str(exc),
            )
            if not self._audit_safe(entry):
                return self._error_json(
                    msg_id, -32005, "audit log unwritable; cannot record error"
                )
            return self._error_json(msg_id, -32000, f"execution error: {exc}")

        ctx.result = result
        summary = _summarize(result)
        entry = AuditEntry(
            ts=ctx.timestamp,
            request_id=request_id,
            client=ctx.client,
            tool=ctx.tool,
            decision=AuditDecision.ALLOWED.value,
            args_redacted=args_redacted,
            result_summary=summary,
            duration_ms=ctx.duration_ms,
            output_hash=output_hash if "output_hash" in locals() else None,
        )
        if not self._audit_safe(entry):
            return self._error_json(
                msg_id, -32005, "audit log unwritable; refusing to return result"
            )
        return self._result_json(
            msg_id,
            {
                "content": [{"type": "text", "text": _result_text(result)}],
                "isError": False,
            },
        )

    # ---------------- approval gating (v0.2.1) ----------------

    def _gate_approval(self, req: ApprovalRequest) -> tuple[str, Optional[str], Optional[bool]]:
        """Route an ApprovalRequest through the Approver if configured.

        Returns (approval_id, approver_id, approved):
          approved=True  → gate cleared, proceed to execution
          approved=False → denied by human
          approved=None  → timed out / failed
        """
        if self.approver is not None:
            # Build the gateway.approver.ApprovalRequest shape from our own.
            from gateway.approver import ApprovalRequest as ApproverRequest

            ap_req = ApproverRequest(
                id=req.approval_id,
                command=(req.tool or ""),
                args=[],
                cwd="",
                requester=req.client or "",
                expires_at=req.expires_ts,
            )
            try:
                resp = self.approver.request(ap_req)
            except TimeoutError:
                return req.approval_id, None, None
            except Exception as exc:  # noqa: BLE001
                logger.error("approver raised; treating as denied: %s", exc)
                return req.approval_id, None, False
            return resp.id, resp.approver or None, bool(resp.approved)
        # Fall back to the in-process queue (v0.2.0 behavior).
        approval_id = self.approval_queue.submit(req)
        return approval_id, None, None  # queue semantics: deferred, not in-line

    # ---------------- helpers ----------------

    def _is_shell_tool(self, name: str, arguments: dict) -> bool:
        """Return True if the call is going to run a shell command."""
        if not name:
            return False
        if "command" in arguments:
            return True
        return False

    def _shell_args(self, arguments: dict) -> list[str]:
        """Best-effort: pull the tail of the command into args list."""
        cmd = arguments.get("command", "")
        if isinstance(cmd, list):
            cmd_list = cmd
        else:
            cmd_list = [cmd] if isinstance(cmd, str) else []
        return cmd_list[1:] if cmd_list else []

    def _args_to_json_schema(self, args_schema: dict) -> dict:
        if not args_schema:
            return {"type": "object", "properties": {}, "required": []}
        properties: dict[str, Any] = {}
        for key, spec in args_schema.items():
            kind = (spec or {}).get("kind", "string") if isinstance(spec, dict) else "string"
            properties[key] = {"type": _json_schema_type(kind), "description": key}
        return {"type": "object", "properties": properties, "required": list(args_schema.keys())}

    def _result_json(self, msg_id: Any, result: Any) -> str:
        return json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": result})

    def _error_json(self, msg_id: Any, code: int, message: str) -> str:
        return json.dumps(
            {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}
        )

    def _write_result(self, msg_id: Any, result: Any) -> None:
        sys.stdout.write(self._result_json(msg_id, result) + "\n")
        sys.stdout.flush()

    def _write_error(self, msg_id: Any, code: int, message: str) -> None:
        sys.stdout.write(self._error_json(msg_id, code, message) + "\n")
        sys.stdout.flush()


def _json_schema_type(kind: str) -> str:
    return {
        "string": "string",
        "int": "integer",
        "integer": "integer",
        "number": "number",
        "bool": "boolean",
        "boolean": "boolean",
        "path": "string",
        "object": "object",
        "array": "array",
    }.get(kind, "string")


def _summarize(result: Any) -> str:
    """Redact BEFORE truncate so a long stdout never leaks a secret past 512 chars."""
    from gateway.redaction import redact

    if isinstance(result, dict):
        redacted = redact(result)
        return json.dumps(redacted, default=str)[:512]
    return str(redact(result))[:512]


def _result_text(result: Any) -> str:
    if isinstance(result, dict):
        return json.dumps(result, indent=2, default=str)
    return str(result)