"""Chain 3: non-interactive MCP JSON-RPC stdio proxy.

The whole project exists because of this: interactive approval prompts on
stdin corrupt the JSON-RPC stream with `^[[D` escape codes. Our proxy:

  1. Reads JSON-RPC messages line-by-line from stdin
  2. Routes `tools/list` → returns catalog tools
  3. Routes `tools/call` → audit → allowlist → (approval queue) → backend
  4. Writes responses to stdout
  5. NEVER writes to stdin, NEVER prompts interactively, NEVER blocks on stdin

The caller is responsible for piping us as the MCP server to a Copilot flavor.
Approval decisions come from the HTTP API (approval.py), not stdin.
"""

from __future__ import annotations

import json
import logging
import sys
import time
from typing import Any

from gateway.approval import ApprovalQueue
from gateway.audit import AuditLog
from gateway.backend import run_filesystem, run_shell
from gateway.catalog import Catalog
from gateway.redaction import redact_args
from gateway.types import ApprovalRequest, AuditEntry, CallContext, Decision

logger = logging.getLogger(__name__)


class StdioProxy:
    """JSON-RPC over stdio. Never writes to stdin. Never blocks on stdin."""

    SERVER_INFO = {
        "name": "mcp-approval-gateway",
        "version": "0.1.0",
    }

    def __init__(
        self,
        catalog: Catalog,
        audit: AuditLog,
        allowlist,  # gateway.allowlist.Allowlist — typed loosely to avoid import cycle
        approval_queue: ApprovalQueue,
        client_name: str = "stdio",
    ) -> None:
        self.catalog = catalog
        self.audit = audit
        self.allowlist = allowlist
        self.approval_queue = approval_queue
        self.client_name = client_name
        self.sandbox = None  # injected optionally via set_sandbox()

    def set_sandbox(self, sandbox) -> None:
        """Attach a Sandbox for shell.exec isolation. Optional."""
        self.sandbox = sandbox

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
        """Process and write response to stdout."""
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
        return self._result_json(msg_id, {"tools": tools})

    def _handle_tools_call(self, msg_id: Any, params: dict) -> str:
        name = params.get("name", "")
        arguments = params.get("arguments") or {}

        ctx = CallContext(
            client=self.client_name,
            tool=name,
            args=arguments,
        )

        verdict = self.allowlist.evaluate(ctx)
        ctx.verdict = verdict.decision

        spec = self.catalog.get(name)
        redaction_keys = spec.redaction if spec else []
        args_redacted = redact_args(arguments, redaction_keys)

        if verdict.decision == Decision.DENY:
            ctx.deny_reason = verdict.reason
            self.audit.append(
                AuditEntry(
                    ts=ctx.timestamp,
                    request_id=ctx.request_id,
                    client=ctx.client,
                    tool=ctx.tool,
                    decision="deny",
                    args_redacted=args_redacted,
                    error=verdict.reason,
                )
            )
            return self._error_json(msg_id, -32004, f"denied: {verdict.reason}")

        if verdict.decision == Decision.APPROVE_REQUIRED:
            req = ApprovalRequest(
                request_id=ctx.request_id,
                client=ctx.client,
                tool=ctx.tool,
                args_redacted=args_redacted,
                expires_ts=time.time() + 300,
            )
            approval_id = self.approval_queue.submit(req)
            ctx.approval_id = approval_id
            self.audit.append(
                AuditEntry(
                    ts=ctx.timestamp,
                    request_id=ctx.request_id,
                    client=ctx.client,
                    tool=ctx.tool,
                    decision="approve-pending",
                    args_redacted=args_redacted,
                    approval_id=approval_id,
                )
            )
            return self._result_json(
                msg_id,
                {
                    "content": [{"type": "text", "text": f"approval required: {approval_id}"}],
                    "isError": False,
                    "approval_id": approval_id,
                },
            )

        # ALLOW → execute via backend
        try:
            if spec and spec.backend == "filesystem":
                result = run_filesystem(spec.operation, **arguments)
            elif spec and spec.backend == "shell":
                if self.sandbox is not None:
                    sb = self.sandbox.run(
                        arguments.get("command", ""),
                        timeout_ms=spec.timeout_ms,
                        cwd=arguments.get("cwd"),
                    )
                    result = {
                        "stdout": sb.stdout,
                        "stderr": sb.stderr,
                        "returncode": sb.returncode,
                        "duration_ms": sb.duration_ms,
                        "timed_out": sb.timed_out,
                    }
                else:
                    result = run_shell(
                        arguments.get("command", ""),
                        timeout_ms=spec.timeout_ms,
                        cwd=arguments.get("cwd"),
                    )
            else:
                result = {"raw": arguments} if spec else {"raw": arguments}
        except Exception as exc:  # noqa: BLE001
            ctx.error = str(exc)
            self.audit.append(
                AuditEntry(
                    ts=ctx.timestamp,
                    request_id=ctx.request_id,
                    client=ctx.client,
                    tool=ctx.tool,
                    decision="allow",
                    args_redacted=args_redacted,
                    error=str(exc),
                )
            )
            return self._error_json(msg_id, -32000, f"execution error: {exc}")

        ctx.result = result
        self.audit.append(
            AuditEntry(
                ts=ctx.timestamp,
                request_id=ctx.request_id,
                client=ctx.client,
                tool=ctx.tool,
                decision="allow",
                args_redacted=args_redacted,
                result_summary=_summarize(result),
            )
        )
        return self._result_json(
            msg_id,
            {
                "content": [{"type": "text", "text": _result_text(result)}],
                "isError": False,
            },
        )

    # ---------------- helpers ----------------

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

    # legacy write methods (for run() loop)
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
    if isinstance(result, dict):
        return json.dumps(result, default=str)[:512]
    return str(result)[:512]


def _result_text(result: Any) -> str:
    if isinstance(result, dict):
        return json.dumps(result, indent=2, default=str)
    return str(result)


__all__ = ["StdioProxy"]
