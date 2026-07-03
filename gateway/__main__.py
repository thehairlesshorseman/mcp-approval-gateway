"""CLI entry: `mcp-gateway` command — v0.2.0 hardened gateway.

v0.2.0 additions:
  --policy PATH     load a command allowlist policy (default: policy/default.json)
  --no-policy       skip loading the policy (legacy mode)
  --approval-transport {file|webhook|telegram|none}
                     install an out-of-band notification transport for approvals
  --approval-out-dir PATH     directory for file transport (default: var/approval-out)
  --webhook-url URL          webhook target for approval notifications
  --response-url  URL        callback URL for webhook transport
  --telegram-bot-token T     telegram bot token
  --telegram-chat-id  C      telegram chat id

Wires Catalog + Sandbox + AuditLog + Allowlist + ApprovalQueue + Approver +
StdioProxy into a single non-interactive JSON-RPC stdio server. Approval
decisions come from the HTTP API on :8813 + the configured transport;
NEVER from stdin (interactive prompts leak ^[[D into the JSON-RPC stream).

Usage:
    mcp-gateway --config config/catalog.example.yaml
    mcp-gateway --config cat.yaml --audit var/audit.jsonl --approval-port 8813
    mcp-gateway --config cat.yaml --approval-transport file --approval-out-dir /srv/approvals
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from gateway.allowlist import Allowlist
from gateway.approval import ApprovalQueue
from gateway.approver import Approver, FileTransport, TelegramTransport, WebhookTransport
from gateway.audit import AuditLog
from gateway.catalog import Catalog
from gateway.policy import load_default, load_policy, load_redaction_patterns
from gateway.sandbox import Sandbox
from gateway.stdio import StdioProxy


def _build_sandbox_from_catalog(catalog: Catalog) -> Sandbox:
    """Use the most restrictive settings across the catalog as a default."""
    timeouts = [s.timeout_ms for s in catalog.list() if getattr(s, "timeout_ms", None)]
    cwds = sorted({c for s in catalog.list() for c in getattr(s, "allowed_cwds", []) if c})
    return Sandbox(
        default_timeout_ms=max(timeouts) if timeouts else 30000,
        allowed_cwds=cwds or None,
    )


def _build_transport(args: argparse.Namespace):
    """Build the configured approval transport, or None."""
    t = (args.approval_transport or "none").lower()
    if t == "none" or t == "":
        return None
    if t == "file":
        return FileTransport(args.approval_out_dir)
    if t == "webhook":
        if not args.webhook_url:
            raise SystemExit("webhook transport requires --webhook-url")
        return WebhookTransport(
            webhook_url=args.webhook_url,
            response_url=args.response_url,
        )
    if t == "telegram":
        if not (args.telegram_bot_token and args.telegram_chat_id):
            raise SystemExit("telegram transport requires --telegram-bot-token + --telegram-chat-id")
        return TelegramTransport(
            bot_token=args.telegram_bot_token,
            chat_id=args.telegram_chat_id,
        )
    raise SystemExit(f"unknown --approval-transport: {t}")


def main() -> int:
    parser = argparse.ArgumentParser(prog="mcp-gateway")
    parser.add_argument("--config", type=Path, required=True, help="catalog YAML")
    parser.add_argument("--audit", type=Path, default=Path("./var/audit.jsonl"))
    parser.add_argument("--approval-store", type=Path, default=Path("./var/approvals.jsonl"))
    parser.add_argument("--approval-port", type=int, default=8813)
    parser.add_argument(
        "--no-approval-server",
        action="store_true",
        help="skip the HTTP approval server (useful for tests)",
    )
    parser.add_argument("--client", default="stdio", help="label written to audit entries")
    parser.add_argument("--log-level", default="INFO")

    # v0.2.0 additions
    parser.add_argument(
        "--policy",
        type=Path,
        default=None,
        help="path to command allowlist policy JSON (default: policy/default.json)",
    )
    parser.add_argument(
        "--no-policy",
        action="store_true",
        help="skip loading the v0.2.0 command allowlist (legacy mode)",
    )
    parser.add_argument(
        "--redaction-patterns",
        type=Path,
        default=None,
        help="path to custom redaction patterns (default: policy/redaction.json)",
    )
    parser.add_argument(
        "--approval-transport",
        choices=["file", "webhook", "telegram", "none"],
        default="none",
        help="out-of-band approval notification transport (v0.2.0)",
    )
    parser.add_argument("--approval-out-dir", type=Path, default=Path("./var/approval-out"))
    parser.add_argument("--webhook-url", default=None)
    parser.add_argument("--response-url", default=None)
    parser.add_argument("--telegram-bot-token", default=None)
    parser.add_argument("--telegram-chat-id", default=None)
    parser.add_argument(
        "--approval-timeout",
        type=float,
        default=300.0,
        help="seconds to wait for an approval decision (default 300 = 5 min)",
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stderr,
    )
    log = logging.getLogger("gateway")

    catalog = Catalog(args.config)
    catalog.load()
    log.info("loaded %d tools from %s", len(catalog), args.config)

    audit = AuditLog(args.audit)
    alw = Allowlist(catalog)

    # v0.2.0: load command allowlist policy
    policy = None
    if not args.no_policy:
        policy_path = args.policy if args.policy is not None else None
        try:
            policy = load_default() if policy_path is None else load_policy(policy_path)
            log.info("loaded v0.2.0 policy: %d commands, %d deny patterns",
                     len(policy.commands), len(policy.deny_commands))
        except Exception as exc:  # noqa: BLE001
            log.warning("failed to load policy: %s (continuing without)", exc)

    # v0.2.0: load custom redaction patterns
    redacted_count = load_redaction_patterns(args.redaction_patterns)
    if redacted_count:
        log.info("registered %d custom redaction pattern(s)", redacted_count)

    aq = ApprovalQueue(args.approval_store)
    sandbox = _build_sandbox_from_catalog(catalog)
    transport = _build_transport(args)
    approver = (
        Approver(queue=aq, transport=transport, timeout_seconds=args.approval_timeout)
        if transport is not None
        else None
    )

    proxy = StdioProxy(
        catalog, audit, alw, aq,
        client_name=args.client, policy=policy,
    )
    proxy.set_sandbox(sandbox)
    # store approver on the proxy so tools/handlers can find it later
    proxy.approver = approver  # type: ignore[attr-defined]

    if not args.no_approval_server:
        try:
            aq.start_http(port=args.approval_port)
            log.info("approval HTTP server on http://127.0.0.1:%d", args.approval_port)
        except OSError as exc:
            log.warning("approval HTTP server failed to start: %s", exc)

    log.info("mcp-approval-gateway v0.2.0 stdio proxy starting (client=%s)", args.client)
    proxy.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
