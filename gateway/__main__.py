"""CLI entry: `mcp-gateway` command.

Wires Catalog + Sandbox + AuditLog + Allowlist + ApprovalQueue + StdioProxy
into a single non-interactive JSON-RPC stdio server. Approval decisions come
from the HTTP API on :8813, NEVER from stdin (that's the bug this exists to
fix: interactive prompts leak `^[[D` escape codes into the JSON-RPC stream).

Usage:
    mcp-gateway --config config/catalog.example.yaml
    mcp-gateway --config cat.yaml --audit var/audit.jsonl --approval-port 8813
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from gateway.allowlist import Allowlist
from gateway.approval import ApprovalQueue
from gateway.audit import AuditLog
from gateway.catalog import Catalog
from gateway.sandbox import Sandbox
from gateway.stdio import StdioProxy


def _build_sandbox_from_catalog(catalog: Catalog) -> Sandbox:
    """Use the most restrictive settings across the catalog as a default."""
    timeouts = [
        s.timeout_ms for s in catalog.list() if getattr(s, "timeout_ms", None)
    ]
    cwds = sorted({c for s in catalog.list() for c in getattr(s, "allowed_cwds", []) if c})
    return Sandbox(
        default_timeout_ms=max(timeouts) if timeouts else 30000,
        allowed_cwds=cwds or None,
    )


def main() -> int:
    parser = argparse.ArgumentParser(prog="mcp-gateway")
    parser.add_argument("--config", type=Path, required=True, help="catalog YAML")
    parser.add_argument("--audit", type=Path, default=Path("./var/audit.jsonl"))
    parser.add_argument("--approval-store", type=Path, default=Path("./var/approvals.jsonl"))
    parser.add_argument("--approval-port", type=int, default=8813)
    parser.add_argument("--no-approval-server", action="store_true",
                        help="skip the HTTP approval server (useful for tests)")
    parser.add_argument("--client", default="stdio", help="label written to audit entries")
    parser.add_argument("--log-level", default="INFO")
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
    aq = ApprovalQueue(args.approval_store)
    sandbox = _build_sandbox_from_catalog(catalog)
    proxy = StdioProxy(catalog, audit, alw, aq, client_name=args.client)
    proxy.set_sandbox(sandbox)

    if not args.no_approval_server:
        try:
            aq.start_http_server(host="127.0.0.1", port=args.approval_port)
            log.info("approval HTTP server on http://127.0.0.1:%d", args.approval_port)
        except OSError as exc:
            log.warning("approval HTTP server failed to start: %s", exc)

    log.info("mcp-approval-gateway stdio proxy starting (client=%s)", args.client)
    proxy.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())