"""CLI entry: `mcp-gateway` command.

Implemented after chains 3-9 land.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(prog="mcp-gateway")
    parser.add_argument("--config", type=Path, required=True, help="catalog YAML")
    parser.add_argument("--audit", type=Path, default=Path("./var/audit.jsonl"))
    parser.add_argument("--approval-store", type=Path, default=Path("./var/approvals.jsonl"))
    parser.add_argument("--approval-port", type=int, default=8813)
    parser.add_argument("--mode", choices=["stdio", "serve"], default="stdio")
    args = parser.parse_args()

    from gateway.catalog import Catalog
    catalog = Catalog(args.config)
    catalog.load()
    print(f"gateway: loaded {len(catalog)} tools from {args.config}", file=sys.stderr)
    print(f"gateway: mode={args.mode} audit={args.audit} approval_port={args.approval_port}", file=sys.stderr)
    # Implementation wired in by integration step
    print("gateway: not yet implemented — see __init__.py for surface", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())