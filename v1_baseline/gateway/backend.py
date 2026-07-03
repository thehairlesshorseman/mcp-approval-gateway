"""Backend implementations: filesystem, shell, hermes.

These are the actual tool execution engines. Policy + audit run BEFORE this.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any


def run_filesystem(operation: str, args: dict[str, Any]) -> Any:
    if operation == "read":
        return Path(args["path"]).read_text(encoding="utf-8")
    if operation == "write":
        p = Path(args["path"])
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(args["content"], encoding="utf-8")
        return {"wrote": str(p), "bytes": len(args["content"])}
    raise ValueError(f"unknown filesystem operation: {operation}")


def run_shell(command: str, cwd: str | None = None, timeout_ms: int = 30000) -> dict[str, Any]:
    proc = subprocess.run(
        command,
        shell=True,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout_ms / 1000,
        env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"},
    )
    return {
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "returncode": proc.returncode,
    }
