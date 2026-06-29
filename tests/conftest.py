"""Shared pytest fixtures for the mcp-approval-gateway test suite.

Per-module tests (test_stdio.py, test_approval.py, test_allowlist.py,
test_sandbox.py) are written by the SWE agents and land via the
feat/<module>-agent branches. Integration tests (test_integration.py)
wire all four together and are added in the integrator step.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

import pytest


@pytest.fixture
def tmp_audit_log(tmp_path: Path) -> Path:
    """Path to a fresh JSONL audit log file."""
    p = tmp_path / "audit.jsonl"
    p.touch()
    return p


@pytest.fixture
def catalog_path(tmp_path: Path) -> Path:
    """Write a minimal catalog.yaml for tests that load a real Catalog."""
    p = tmp_path / "catalog.yaml"
    p.write_text(
        """
version: 1
tools:
  - name: fs.read
    description: Read a file from disk
    risk: low
    backend: filesystem
    args:
      path:
        kind: path
        allow: ["*"]
        deny: ["/etc/shadow", "/etc/passwd"]
        redaction: []
  - name: fs.write
    description: Write a file
    risk: medium
    backend: filesystem
    requires_approval: true
    args:
      path:
        kind: path
        allow: ["*"]
        redaction: []
      content:
        kind: string
        allow: ["*"]
        redaction: ["api_key", "secret", "password"]
  - name: shell.echo
    description: Echo a string (safe demo tool)
    risk: low
    backend: shell
    args:
      message:
        kind: string
        allow: ["*"]
        redaction: []
    allow_commands:
      - "^echo\\b"
  - name: shell.dangerous
    description: Run rm -rf, requires explicit approval
    risk: critical
    backend: shell
    requires_approval: true
    args:
      target:
        kind: string
        allow: ["*"]
        redaction: []
    allow_commands:
      - "^rm\\s+-rf\\s+/tmp/[A-Za-z0-9_-]+$"
    deny_commands:
      - "^rm\\s+-rf\\s+/$"
"""
    )
    return p
