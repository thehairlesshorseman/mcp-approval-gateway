"""v0.2.0: built-in MCP tools (audit_query + policy_list) tests."""

from __future__ import annotations

import json
from pathlib import Path


from gateway.allowlist import Allowlist
from gateway.approval import ApprovalQueue
from gateway.audit import AuditLog, DecisionCode
from gateway.catalog import Catalog
from gateway.policy import Policy
from gateway.stdio import StdioProxy
from gateway.tools_extra import audit_query_tool, policy_list_tool


CATALOG_YAML = """\
catalog:
  - name: shell.exec
    backend: shell
    operation: exec
    risk: low
    description: Run a shell command in the sandbox
    timeout_ms: 5000
    redaction: []
"""


def _proxy(tmp_path: Path, *, policy: Policy | None = None) -> StdioProxy:
    cat_path = tmp_path / "cat.yaml"
    cat_path.write_text(CATALOG_YAML, encoding="utf-8")
    cat = Catalog(cat_path)
    cat.load()
    audit = AuditLog(tmp_path / "audit.jsonl")
    alw = Allowlist(cat)
    aq = ApprovalQueue(tmp_path / "approvals.jsonl")
    return StdioProxy(cat, audit, alw, aq, client_name="test-client", policy=policy)


def test_tools_list_includes_builtins(tmp_path: Path) -> None:
    proxy = _proxy(tmp_path)
    line = proxy.handle_line(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    )
    assert line is not None
    out = json.loads(line)
    names = {t["name"] for t in out["result"]["tools"]}
    assert "shell.exec" in names
    assert "audit_query" in names
    assert "policy_list" in names


def test_audit_query_returns_empty_log(tmp_path: Path) -> None:
    proxy = _proxy(tmp_path)
    line = proxy.handle_line(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "audit_query", "arguments": {"limit": 5}},
            }
        )
    )
    out = json.loads(line)
    entries = out["result"].get("entries", [])
    assert entries == []


def test_audit_query_returns_recent_entries(tmp_path: Path) -> None:
    proxy = _proxy(tmp_path)
    for i in range(3):
        proxy.audit.append_event(
            request_id=f"r{i}",
            client="test",
            tool="shell.exec",
            decision=DecisionCode.ALLOWED,
            args_redacted={"i": i},
        )
    line = proxy.handle_line(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "audit_query", "arguments": {"limit": 10}},
            }
        )
    )
    out = json.loads(line)
    entries = out["result"]["entries"]
    assert len(entries) == 3
    assert entries[0]["request_id"] == "r0"
    assert entries[-1]["request_id"] == "r2"


def test_audit_query_filters_by_decision(tmp_path: Path) -> None:
    proxy = _proxy(tmp_path)
    proxy.audit.append_event(
        request_id="r1",
        client="test",
        tool="x",
        decision=DecisionCode.ALLOWED,
        args_redacted={},
    )
    proxy.audit.append_event(
        request_id="r2",
        client="test",
        tool="x",
        decision=DecisionCode.BLOCKED,
        args_redacted={},
    )
    line = proxy.handle_line(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "audit_query",
                    "arguments": {"limit": 50, "decision": "BLOCKED"},
                },
            }
        )
    )
    out = json.loads(line)
    entries = out["result"]["entries"]
    assert len(entries) == 1
    assert entries[0]["decision"] == "BLOCKED"


def test_policy_list_no_policy_returns_empty(tmp_path: Path) -> None:
    proxy = _proxy(tmp_path, policy=None)
    line = proxy.handle_line(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "policy_list", "arguments": {}},
            }
        )
    )
    out = json.loads(line)
    assert out["result"]["policy"] == {}


def test_policy_list_with_default_policy(tmp_path: Path) -> None:
    from gateway.policy import load_default

    proxy = _proxy(tmp_path, policy=load_default())
    line = proxy.handle_line(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "policy_list", "arguments": {}},
            }
        )
    )
    out = json.loads(line)
    p = out["result"]["policy"]
    assert p["version"] == "0.2.1"
    assert any(c["command"] == "ls" for c in p["commands"])


def test_policy_blocks_deny_command(tmp_path: Path) -> None:
    from gateway.policy import load_default

    proxy = _proxy(tmp_path, policy=load_default())
    line = proxy.handle_line(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "shell.exec",
                    "arguments": {"command": "rm -rf /"},
                },
            }
        )
    )
    out = json.loads(line)
    assert "error" in out
    assert "policy denied" in out["error"]["message"].lower()


def test_policy_blocks_unknown_command(tmp_path: Path) -> None:
    from gateway.policy import load_default

    proxy = _proxy(tmp_path, policy=load_default())
    line = proxy.handle_line(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "shell.exec",
                    "arguments": {"command": "wget https://example.com"},
                },
            }
        )
    )
    out = json.loads(line)
    assert "error" in out
    # Either policy denied or allowlist denied — both OK
    msg = out["error"]["message"].lower()
    assert "denied" in msg or "allowlist" in msg


def test_tools_extra_helpers_unit() -> None:
    # Direct calls to the helper functions
    out = audit_query_tool(None, {})
    assert out["entries"] == []
    out = policy_list_tool(None)
    assert out["policy"] == {}
