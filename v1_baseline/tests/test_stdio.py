"""Tests for gateway.stdio — Chain 3."""

from __future__ import annotations

import json


from gateway.approval import ApprovalQueue
from gateway.audit import AuditLog
from gateway.allowlist import Allowlist
from gateway.catalog import Catalog
from gateway.sandbox import Sandbox
from gateway.stdio import StdioProxy


def _build(catalog_path, audit_path):
    cat = Catalog(catalog_path)
    cat.load()
    audit = AuditLog(path=audit_path)
    alw = Allowlist(cat)
    aq = ApprovalQueue()
    return cat, audit, alw, aq


def test_initialize_returns_server_info(catalog_path, tmp_audit_log):
    _, audit, alw, aq = _build(catalog_path, tmp_audit_log)
    proxy = StdioProxy(_build(catalog_path, tmp_audit_log)[0], audit, alw, aq)
    line = proxy.handle_line(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
    resp = json.loads(line)
    assert resp["id"] == 1
    assert resp["result"]["serverInfo"]["name"] == "mcp-approval-gateway"


def test_tools_list_returns_catalog_tools(catalog_path, tmp_audit_log):
    cat, audit, alw, aq = _build(catalog_path, tmp_audit_log)
    proxy = StdioProxy(cat, audit, alw, aq)
    line = proxy.handle_line(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
    resp = json.loads(line)
    names = {t["name"] for t in resp["result"]["tools"]}
    assert "shell.echo" in names
    assert "fs.read" in names


def test_unknown_tool_returns_error(catalog_path, tmp_audit_log):
    cat, audit, alw, aq = _build(catalog_path, tmp_audit_log)
    proxy = StdioProxy(cat, audit, alw, aq)
    line = proxy.handle_line(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "does.not.exist", "arguments": {}},
            }
        )
    )
    resp = json.loads(line)
    assert "error" in resp
    assert resp["error"]["code"] == -32004


def test_allow_echo_executes(catalog_path, tmp_audit_log):
    cat, audit, alw, aq = _build(catalog_path, tmp_audit_log)
    proxy = StdioProxy(cat, audit, alw, aq)
    line = proxy.handle_line(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "shell.echo", "arguments": {"command": "echo hi"}},
            }
        )
    )
    resp = json.loads(line)
    assert "result" in resp
    text = resp["result"]["content"][0]["text"]
    assert "hi" in text


def test_dangerous_command_blocked(catalog_path, tmp_audit_log):
    cat, audit, alw, aq = _build(catalog_path, tmp_audit_log)
    proxy = StdioProxy(cat, audit, alw, aq)
    line = proxy.handle_line(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "shell.dangerous", "arguments": {"command": "rm -rf /"}},
            }
        )
    )
    resp = json.loads(line)
    assert "error" in resp
    assert resp["error"]["code"] == -32004


def test_audit_log_records_allow_and_deny(catalog_path, tmp_audit_log):
    cat, audit, alw, aq = _build(catalog_path, tmp_audit_log)
    proxy = StdioProxy(cat, audit, alw, aq)
    proxy.handle_line(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "shell.echo", "arguments": {"command": "echo ok"}},
            }
        )
    )
    proxy.handle_line(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "shell.dangerous", "arguments": {"command": "rm -rf /"}},
            }
        )
    )
    ok, count = audit.verify()
    assert ok
    assert count == 2


def test_secret_args_redacted_in_audit(catalog_path, tmp_audit_log):
    cat, audit, alw, aq = _build(catalog_path, tmp_audit_log)
    proxy = StdioProxy(cat, audit, alw, aq)
    # Pass a "secret" via shell.dangerous which has critical risk + redaction keys
    proxy.handle_line(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "shell.dangerous",
                    "arguments": {"command": "rm -rf /", "api_key": "sk-abcdef123456"},
                },
            }
        )
    )
    text = tmp_audit_log.read_text()
    assert "sk-abcdef123456" not in text
    assert "[REDACTED" in text


def test_notification_returns_none(catalog_path, tmp_audit_log):
    cat, audit, alw, aq = _build(catalog_path, tmp_audit_log)
    proxy = StdioProxy(cat, audit, alw, aq)
    line = proxy.handle_line(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}))
    assert line is None


def test_unknown_method_returns_method_not_found(catalog_path, tmp_audit_log):
    cat, audit, alw, aq = _build(catalog_path, tmp_audit_log)
    proxy = StdioProxy(cat, audit, alw, aq)
    line = proxy.handle_line(json.dumps({"jsonrpc": "2.0", "id": 9, "method": "bogus/method"}))
    resp = json.loads(line)
    assert "error" in resp
    assert resp["error"]["code"] == -32601


def test_parse_error_returns_jsonrpc_error(catalog_path, tmp_audit_log):
    cat, audit, alw, aq = _build(catalog_path, tmp_audit_log)
    proxy = StdioProxy(cat, audit, alw, aq)
    line = proxy.handle_line("not-json")
    resp = json.loads(line)
    assert resp["error"]["code"] == -32700


def test_sandbox_attached_executes_through_sandbox(catalog_path, tmp_audit_log):
    cat, audit, alw, aq = _build(catalog_path, tmp_audit_log)
    proxy = StdioProxy(cat, audit, alw, aq)
    proxy.set_sandbox(Sandbox(default_timeout_ms=5000))
    line = proxy.handle_line(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "shell.echo", "arguments": {"command": "echo from-sandbox"}},
            }
        )
    )
    resp = json.loads(line)
    assert "result" in resp
    assert "from-sandbox" in resp["result"]["content"][0]["text"]
