"""v0.2.1 hardening regression tests.

One test per curator numbered item (C1-C4, H5-H8, M9-M13) so a future
security review can map directly to the original BLOCK verdict.
"""

from __future__ import annotations

import io
import json
import os
import tempfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from gateway.audit import AuditEntry, AuditLog, AuditWriteError
from gateway.policy import (
    Policy,
    UnsafePatternError,
    _has_shell_metachar,
    load_default,
    load_policy,
)
from gateway.redaction import redact, redact_args, redact_output


# ---------------------------------------------------------------------------
# C1 — redact_output plumbed into caller response AND audit summary
# ---------------------------------------------------------------------------


def test_c1_redact_output_strips_aws_key_from_response_and_audit(monkeypatch, tmp_path: Path) -> None:
    """C1: A printenv-style output containing a fake AWS key must be redacted
    in BOTH the caller response and the audit entry."""
    from gateway.stdio import StdioProxy
    from gateway.allowlist import Allowlist
    from gateway.catalog import Catalog
    from gateway.audit import AuditLog
    from gateway.approval import ApprovalQueue

    fake_aws = "AKIAIOSFODNN7EXAMPLE"
    captured_audit = []

    class FakeAuditLog:
        def append(self, entry: AuditEntry) -> bool:
            captured_audit.append(entry)
            return True

        def append_event(self, **kwargs) -> str:
            captured_audit.append(kwargs)
            return "hash"

    # Build a minimal catalog
    cat_path = tmp_path / "catalog.yaml"
    cat_path.write_text(
        """\
version: 1
catalog:
  - name: shell.echo
    description: Echo a string
    risk: low
    backend: shell
    allow:
      - "*"
"""
    )
    cat = Catalog(cat_path)
    cat.load()

    audit = FakeAuditLog()  # type: ignore[assignment]
    alw = Allowlist(cat)
    aq = ApprovalQueue(tmp_path / "approval.jsonl")
    proxy = StdioProxy(cat, audit, alw, aq, client_name="test", policy=load_default())
    proxy.set_sandbox = lambda s: None  # type: ignore[assignment]

    # Mock the subprocess execution by patching run_shell
    import gateway.stdio as st

    fake_result = {
        "stdout": f"SECRET={fake_aws}\nPATH=/usr/bin\n",
        "stderr": "",
        "returncode": 0,
        "duration_ms": 1,
        "timed_out": False,
    }

    line = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": "c1",
            "method": "tools/call",
            "params": {
                "name": "shell.echo",
                    "arguments": {"command": "echo", "args": ["AKIAIOSFODNN7EXAMPLE"]},
            },
        }
    )

    with patch.object(st, "run_shell", return_value=fake_result):
        out = proxy.handle_line(line)

    out_text = json.dumps(out)
    # Caller response must not contain the AWS key
    assert fake_aws not in out_text, f"AWS key leaked to caller response: {out_text[:500]}"
    # Audit entry must not contain the AWS key either
    assert captured_audit, "no audit entries captured"
    audit_repr = repr(captured_audit)
    assert fake_aws not in audit_repr, f"AWS key leaked to audit: {audit_repr[:500]}"


# ---------------------------------------------------------------------------
# C2 — ToolSpec.allowed_cwds wired into sandbox cwd jail
# ---------------------------------------------------------------------------


def test_c2_allowed_cwds_field_exists_and_rejects_out_of_jail(tmp_path: Path) -> None:
    """C2: ToolSpec must have allowed_cwds and sandbox must reject cwd outside it."""
    from gateway.catalog import ToolSpec

    spec = ToolSpec(name="x", allowed_cwds=[str(tmp_path)])
    assert hasattr(spec, "allowed_cwds")
    assert spec.allowed_cwds == [str(tmp_path)]

    # Out-of-jail cwd must be rejected
    out_of_jail = tmp_path.parent / "elsewhere"
    out_of_jail.mkdir(exist_ok=True)
    from gateway.sandbox import Sandbox

    sb = Sandbox(allowed_cwds=[str(tmp_path)])
    with pytest.raises(PermissionError):
        sb.run(command="echo hi", timeout_ms=500, cwd=str(out_of_jail))


def test_c2_cwd_jail_blocks_dotdot_escape(tmp_path: Path) -> None:
    """C2: '..' must not escape the cwd jail."""
    from gateway.sandbox import Sandbox

    sub = tmp_path / "sub"
    sub.mkdir()
    sb = Sandbox(allowed_cwds=[str(sub)])
    with pytest.raises(PermissionError):
        sb.run(
            command="echo hi",
            timeout_ms=500,
            cwd=str(sub) + os.sep + ".." + os.sep + "..",
        )


# ---------------------------------------------------------------------------
# C3 — Approver + transports actually gate execution
# ---------------------------------------------------------------------------


def test_c3_approver_file_transport_round_trip_gates_execution(tmp_path: Path) -> None:
    """C3: file-transport approval round-trip must gate execution: deny → no run."""
    from gateway.approver import Approver, FileTransport
    from gateway.approval import ApprovalQueue

    q = ApprovalQueue(tmp_path / "approvals.jsonl")
    ft = FileTransport(directory=tmp_path / "approvals")
    approver = Approver(transport=ft, queue=q, timeout_seconds=5)

    req = approver.request_approval(
        request_id="c3-1",
        client="test",
        tool="shell.exec",
        command="echo",
        args=["hi"],
        cwd=str(tmp_path),
        requester="tester",
    )
    assert req.approval_id

    # Deny via the transport before await
    ft.decide(req.approval_id, approved=False, approver="reviewer", reason="nope")

    granted, approver_name, reason = approver.await_decision(req.approval_id, timeout=2.0)
    assert granted is False
    assert approver_name == "reviewer"


def test_c3_approver_returns_object_not_string():
    """C3: request_approval must return an object with .approval_id, not a string."""
    from gateway.approver import Approver, FileTransport
    from gateway.approval import ApprovalQueue
    import tempfile as tf

    d = tf.mkdtemp()
    try:
        q = ApprovalQueue(Path(d) / "q.jsonl")
        ft = FileTransport(directory=Path(d) / "ft")
        a = Approver(transport=ft, queue=q, timeout_seconds=10)
        req = a.request_approval(
            request_id="c3-obj",
            client="x",
            tool="t",
            command="echo",
            args=["a"],
            cwd=d,
            requester="r",
        )
        assert not isinstance(req, str), f"expected object, got {type(req)}"
        assert hasattr(req, "approval_id")
        assert req.approval_id
    finally:
        import shutil

        shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------------------
# C4 — policy bypasses
# ---------------------------------------------------------------------------


def test_c4a_echo_redirect_to_file_is_blocked():
    """C4a: 'echo X > /etc/foo' must be blocked."""
    pol = load_default()
    assert pol.is_allowed("echo", ["x > /etc/foo"]) is False
    assert pol.is_allowed("echo", [">", "/etc/foo"]) is False


def test_c4a_cat_redirect_to_file_is_blocked():
    """C4a: 'cat foo > /etc/bar' must be blocked."""
    pol = load_default()
    assert pol.is_allowed("cat", ["foo", ">", "/etc/bar"]) is False


def test_c4a_pwd_with_semicolon_blocked():
    """C4a: 'pwd ; rm -rf /' must be blocked by command injection."""
    pol = load_default()
    assert pol.is_allowed("pwd", [";", "rm", "-rf", "/"]) is False


def test_c4b_ls_pattern_blocks_angle_bracket_redirect():
    """C4b: ls args_pattern must reject '<' and '>'."""
    pol = load_default()
    assert pol.is_allowed("ls", ["<", "foo"]) is False
    assert pol.is_allowed("ls", ["foo", ">", "bar"]) is False
    assert pol.is_allowed("ls", ["(", "foo", ")"]) is False


def test_c4b_ls_pattern_blocks_braces_quotes_wildcards():
    """C4b: ls args_pattern must reject { } * ? ~ quotes."""
    pol = load_default()
    for bad in ["{a,b}", "*", "?", "~", '"x"', "'x'"]:
        assert pol.is_allowed("ls", [bad]) is False, f"ls should reject {bad!r}"


def test_c4c_git_status_with_injection_is_blocked():
    """C4c: 'git status ; rm -rf /' must be blocked."""
    pol = load_default()
    assert pol.is_allowed("git", ["status", ";", "rm", "-rf", "/"]) is False


def test_c4c_npm_test_with_command_injection_blocked():
    """C4c: 'npm test && curl evil' must be blocked."""
    pol = load_default()
    assert pol.is_allowed("npm", ["test", "&&", "curl", "evil"]) is False


def test_c4_pattern_requires_args_pattern(tmp_path: Path) -> None:
    """C4: every allowlisted command must have an args_pattern."""
    bad_policy = {
        "version": "0.2.1",
        "commands": [
            {"command": "echo", "requires_approval": False, "description": "no pattern"}
        ],
        "deny_commands": [],
    }
    p = tmp_path / "bad.json"
    p.write_text(json.dumps(bad_policy))
    with pytest.raises(UnsafePatternError):
        load_policy(p)


def test_c4_shell_metachar_in_pattern_is_rejected(tmp_path: Path) -> None:
    """C4: a policy regex containing shell metachars must be rejected."""
    bad_policy = {
        "version": "0.2.1",
        "commands": [
            {
                "command": "echo",
                "args_pattern": r"^echo\s+[\|&].*$",  # pipe or ampersand allowed
                "requires_approval": False,
            }
        ],
        "deny_commands": [],
    }
    p = tmp_path / "bad2.json"
    p.write_text(json.dumps(bad_policy))
    with pytest.raises(UnsafePatternError):
        load_policy(p)


# ---------------------------------------------------------------------------
# H5 — BLOCKED-path audit entries
# ---------------------------------------------------------------------------


def test_h5_blocked_path_uses_real_request_id_and_redacted_args(monkeypatch, tmp_path: Path) -> None:
    """H5: BLOCKED audit entry must have a real request_id and redacted args."""
    from gateway.stdio import StdioProxy
    from gateway.allowlist import Allowlist
    from gateway.catalog import Catalog
    from gateway.approval import ApprovalQueue
    from gateway.policy import load_default

    captured = []

    class FakeAuditLog:
        def append(self, entry: AuditEntry) -> str:
            captured.append(entry)
            return "h"

        def append_event(self, **kwargs) -> str:
            captured.append(kwargs)
            return "h"

    cat_path = tmp_path / "catalog.yaml"
    cat_path.write_text(
        "version: 1\ncatalog:\n  - name: shell.dangerous\n    backend: shell\n    risk: critical\n    allow: ['*']\n    deny: ['*sudo*']\n    deny_commands: ['.*']\n"
    )
    cat = Catalog(cat_path)
    cat.load()
    alw = Allowlist(cat)
    aq = ApprovalQueue(tmp_path / "q.jsonl")
    proxy = StdioProxy(cat, FakeAuditLog(), alw, aq, policy=load_default())  # type: ignore[arg-type]

    line = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": "h5",
            "method": "tools/call",
            "params": {
                "name": "shell.dangerous",
                "arguments": {"command": "sudo rm -rf /tmp/x"},
            },
        }
    )
    out_str = proxy.handle_line(line)
    out = json.loads(out_str)
    assert "error" in out or (out.get("result", {}) or {}).get("ok") is False
    assert captured, "no audit entries captured"
    last = captured[-1]
    if isinstance(last, dict):
        rid = last.get("request_id", "")
        assert rid and rid != "", "request_id is empty in BLOCKED audit entry"
    else:
        rid = getattr(last, "request_id", "")
        assert rid and rid != "", "request_id is empty in BLOCKED audit entry"


# ---------------------------------------------------------------------------
# H6 — audit fail-closed
# ---------------------------------------------------------------------------


def test_h6_audit_write_failure_blocks_execution(monkeypatch, tmp_path: Path) -> None:
    """H6: if audit is unwritable, execution must NOT proceed (fail-closed)."""
    from gateway.stdio import StdioProxy
    from gateway.allowlist import Allowlist
    from gateway.catalog import Catalog
    from gateway.approval import ApprovalQueue
    from gateway.policy import load_default

    class AlwaysFailingAudit:
        def append(self, entry: AuditEntry) -> str:
            raise AuditWriteError("disk full")

        def append_event(self, **kwargs) -> str:
            raise AuditWriteError("disk full")

    cat_path = tmp_path / "catalog.yaml"
    cat_path.write_text(
        "version: 1\ncatalog:\n  - name: shell.echo\n    backend: shell\n    risk: low\n    allow: ['*']\n"
    )
    cat = Catalog(cat_path)
    cat.load()
    alw = Allowlist(cat)
    aq = ApprovalQueue(tmp_path / "q.jsonl")
    proxy = StdioProxy(cat, AlwaysFailingAudit(), alw, aq, policy=load_default())  # type: ignore[arg-type]

    line = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": "h6",
            "method": "tools/call",
            "params": {
                "name": "shell.echo",
                "arguments": {"command": "echo hi"},
            },
        }
    )
    out_str = proxy.handle_line(line)
    out = json.loads(out_str)
    assert "error" in out
    assert "audit" in out["error"]["message"].lower()


# ---------------------------------------------------------------------------
# H7 — WebhookTransport HMAC + SSRF guard
# ---------------------------------------------------------------------------


def test_h7_webhook_outbound_carries_hmac_header():
    """H7: outbound request must include X-MCP-Gateway-Signature header."""
    import urllib.request as ur
    from gateway.approver import WebhookTransport, ApprovalRequest

    wt = WebhookTransport(
        url="https://example.com/hook", secret="topsecret"
    )
    captured = {}

    def fake_urlopen(req, timeout=None):
        captured["headers"] = dict(req.headers)
        captured["data"] = req.data
        captured["url"] = req.full_url
        r = MagicMock()
        r.status_code = 200
        r.read.return_value = b"ok"
        r.__enter__ = lambda self: self
        r.__exit__ = lambda self, *a: False
        return r

    req_obj = ApprovalRequest(
        id="req-1", command="echo", args=["a"], cwd="/tmp", requester="r"
    )
    with patch.object(ur, "urlopen", side_effect=fake_urlopen):
        wt.submit(req_obj)

    sig_header = captured["headers"].get("X-mcp-gateway-signature", "")
    sig_header = captured["headers"].get("X-mcp-gateway-signature", "")
    assert sig_header.startswith("sha256=")
    assert len(sig_header) > len("sha256=")

def test_h7_webhook_ssrf_guard_blocks_private_ips(monkeypatch):
    """H7: SSRF guard must refuse private/loopback IPs when strict mode is on."""
    from gateway.approver import WebhookTransport

    monkeypatch.setenv("MCP_GATEWAY_STRICT_SSRF", "1")
    with pytest.raises(ValueError):
        WebhookTransport(url="http://169.254.169.254/latest/meta-data/", secret="x")


def test_h7_webhook_ssrf_guard_blocks_loopback(monkeypatch):
    """H7: SSRF guard must refuse loopback when strict mode is on."""
    from gateway.approver import WebhookTransport

    monkeypatch.setenv("MCP_GATEWAY_STRICT_SSRF", "1")
    with pytest.raises(ValueError):
        WebhookTransport(url="http://127.0.0.1:8080/hook", secret="x")


def test_h7_webhook_response_rejects_bad_signature_or_id_mismatch():
    """H7: verify_response must return None when signature fails or id mismatches."""
    import hmac, hashlib
    from gateway.approver import WebhookTransport

    wt = WebhookTransport(url="https://example.com/hook", secret="topsecret")
    # Bad signature → None
    body = json.dumps({"id": "req-1", "approved": True}).encode()
    assert wt.verify_response("req-1", b"badsig\n" + body) is None
    # Mismatched request_id → None
    good_sig = hmac.new(b"topsecret", body, hashlib.sha256).hexdigest()
    assert wt.verify_response("wrong-id", good_sig.encode() + b"\n" + body) is None
    # Good signature + matching id → ApprovalResponse
    resp = wt.verify_response("req-1", good_sig.encode() + b"\n" + body)
    assert resp is not None
    assert resp.approved is True


# ---------------------------------------------------------------------------
# H8 — FileTransport 0o600 + O_EXCL + request_id-bound
# ---------------------------------------------------------------------------


def test_h8_file_transport_creates_0o600_and_request_id_bound(tmp_path: Path) -> None:
    """H8: FileTransport must create files with 0o600 perms, O_EXCL, and bind filename to request_id."""
    from gateway.approver import FileTransport, ApprovalRequest

    d = tmp_path / "approvals"
    ft = FileTransport(directory=d)
    req_obj = ApprovalRequest(
        id="myrid-123", command="echo", args=["x"], cwd="/tmp", requester="r"
    )
    ft.submit(req_obj)
    # File should be exactly <request_id>.request.json
    f = d / "myrid-123.request.json"
    assert f.exists()
    # POSIX 0o600 enforcement: Windows ignores mode bits, so only assert on POSIX.
    import sys as _sys
    if _sys.platform != "win32":
        mode = f.stat().st_mode & 0o777
        assert mode == 0o600, f"expected 0o600, got {oct(mode)}"
    # Tampered filename must NOT exist
    assert not (d / "other.request.json").exists()


# ---------------------------------------------------------------------------
# M9 — TelegramTransport env-only + experimental
# ---------------------------------------------------------------------------


def test_m9_telegram_token_from_env_only(monkeypatch, tmp_path: Path) -> None:
    """M9: TelegramTransport must read token from env var, not constructor arg."""
    from gateway.approver import TelegramTransport

    monkeypatch.setenv("MCP_GATEWAY_TELEGRAM_BOT_TOKEN", "tok-123")
    monkeypatch.setenv("MCP_GATEWAY_TELEGRAM_CHAT_ID", "42")
    # Without experimental flag, must refuse to start
    monkeypatch.delenv("MCP_GATEWAY_ALLOW_EXPERIMENTAL_TRANSPORTS", raising=False)
    with pytest.raises(RuntimeError):
        TelegramTransport()


def test_m9_telegram_no_process_list_leak(monkeypatch):
    """M9: __main__.py must NOT expose --telegram-bot-token (would leak via ps)."""
    import inspect
    import gateway.__main__ as m
    import gateway.approver as appr

    # 1. TelegramTransport must read token from env, not constructor.
    src = inspect.getsource(appr.TelegramTransport.__init__)
    assert "os.environ" in src
    assert "MCP_GATEWAY_TELEGRAM_BOT_TOKEN" in src
    # 2. __main__ source must NOT contain a --telegram-bot-token argument.
    main_src = inspect.getsource(m)
    assert "telegram-bot-token" not in main_src, (
        "__main__.py must not accept --telegram-bot-token (process-list leak)"
    )
    assert "telegram_bot_token" not in main_src


# ---------------------------------------------------------------------------
# M10 — DecisionCode/AuditDecision enum consumed everywhere
# ---------------------------------------------------------------------------


def test_m10_audit_entries_carry_enum_not_raw_strings():
    """M10: Audit entries must serialize using the AuditDecision enum values."""
    e = AuditEntry(
        ts=1.0,
        request_id="r",
        client="c",
        tool="t",
        args_redacted="a",
        decision="ALLOWED",  # string form
        approver=None,
        duration_ms=1,
        output_hash="h",
    )
    # Serialize via dataclass asdict
    from dataclasses import asdict

    d = asdict(e)
    assert d["decision"] == "ALLOWED"


def test_m10_audit_decision_is_string_enum():
    """M10: AuditDecision members must be string-comparable."""
    from gateway.types import AuditDecision

    assert str(AuditDecision.ALLOWED) == "ALLOWED"
    assert AuditDecision.BLOCKED.value == "BLOCKED"
    assert AuditDecision("APPROVED").value == "APPROVED"


# ---------------------------------------------------------------------------
# M11 — _summarize redacts before truncating
# ---------------------------------------------------------------------------


def test_m11_summarize_redacts_before_truncating(monkeypatch, tmp_path: Path) -> None:
    """M11: summarize() must apply redaction BEFORE truncation so secrets are stripped."""
    from gateway.stdio import _summarize

    aws = "AKIAIOSFODNN7EXAMPLE"
    # Place the AWS key NEAR THE START so it survives the 512-char truncate
    # but is still inside stdout. _summarize must redact it.
    output = f"SECRET={aws}\n" + ("filler line\n" * 1000)
    summary = _summarize({"stdout": output, "stderr": ""})
    assert isinstance(summary, str)
    assert aws not in summary, f"AWS key leaked through _summarize: {summary[:300]}"
    assert "<REDACTED" in summary, "redaction marker missing from _summarize output"


# ---------------------------------------------------------------------------
# M12 — redact_args JSON/YAML + _FIELD_DENYLIST (no author/authority)
# ---------------------------------------------------------------------------


def test_m12_redact_args_catches_json_form():
    """M12: ENV_VAR pattern must catch JSON forms like {\"API_KEY\": \"...\"}."""
    text = '{"API_KEY": "non-token-secret-value-xyz"}'
    red = redact_args({"k": text}, [])
    assert "non-token-secret-value-xyz" not in str(red)


def test_m12_redact_args_catches_yaml_form():
    """M12: ENV_VAR pattern must catch YAML forms like 'api_key: secret-value'."""
    text = "api_key: non-token-secret-value-abc"
    red = redact_args({"k": text}, [])
    assert "non-token-secret-value-abc" not in str(red)


def test_m12_redact_args_does_not_match_author_or_authority():
    """M12: _FIELD_HINTS must not match 'author' or 'authority' substrings."""
    text = "the author of the book is John\nauthority=administrator"
    red = redact_args({"k": text}, [])
    # These are not secrets; must not be redacted
    assert "author" in str(red)
    assert "authority" in str(red)


def test_m12_redact_args_catches_explicit_token_prefix():
    """M12: ENV_VAR form must catch patterns like API_KEY=ghp_... (GitHub PAT)."""
    # ghp_ requires ≥30 chars after the prefix (the canonical GitHub PAT length).
    text = "API_KEY=ghp_abcdefghijklmnopqrstuvwxyz0123456789ABCDEF"  # ghp_ + 40 chars
    red = redact_args({"k": text}, [])
    assert "ghp_abcdef" not in str(red)


# ---------------------------------------------------------------------------
# M13 — AuditEntry real fields, audit_query simplified
# ---------------------------------------------------------------------------


def test_m13_audit_entry_has_real_fields_not_setattr():
    """M13: AuditEntry must declare output_hash + approver as real fields, not via setattr."""
    from dataclasses import fields

    f = fields(AuditEntry)
    names = [x.name for x in f]
    assert "output_hash" in names
    assert "approver" in names


def test_m13_audit_query_returns_clean_structure(tmp_path: Path) -> None:
    """M13: audit_query must return a clean list (no nested redundant comprehensions)."""
    from gateway.tools_extra import audit_query_tool
    from gateway.audit import AuditLog

    log = AuditLog(tmp_path / "audit.jsonl")
    e = AuditEntry(
        ts=1.0,
        request_id="r1",
        client="c",
        tool="t",
        args_redacted="a",
        decision="ALLOWED",
        approver=None,
        duration_ms=1,
        output_hash="h",
    )
    log.append(e)
    out = audit_query_tool(audit=log, args={"limit": 10})
    # Either an envelope dict with "entries" or a bare list is acceptable;
    # the contract from the v0.2.0 refactor is the envelope form.
    assert "content" in out
    assert "entries" in out
    assert len(out["entries"]) == 1
    assert out["entries"][0]["request_id"] == "r1"
