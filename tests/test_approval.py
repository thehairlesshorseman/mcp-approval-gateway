"""Tests for gateway.approval — Chain 5."""
from __future__ import annotations

import json
import socket
import time
import urllib.request

import pytest

from gateway.approval import ApprovalQueue
from gateway.types import ApprovalRequest, ApprovalStatus


def _make_req(tool: str = "shell.dangerous", args: dict | None = None) -> ApprovalRequest:
    return ApprovalRequest(
        request_id="req-test",
        client="test",
        tool=tool,
        args_redacted=args or {},
    )


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_submit_returns_approval_id(tmp_path):
    q = ApprovalQueue(path=tmp_path / "approvals.jsonl")
    rid = q.submit(_make_req())
    assert rid
    assert q.get(rid) is not None


def test_submit_persists_to_jsonl(tmp_path):
    p = tmp_path / "approvals.jsonl"
    q = ApprovalQueue(path=p)
    q.submit(_make_req())
    assert p.exists()
    lines = [l for l in p.read_text().splitlines() if l.strip()]
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["status"] == "pending"
    assert parsed["tool"] == "shell.dangerous"


def test_grant_changes_status(tmp_path):
    q = ApprovalQueue(path=tmp_path / "approvals.jsonl")
    rid = q.submit(_make_req())
    assert q.grant(rid, "ryanf", "looks good")
    req = q.get(rid)
    assert req.status == ApprovalStatus.GRANTED
    assert req.decided_by == "ryanf"
    assert req.reason == "looks good"


def test_deny_changes_status(tmp_path):
    q = ApprovalQueue(path=tmp_path / "approvals.jsonl")
    rid = q.submit(_make_req())
    assert q.deny(rid, "ryanf", "nope")
    req = q.get(rid)
    assert req.status == ApprovalStatus.DENIED


def test_double_grant_returns_false(tmp_path):
    q = ApprovalQueue(path=tmp_path / "approvals.jsonl")
    rid = q.submit(_make_req())
    assert q.grant(rid, "ryanf") is True
    assert q.grant(rid, "other") is False


def test_list_filters_by_status(tmp_path):
    q = ApprovalQueue(path=tmp_path / "approvals.jsonl")
    rid_a = q.submit(_make_req())
    rid_b = q.submit(_make_req("shell.echo"))
    q.grant(rid_b, "ryanf")
    pending = q.list(ApprovalStatus.PENDING)
    granted = q.list(ApprovalStatus.GRANTED)
    assert rid_a in [r.approval_id for r in pending]
    assert rid_b in [r.approval_id for r in granted]


def test_load_from_disk_replays_state(tmp_path):
    p = tmp_path / "approvals.jsonl"
    q1 = ApprovalQueue(path=p)
    rid = q1.submit(_make_req())
    q1.grant(rid, "ryanf")
    q2 = ApprovalQueue(path=p)
    req = q2.get(rid)
    assert req is not None
    assert req.status == ApprovalStatus.GRANTED


def test_http_list_endpoint(tmp_path):
    p = tmp_path / "approvals.jsonl"
    port = _free_port()
    q = ApprovalQueue(path=p, http_port=port)
    q.start_http()
    q.submit(_make_req())
    try:
        body = urllib.request.urlopen(f"http://127.0.0.1:{port}/approvals").read()
        parsed = json.loads(body)
        assert "pending" in parsed
        assert len(parsed["pending"]) == 1
    finally:
        q.stop_http()


def test_http_grant_endpoint(tmp_path):
    p = tmp_path / "approvals.jsonl"
    port = _free_port()
    q = ApprovalQueue(path=p, http_port=port)
    q.start_http()
    rid = q.submit(_make_req())
    try:
        body = json.dumps({"by": "ryanf", "reason": "ok"}).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/approvals/{rid}/grant",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        resp = urllib.request.urlopen(req).read()
        parsed = json.loads(resp)
        assert parsed["granted"] is True
        assert q.get(rid).status == ApprovalStatus.GRANTED
    finally:
        q.stop_http()


def test_http_404_for_unknown_approval(tmp_path):
    p = tmp_path / "approvals.jsonl"
    port = _free_port()
    q = ApprovalQueue(path=p, http_port=port)
    q.start_http()
    try:
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/approvals/nonexistent").read()
        assert exc.value.code == 404
    finally:
        q.stop_http()
