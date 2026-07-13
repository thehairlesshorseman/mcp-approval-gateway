"""v0.2.0: approver + transports tests."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

from gateway.approval import ApprovalQueue
from gateway.approver import (
    Approver,
    ApprovalRequestPayload,
    ApprovalResponse,
    FileTransport,
    TelegramTransport,
    WebhookTransport,
)


@pytest.fixture
def tmp_store(tmp_path: Path) -> Path:
    return tmp_path / "approvals.jsonl"


def test_file_transport_writes_request(tmp_path: Path) -> None:
    ft = FileTransport(tmp_path / "approvals")
    p = ApprovalRequestPayload(
        id="abc",
        command="rm",
        args=["-rf", "/"],
        cwd="/tmp",
        requester="alice",
        expires_at=time.time() + 60,
        tool="shell.exec",
    )
    ft.request(p)
    path = tmp_path / "approvals" / "abc.request.json"
    assert path.exists()
    data = json.loads(path.read_text())
    assert data["id"] == "abc"
    assert data["command"] == "rm"


def test_file_transport_decide_writes_response(tmp_path: Path) -> None:
    ft = FileTransport(tmp_path / "approvals")
    p = ApprovalRequestPayload(
        id="abc",
        command="rm",
        args=["-rf", "/"],
        cwd="/tmp",
        requester="alice",
        expires_at=time.time() + 60,
    )
    ft.request(p)
    ft.decide("abc", approved=True, approver="bob", reason="ok")
    out = tmp_path / "approvals" / "abc.response.json"
    assert out.exists()
    data = json.loads(out.read_text())
    assert data["approved"] is True
    assert data["approver"] == "bob"


def test_file_transport_fetch_blocks_until_response(tmp_path: Path) -> None:
    ft = FileTransport(tmp_path / "approvals")
    p = ApprovalRequestPayload(id="xyz", command="ls", args=[], expires_at=time.time() + 60)
    ft.request(p)

    # background writer after 200ms
    def write_later() -> None:
        time.sleep(0.2)
        ft.decide("xyz", approved=False, approver="auditor", reason="no")

    t = threading.Thread(target=write_later)
    t.start()
    start = time.time()
    resp = ft.fetch_response("xyz", timeout=3.0)
    elapsed = time.time() - start
    t.join()
    assert resp is not None
    assert resp.approved is False
    assert resp.approver == "auditor"
    assert elapsed >= 0.1  # it actually waited


def test_file_transport_fetch_timeout_returns_none(tmp_path: Path) -> None:
    ft = FileTransport(tmp_path / "approvals")
    p = ApprovalRequestPayload(id="z", command="ls")
    ft.request(p)
    resp = ft.fetch_response("z", timeout=0.3)
    assert resp is None


def test_webhook_transport_request_does_not_raise_on_bad_url(tmp_path: Path) -> None:
    wt = WebhookTransport(webhook_url="http://127.0.0.1:1/never")
    p = ApprovalRequestPayload(id="abc", command="ls")
    # Should swallow network errors silently
    wt.request(p)


def test_webhook_transport_fetch_returns_none_when_no_response_url() -> None:
    wt = WebhookTransport(webhook_url="http://127.0.0.1:65535/")
    resp = wt.fetch_response("abc", timeout=0.2)
    assert resp is None


def test_telegram_transport_instantiates() -> None:
    t = TelegramTransport(bot_token="dummy", chat_id="123")
    assert t.bot_token == "dummy"
    assert t.chat_id == "123"
    # fetch_response is stub → returns None
    assert t.fetch_response("any", timeout=0.5) is None


def test_telegram_transport_request_does_not_raise_offline() -> None:
    t = TelegramTransport(bot_token="dummy", chat_id="123")
    p = ApprovalRequestPayload(id="abc", command="ls")
    t.request(p)  # swallows URLError


def test_approver_persists_to_queue(tmp_path: Path) -> None:
    q = ApprovalQueue(tmp_path / "q.jsonl")
    approver = Approver(queue=q, transport=None, timeout_seconds=1.0)
    req = approver.request_approval(
        request_id="r1",
        client="stdio",
        tool="shell.exec",
        command="rm",
        args=["-rf", "/"],
        cwd="/tmp",
        requester="alice",
        ttl_seconds=5.0,
    )
    stored = q.get(req.approval_id)
    assert stored is not None
    assert stored.client == "stdio"
    assert stored.tool == "shell.exec"


def test_approver_await_decision_grant_path(tmp_path: Path) -> None:
    q = ApprovalQueue(tmp_path / "q.jsonl")
    ft = FileTransport(tmp_path / "out")
    approver = Approver(queue=q, transport=ft, timeout_seconds=3.0)
    req = approver.request_approval(
        request_id="r1",
        client="stdio",
        tool="shell.exec",
        command="ls",
        args=[],
        cwd="/tmp",
        requester="alice",
    )

    # Approve via file transport after a short delay
    def approve_later() -> None:
        time.sleep(0.2)
        ft.decide(req.approval_id, approved=True, approver="bob", reason="ok")

    threading.Thread(target=approve_later, daemon=True).start()
    granted, approver_, reason = approver.await_decision(req.approval_id, timeout=2.0)
    assert granted is True
    assert approver_ == "bob"


def test_approver_await_timeout(tmp_path: Path) -> None:
    q = ApprovalQueue(tmp_path / "q.jsonl")
    ft = FileTransport(tmp_path / "out")
    approver = Approver(queue=q, transport=ft, timeout_seconds=0.3)
    req = approver.request_approval(
        request_id="r1",
        client="stdio",
        tool="shell.exec",
        command="ls",
        args=[],
        cwd="/tmp",
        requester="alice",
        ttl_seconds=10.0,  # long TTL but we time out the await
    )
    granted, approver_, reason = approver.await_decision(req.approval_id, timeout=0.2)
    assert granted is False
    assert "timeout" in approver_.lower() or "timed" in reason.lower() or approver_ == "timeout"


def test_approval_response_shape() -> None:
    r = ApprovalResponse(id="x", approved=True, approver="a", reason="r", timestamp=1.0)
    d = r.to_dict()
    assert d["id"] == "x"
    assert d["approved"] is True
    assert d["approver"] == "a"
    assert d["reason"] == "r"
    assert d["timestamp"] == 1.0
