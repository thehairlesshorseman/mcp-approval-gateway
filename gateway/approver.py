"""v0.2.0: out-of-band approver with pluggable transports.

The ApprovalQueue in gateway.approval.py is the durable queue + HTTP API.
This module wraps it with pluggable notification + response transports:

  - file     : writes approval requests to disk; a human edits the file to
               set status=granted/denied. Useful for air-gapped setups.
  - webhook  : POSTs approval requests to a configured URL; expects a callback
               webhook at APPROVER_CALLBACK_URL when the human decides.
  - telegram : POSTs to the Telegram Bot API; polls getUpdates for the reply.
               Stub implementation: requires a real bot_token + chat_id.

Request shape:
    {
      "id": str,
      "command": str,
      "args": list[str],
      "cwd": str,
      "requester": str,
      "expires_at": float
    }

Response shape (file transport):
    A JSON file at <out_dir>/<id>.response.json with:
    {"id": str, "approved": bool, "approver": str, "reason": str, "timestamp": float}
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from gateway.approval import ApprovalQueue
from gateway.types import ApprovalRequest


@dataclass
class ApprovalRequestPayload:
    """Shape sent to the transport for human review."""

    id: str
    command: str
    args: list[str] = field(default_factory=list)
    cwd: str = ""
    requester: str = ""
    expires_at: float = 0.0
    tool: str = ""
    client: str = ""
    note: str = ""


@dataclass
class ApprovalResponse:
    """Shape returned by the transport after human decision."""

    id: str
    approved: bool
    approver: str = "unknown"
    reason: str = ""
    timestamp: float = 0.0

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "approved": self.approved,
            "approver": self.approver,
            "reason": self.reason,
            "timestamp": self.timestamp,
        }


class Transport(ABC):
    """Base class for approval transports."""

    @abstractmethod
    def request(self, payload: ApprovalRequestPayload) -> None:
        """Notify the human / external system of a pending approval."""

    @abstractmethod
    def fetch_response(self, request_id: str, timeout: float) -> Optional[ApprovalResponse]:
        """Poll/await the human's response. Return None on timeout."""

    def close(self) -> None:
        """Optional cleanup hook."""


# ----------------- file transport -----------------


class FileTransport(Transport):
    """File-based approval: writes request JSON to <out_dir>/<id>.request.json.

    A human (or external script) is expected to write
    <out_dir>/<id>.response.json to decide. The transport polls for that file.
    """

    def __init__(self, out_dir: Path | str) -> None:
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)

    def request(self, payload: ApprovalRequestPayload) -> None:
        path = self.out_dir / f"{payload.id}.request.json"
        path.write_text(
            json.dumps(payload.__dict__, indent=2, default=str), encoding="utf-8"
        )

    def fetch_response(self, request_id: str, timeout: float) -> Optional[ApprovalResponse]:
        path = self.out_dir / f"{request_id}.response.json"
        deadline = time.time() + timeout
        while time.time() < deadline:
            if path.exists():
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                    return ApprovalResponse(
                        id=data["id"],
                        approved=bool(data["approved"]),
                        approver=data.get("approver", "unknown"),
                        reason=data.get("reason", ""),
                        timestamp=data.get("timestamp", time.time()),
                    )
                except (json.JSONDecodeError, KeyError, OSError):
                    pass
            time.sleep(0.5)
        return None

    def decide(
        self, request_id: str, approved: bool, approver: str = "manual", reason: str = ""
    ) -> None:
        """Helper for the human reviewer (or test) to write a response file."""
        resp = ApprovalResponse(
            id=request_id,
            approved=approved,
            approver=approver,
            reason=reason,
            timestamp=time.time(),
        )
        path = self.out_dir / f"{request_id}.response.json"
        path.write_text(json.dumps(resp.to_dict(), indent=2), encoding="utf-8")


# ----------------- webhook transport -----------------


class WebhookTransport(Transport):
    """Webhook-based approval: POST payload to a URL; expect response via callback.

    The webhook target is expected to either:
      1. Reply inline with the response (synchronous mode), OR
      2. POST back to callback_url/<id>/grant or /deny (asynchronous mode)

    Synchronous mode is implemented here; async mode would require running a
    tiny HTTP listener. The fetch_response() polls an optional
    response_url/<id> until it returns 200.
    """

    def __init__(
        self,
        webhook_url: str,
        response_url: Optional[str] = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.webhook_url = webhook_url
        self.response_url = response_url
        self.timeout_seconds = timeout_seconds
        self._posted_ids: set[str] = set()

    def request(self, payload: ApprovalRequestPayload) -> None:
        body = json.dumps(payload.__dict__, default=str).encode("utf-8")
        req = urllib.request.Request(
            self.webhook_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                raw = resp.read().decode("utf-8")
                # If the webhook returns inline, parse and stash
                try:
                    data = json.loads(raw)
                    if "approved" in data and "id" in data:
                        self._posted_ids.add(data["id"])
                except json.JSONDecodeError:
                    pass
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError):
            # webhook unreachable — fall back to polling response_url
            self._posted_ids.add(payload.id)

    def fetch_response(self, request_id: str, timeout: float) -> Optional[ApprovalResponse]:
        if self.response_url is None:
            return None
        url = f"{self.response_url.rstrip('/')}/{request_id}"
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(url, timeout=self.timeout_seconds) as resp:
                    raw = resp.read().decode("utf-8")
                    data = json.loads(raw)
                    return ApprovalResponse(
                        id=data["id"],
                        approved=bool(data["approved"]),
                        approver=data.get("approver", "webhook"),
                        reason=data.get("reason", ""),
                        timestamp=data.get("timestamp", time.time()),
                    )
            except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError):
                pass
            time.sleep(0.5)
        return None


# ----------------- telegram transport (stub) -----------------


class TelegramTransport(Transport):
    """Telegram bot transport (stub).

    Requires TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID. Sends a message via the
    Bot API and polls getUpdates for a reply. This is a framework; in tests
    we don't actually contact Telegram.
    """

    TELEGRAM_API = "https://api.telegram.org/bot{token}/{method}"

    def __init__(self, bot_token: str, chat_id: str, timeout_seconds: float = 10.0) -> None:
        self.bot_token = bot_token
        self.chat_id = chat_id
        self.timeout_seconds = timeout_seconds

    def request(self, payload: ApprovalRequestPayload) -> None:
        text = (
            f"Approval requested\n"
            f"id: {payload.id}\n"
            f"tool: {payload.tool}\n"
            f"command: {payload.command} {' '.join(payload.args)}\n"
            f"Reply with: /approve {payload.id}  OR  /deny {payload.id}"
        )
        url = self.TELEGRAM_API.format(token=self.bot_token, method="sendMessage")
        body = json.dumps(
            {"chat_id": self.chat_id, "text": text}
        ).encode("utf-8")
        req = urllib.request.Request(
            url, data=body, headers={"Content-Type": "application/json"}, method="POST"
        )
        try:
            urllib.request.urlopen(req, timeout=self.timeout_seconds).read()
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError):
            pass  # best-effort notify

    def fetch_response(self, request_id: str, timeout: float) -> Optional[ApprovalResponse]:
        # Real implementation would poll getUpdates and look for /approve <id>
        # or /deny <id>. This stub returns None so callers fall back to timeout.
        return None


# ----------------- high-level Approver -----------------


class Approver:
    """High-level facade: submit a request to ApprovalQueue + a Transport.

    The ApprovalQueue persists the durable record (so HTTP API still works).
    The Transport is the notification channel for the human.
    """

    DEFAULT_TIMEOUT_SECONDS = 300.0  # 5 min

    def __init__(
        self,
        queue: ApprovalQueue,
        transport: Optional[Transport] = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self.queue = queue
        self.transport = transport
        self.timeout_seconds = timeout_seconds

    def request_approval(
        self,
        *,
        request_id: str,
        client: str,
        tool: str,
        command: str,
        args: list[str],
        cwd: str = "",
        requester: str = "",
        ttl_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> ApprovalRequest:
        """Submit a request, notify via transport, return durable ApprovalRequest."""
        expires_at = time.time() + ttl_seconds
        req = ApprovalRequest(
            request_id=request_id,
            client=client,
            tool=tool,
            args_redacted={"command": command, "args": args, "cwd": cwd},
            expires_ts=expires_at,
        )
        self.queue.submit(req)
        if self.transport is not None:
            self.transport.request(
                ApprovalRequestPayload(
                    id=req.approval_id,
                    command=command,
                    args=list(args),
                    cwd=cwd,
                    requester=requester,
                    expires_at=expires_at,
                    tool=tool,
                    client=client,
                )
            )
        return req

    def await_decision(
        self, approval_id: str, *, timeout: Optional[float] = None
    ) -> tuple[bool, str, str]:
        """Block until decision (via transport or HTTP API). Returns (granted, approver, reason).

        Polls both the queue and the transport. The transport may supply
        earlier signals; the queue is the durable source of truth.
        """
        deadline = time.time() + (timeout if timeout is not None else self.timeout_seconds)
        while time.time() < deadline:
            req = self.queue.get(approval_id)
            if req is not None and req.status.value != "pending":
                granted = req.status.value == "granted"
                return granted, (req.decided_by or "queue"), (req.reason or "")

            # Ask the transport for an early signal
            if self.transport is not None:
                resp = self.transport.fetch_response(
                    approval_id, timeout=min(2.0, max(0.1, deadline - time.time()))
                )
                if resp is not None:
                    if resp.approved:
                        self.queue.grant(approval_id, resp.approver, resp.reason)
                        return True, resp.approver, resp.reason
                    self.queue.deny(approval_id, resp.approver, resp.reason)
                    return False, resp.approver, resp.reason
            time.sleep(0.5)

        # Timeout: mark expired
        req = self.queue.get(approval_id)
        if req is not None and req.status.value == "pending":
            # ApprovalQueue auto-expires on _maybe_expire; nothing more to do here
            return False, "timeout", "approval timed out"
        return False, "timeout", "approval timed out"


__all__ = [
    "Approver",
    "Transport",
    "FileTransport",
    "WebhookTransport",
    "TelegramTransport",
    "ApprovalRequestPayload",
    "ApprovalResponse",
]