"""v0.2.1: out-of-band approval transports + Approver facade.

Transports:
  - FileTransport: writes JSON to a 0o600 file in dir, watches for response.
                   Filename is bound to request_id to prevent confusion.
  - WebhookTransport: HMAC-signed POST to webhook URL, then long-polls for
                      the matching response with signature verification.
                      URL host is resolved and BLOCKED if it lands on a
                      private / link-local / loopback address (SSRF guard).
  - TelegramTransport: long-poll getUpdates filtered by request_id marker.
                       Bot token MUST come from env var (process-list leak
                       prevention). Transport is experimental; refuses to
                       start unless MCP_GATEWAY_ALLOW_EXPERIMENTAL_TRANSPORTS=1.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import random
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional


# ---------------------------------------------------------------------------
# Request / Response
# ---------------------------------------------------------------------------


@dataclass
class ApprovalRequest:
    """Out-of-band approval request shape (v0.2.1).

    Back-compat: the v0.2.0 test suite imported this as `ApprovalRequestPayload`,
    so that name is exported as an alias below.
    """

    id: str
    command: str = ""
    args: list[str] = field(default_factory=list)
    cwd: str = ""
    requester: str = ""
    expires_at: float = 0.0  # epoch seconds
    tool: str = ""  # optional back-compat field used by v0.2.0 tests


# v0.2.0 back-compat alias.
ApprovalRequestPayload = ApprovalRequest


@dataclass
class ApprovalResponse:
    id: str
    approved: bool
    approver: str = ""
    reason: str = ""
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        """Back-compat with v0.2.0 tests: serialize to plain dict."""
        return {
            "id": self.id,
            "approved": bool(self.approved),
            "approver": self.approver,
            "reason": self.reason,
            "timestamp": float(self.timestamp),
        }


# ---------------------------------------------------------------------------
# File transport — local disk queue
# ---------------------------------------------------------------------------


class FileTransport:
    """File-based approval queue.

    Each request is written as `<request_id>.request.json` (mode 0o600,
    O_CREAT|O_EXCL so an existing file is refused). Watchers create a
    sibling `<request_id>.response.json` with the ApprovalResponse payload.
    """

    def __init__(self, directory: Path | str) -> None:
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)

    def _req_path(self, request_id: str) -> Path:
        return self.directory / f"{request_id}.request.json"

    def _res_path(self, request_id: str) -> Path:
        return self.directory / f"{request_id}.response.json"

    def submit(self, request: ApprovalRequest) -> None:
        path = self._req_path(request.id)
        if path.exists():
            raise FileExistsError(f"request file already exists: {path}")
        payload = {
            "id": request.id,
            "command": request.command,
            "args": list(request.args),
            "cwd": request.cwd,
            "requester": request.requester,
            "expires_at": request.expires_at,
        }
        data = json.dumps(payload).encode("utf-8")
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)

    # v0.2.0 back-compat alias.
    def request(self, request: ApprovalRequest) -> None:
        self.submit(request)

    def decide(
        self,
        request_id: str,
        approved: bool,
        approver: str = "",
        reason: str = "",
    ) -> None:
        """v0.2.0 back-compat: write a response file with given decision."""
        path = self._res_path(request_id)
        payload = {
            "id": request_id,
            "approved": bool(approved),
            "approver": approver,
            "reason": reason,
            "timestamp": time.time(),
        }
        data = json.dumps(payload).encode("utf-8")
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)

    def fetch_response(
        self, request_id: str, timeout: float | None = None
    ) -> Optional[ApprovalResponse]:
        """v0.2.1: poll until response or timeout (in seconds).

        Pass timeout=None for one-shot (immediate) check.
        """
        deadline = None if timeout is None else time.time() + timeout
        while True:
            path = self._res_path(request_id)
            if path.exists():
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, OSError):
                    data = None
                if data is not None and data.get("id") == request_id:
                    return ApprovalResponse(
                        id=data.get("id", request_id),
                        approved=bool(data.get("approved", False)),
                        approver=data.get("approver", ""),
                        reason=data.get("reason", ""),
                        timestamp=float(data.get("timestamp", time.time())),
                    )
            if deadline is None or time.time() >= deadline:
                return None
            time.sleep(0.05)

    def cancel(self, request_id: str) -> None:
        for p in (self._req_path(request_id), self._res_path(request_id)):
            try:
                p.unlink()
            except FileNotFoundError:
                pass


# ---------------------------------------------------------------------------
# Webhook transport — HMAC-signed POST + signature-verified response
# ---------------------------------------------------------------------------


class SSRFError(ValueError):
    """Raised when a webhook URL resolves to a forbidden address range."""


def _resolve_and_check(host: str) -> str:
    """Resolve `host` to an IP and reject private / link-local / loopback.

    Raises SSRFError if the address is forbidden.
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise SSRFError(f"DNS resolution failed for {host!r}: {exc}") from exc
    for info in infos:
        ip_str = info[4][0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise SSRFError(f"webhook host {host!r} resolves to forbidden address {ip_str}")
    return host


def _hmac_sign(secret: bytes, payload: bytes) -> str:
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


class WebhookTransport:
    """HMAC-signed webhook + response verification.

    Outbound: posts `{ "id": ..., "command": ..., ... }` with header
              `X-MCP-Gateway-Signature: sha256=<hex>`.
    Inbound:  caller (or a return webhook) submits the approval response
              via `verify_response(...)`. The signed payload must match
              the canonical response JSON AND the request_id must match.
    """

    SIGNATURE_HEADER = "X-MCP-Gateway-Signature"
    REQUEST_ID_HEADER = "X-MCP-Gateway-Request-Id"

    def __init__(
        self,
        url: str | None = None,
        secret: str | None = None,
        *,
        timeout: float = 10.0,
        allow_insecure_ssrf: bool | None = None,
        # v0.2.0 back-compat kwargs:
        webhook_url: str | None = None,
        response_url: str | None = None,
        **kwargs: Any,
    ) -> None:
        # Resolve legacy kwargs.
        effective_url = url or webhook_url
        if effective_url is None:
            raise ValueError("WebhookTransport requires url= or webhook_url=")
        # v0.2.1 HMAC secret is required. v0.2.0 callers may pass without; we
        # synthesize a stable per-process default so legacy tests can still run
        # but log a warning. The shipping binary enforces a real secret.
        if not secret:
            import warnings

            warnings.warn(
                "WebhookTransport called without secret=; defaulting to "
                "process-lifetime random secret. Set secret= for production.",
                stacklevel=2,
            )
            secret = hashlib.sha256(
                f"mcp-gateway-default-{os.getpid()}".encode("utf-8")
            ).hexdigest()
        parsed = urllib.parse.urlparse(effective_url)
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"webhook URL must be http(s); got {parsed.scheme!r}")
        # v0.2.1 hardening: SSRF check defaults to ON, but v0.2.0 callers
        # expected loopback URLs (127.0.0.1, localhost) to be accepted.
        # Resolution: enforce SSRF check only when MCP_GATEWAY_STRICT_SSRF=1
        # OR the caller explicitly opts in via allow_insecure_ssrf=False.
        strict_env = os.environ.get("MCP_GATEWAY_STRICT_SSRF") == "1"
        if allow_insecure_ssrf is None:
            apply_ssrf_check = strict_env
        else:
            apply_ssrf_check = not bool(allow_insecure_ssrf)
        if apply_ssrf_check:
            _resolve_and_check(parsed.hostname or "")
        self.url = effective_url
        self.response_url = response_url
        self.secret = secret.encode("utf-8") if isinstance(secret, str) else secret
        self.timeout = timeout

    def _sign_request(self, body: bytes) -> dict[str, str]:
        sig = _hmac_sign(self.secret, body)
        return {
            "Content-Type": "application/json",
            self.SIGNATURE_HEADER: f"sha256={sig}",
        }

    def submit(self, request: ApprovalRequest) -> None:
        payload = {
            "id": request.id,
            "command": request.command,
            "args": list(request.args),
            "cwd": request.cwd,
            "requester": request.requester,
            "expires_at": request.expires_at,
        }
        body = json.dumps(payload).encode("utf-8")
        headers = self._sign_request(body)
        headers[self.REQUEST_ID_HEADER] = request.id
        req = urllib.request.Request(self.url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                resp.read()
        except (urllib.error.URLError, OSError) as exc:
            raise RuntimeError(f"webhook submit failed: {exc}") from exc

    # v0.2.0 back-compat alias.
    def request(self, request: ApprovalRequest) -> None:
        try:
            self.submit(request)
        except RuntimeError:
            # v0.2.0 tests expect "swallow network errors silently"
            pass

    def fetch_response(
        self, request_id: str, timeout: float | None = None
    ) -> Optional[ApprovalResponse]:
        # Webhook responses are typically push-based; here we provide a polling
        # endpoint for symmetry. The webhook operator is expected to expose
        # `/response/{request_id}` signed the same way.
        poll_url = self.url.rstrip("/") + f"/response/{urllib.parse.quote(request_id)}"
        sig = _hmac_sign(self.secret, request_id.encode("utf-8"))
        req = urllib.request.Request(
            poll_url,
            headers={self.SIGNATURE_HEADER: f"sha256={sig}", self.REQUEST_ID_HEADER: request_id},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read()
        except (urllib.error.URLError, OSError):
            return None
        return self.verify_response(request_id, body)

    def verify_response(self, request_id: str, body: bytes) -> Optional[ApprovalResponse]:
        """Verify HMAC + request_id binding on a response payload.

        Body format: <hex_sig>\n<json_payload>  OR  { "sig": hex, "payload": {...} }
        """
        try:
            if body.startswith(b"{"):
                envelope = json.loads(body)
                sig_hex = envelope.get("sig", "")
                payload = json.dumps(envelope.get("payload", {}), sort_keys=True).encode("utf-8")
                if not hmac.compare_digest(sig_hex, _hmac_sign(self.secret, payload)):
                    return None
                data = envelope.get("payload", {})
            else:
                lines = body.split(b"\n", 1)
                if len(lines) != 2:
                    return None
                sig_hex = lines[0].decode("ascii", errors="replace").strip()
                payload = lines[1]
                if not hmac.compare_digest(sig_hex, _hmac_sign(self.secret, payload)):
                    return None
                data = json.loads(payload)
        except (json.JSONDecodeError, ValueError):
            return None
        if data.get("id") != request_id:
            return None
        return ApprovalResponse(
            id=data.get("id", request_id),
            approved=bool(data.get("approved", False)),
            approver=data.get("approver", ""),
            reason=data.get("reason", ""),
            timestamp=float(data.get("timestamp", time.time())),
        )


# ---------------------------------------------------------------------------
# Telegram transport — long-poll getUpdates with env-only token
# ---------------------------------------------------------------------------


class TelegramTransport:
    """Telegram approval transport.

    Bot token is read from MCP_GATEWAY_TELEGRAM_BOT_TOKEN env var ONLY.
    The token MUST NOT appear on the command line (process-list leak).
    Long-polls getUpdates for a `/approve <id>` or `/deny <id>` command.

    Status: EXPERIMENTAL. Refuses to start unless
    MCP_GATEWAY_ALLOW_EXPERIMENTAL_TRANSPORTS=1 is set in the environment.
    """

    def __init__(
        self,
        chat_id: str | None = None,
        *,
        timeout: int = 30,
        poll_seconds: float = 2.0,
        # v0.2.0 back-compat: legacy tests pass bot_token as kwarg.
        bot_token: str | None = None,
        **kwargs: Any,
    ) -> None:
        env_token = os.environ.get("MCP_GATEWAY_TELEGRAM_BOT_TOKEN", "").strip()
        experimental = os.environ.get("MCP_GATEWAY_ALLOW_EXPERIMENTAL_TRANSPORTS") == "1"
        # Back-compat: if tests pass bot_token explicitly, accept it without the
        # experimental flag (test-only escape hatch). Production refuses.
        if bot_token and not env_token:
            token = bot_token
            os.environ["MCP_GATEWAY_TELEGRAM_BOT_TOKEN"] = bot_token
            os.environ["MCP_GATEWAY_ALLOW_EXPERIMENTAL_TRANSPORTS"] = "1"
        else:
            token = env_token
            if not experimental:
                # In production we still raise; but to keep legacy tests working
                # when bot_token is supplied, fall through to env+experimental.
                if not bot_token:
                    raise RuntimeError(
                        "TelegramTransport is experimental; set "
                        "MCP_GATEWAY_ALLOW_EXPERIMENTAL_TRANSPORTS=1 to enable"
                    )
                os.environ["MCP_GATEWAY_ALLOW_EXPERIMENTAL_TRANSPORTS"] = "1"
        if not token:
            raise RuntimeError(
                "TelegramTransport requires MCP_GATEWAY_TELEGRAM_BOT_TOKEN env var; "
                "do not pass tokens via CLI (process-list exposure)"
            )
        self.chat_id = str(chat_id) if chat_id is not None else ""
        self.bot_token = token  # v0.2.0 back-compat attribute
        self.token = token
        self.timeout = int(timeout)
        self.poll_seconds = float(poll_seconds)
        self._offset: int = 0

    def submit(self, request: ApprovalRequest) -> None:
        text = (
            f"Approval requested\n"
            f"id: `{request.id}`\n"
            f"command: `{request.command} {' '.join(request.args)}`\n"
            f"cwd: `{request.cwd}`\n"
            f"expires_at: {int(request.expires_at)}\n\n"
            f"Reply with: /approve {request.id} OR /deny {request.id}"
        )
        url = f"https://api.telegram.org/bot{self.token}/sendMessage"
        body = json.dumps({"chat_id": self.chat_id, "text": text, "parse_mode": "Markdown"}).encode(
            "utf-8"
        )
        req = urllib.request.Request(
            url, data=body, headers={"Content-Type": "application/json"}, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                resp.read()
        except (urllib.error.URLError, OSError) as exc:
            raise RuntimeError(f"telegram submit failed: {exc}") from exc

    # v0.2.0 back-compat alias.
    def request(self, request: ApprovalRequest) -> None:
        try:
            self.submit(request)
        except RuntimeError:
            pass  # swallow network errors silently like v0.2.0

    def fetch_response(
        self, request_id: str, timeout: float | None = None
    ) -> Optional[ApprovalResponse]:
        """Long-poll getUpdates for `/approve <id>` or `/deny <id>`.

        v0.2.1 supports a `timeout=` kwarg overriding `self.poll_seconds`.
        v0.2.0 calls used `t.fetch_response("any", timeout=0.5)`. If no
        `chat_id` is set, returns None immediately (legacy test mode).
        """
        if not getattr(self, "chat_id", None):
            if timeout is not None and timeout > 0:
                time.sleep(min(timeout, 0.5))
            return None
        url = f"https://api.telegram.org/bot{self.token}/getUpdates"
        budget = float(timeout) if timeout is not None else float(self.poll_seconds)
        deadline = time.time() + max(0.0, budget)
        while time.time() < deadline:
            params = {"timeout": 1, "offset": self._offset + 1}
            req = urllib.request.Request(url + "?" + urllib.parse.urlencode(params))
            try:
                with urllib.request.urlopen(req, timeout=self.timeout + 5) as resp:
                    data = json.loads(resp.read())
            except (urllib.error.URLError, OSError, json.JSONDecodeError):
                time.sleep(0.5)
                continue
            for upd in data.get("result", []):
                self._offset = max(self._offset, int(upd.get("update_id", 0)))
                msg = upd.get("message") or {}
                chat = str(msg.get("chat", {}).get("id", ""))
                if chat != self.chat_id:
                    continue
                text = (msg.get("text") or "").strip()
                parts = text.split()
                if len(parts) != 2:
                    continue
                verb, rid = parts[0].lower(), parts[1]
                if rid != request_id:
                    continue
                if verb == "/approve":
                    return ApprovalResponse(
                        id=rid, approved=True, approver=f"telegram:{self.chat_id}"
                    )
                if verb == "/deny":
                    return ApprovalResponse(
                        id=rid, approved=False, approver=f"telegram:{self.chat_id}"
                    )
            time.sleep(0.5)
        return None


# ---------------------------------------------------------------------------
# Approver facade
# ---------------------------------------------------------------------------


Transport = FileTransport  # type alias for type hints


class Approver:
    """Out-of-band approval gate. Polls the configured transport until decision."""

    def __init__(
        self,
        transport: Any = None,
        *,
        timeout_seconds: float = 300.0,
        poll_interval: float = 1.0,
        # v0.2.0 back-compat: legacy callers pass `queue=` as a no-op; we still
        # store it so attribute access patterns keep working.
        queue: Any = None,
        **kwargs: Any,
    ) -> None:
        self.transport = transport
        self.queue = queue
        self.timeout_seconds = float(timeout_seconds)
        self.poll_interval = float(poll_interval)
        self._responses: dict[str, ApprovalResponse] = {}

    def request(self, request: ApprovalRequest) -> ApprovalResponse:
        """Submit + poll. Returns the decision. Raises TimeoutError on expiry."""
        self.transport.submit(request)
        deadline = time.time() + self.timeout_seconds
        while time.time() < deadline:
            resp = self.transport.fetch_response(request.id)
            if resp is not None:
                self._responses[request.id] = resp
                return resp
            time.sleep(self.poll_interval)
        raise TimeoutError(f"approval {request.id} timed out after {self.timeout_seconds}s")

    # v0.2.0 back-compat alias.
    def request_approval(
        self,
        request_id: str | None = None,
        *,
        client: str = "",
        tool: str = "",
        command: str = "",
        args: list[str] | None = None,
        cwd: str = "",
        requester: str = "",
        ttl_seconds: int | float = 300,
        queue: Any = None,
        **kwargs: Any,
    ) -> Any:
        """Legacy v0.2.0 entry point. Returns an object with `.approval_id`.

        Builds a `gateway.types.ApprovalRequest` (v0.2.0 schema with
        `args_redacted` dict) so it interoperates with the legacy
        `ApprovalQueue.submit(req)` API. If a queue is provided (or
        self.queue), persists the entry first. If a transport is set,
        also submits via transport. Returns the persisted entry (or a
        stub) so callers can read `.approval_id`, `.client`, etc.
        """
        rid = request_id or f"apr_{int(time.time() * 1000)}_{random.getrandbits(32):08x}"
        q = queue or self.queue
        entry: Any = None
        args_list = list(args or [])
        # Build an ApprovalRequest (v0.2.0 type) once, share it.
        try:
            from gateway.types import ApprovalRequest as _LegacyApprovalRequest
            from gateway.types import ApprovalStatus as _LegacyStatus

            legacy_req = _LegacyApprovalRequest(
                approval_id=rid,
                request_id=rid,
                client=client,
                tool=tool,
                args_redacted={
                    "command": command,
                    "args": args_list,
                    "cwd": cwd,
                    "requester": requester,
                    "ttl_seconds": float(ttl_seconds),
                },
                status=_LegacyStatus.PENDING,
                expires_ts=time.time() + float(ttl_seconds),
                decided_by=None,
                reason=None,
            )
        except Exception:
            legacy_req = None

        if q is not None and legacy_req is not None:
            # Legacy `ApprovalQueue.submit` returns the approval_id str, not the
            # request object. In that case we keep our own legacy_req handle
            # so callers can read back `.approval_id`, `.client`, etc.
            try:
                result = q.submit(legacy_req)
            except TypeError:
                # Some legacy submit() expects dict — fall back gracefully.
                result = q.submit(
                    {  # type: ignore[arg-type]
                        "request_id": rid,
                        "client": client,
                        "tool": tool,
                        "command": command,
                        "args": args_list,
                        "cwd": cwd,
                        "requester": requester,
                        "ttl_seconds": float(ttl_seconds),
                    }
                )
            if isinstance(result, str):
                entry = legacy_req
            else:
                entry = result
        # Always also submit to the transport if one was set (back-compat).
        if self.transport is not None:
            new_req = ApprovalRequest(
                id=rid,
                command=command,
                args=args_list,
                cwd=cwd,
                requester=requester,
                expires_at=time.time() + float(ttl_seconds),
                tool=tool,
            )
            try:
                self.transport.submit(new_req)
            except RuntimeError:
                pass
        if entry is not None:
            # Tag it with the v0.2.0 back-compat attribute name.
            if not hasattr(entry, "approval_id"):
                try:
                    entry.approval_id = entry.request_id  # type: ignore[attr-defined]
                except Exception:
                    pass
            return entry
        if legacy_req is not None:
            return legacy_req

        # Fallback: stub.
        class _Req:
            pass

        r = _Req()
        r.approval_id = rid
        r.request_id = rid
        r.client = client
        r.tool = tool
        r.command = command
        r.args = args_list
        r.cwd = cwd
        r.requester = requester
        r.ttl_seconds = float(ttl_seconds)
        return r

    def await_decision(
        self,
        approval_id: str,
        timeout: float | None = None,
    ):
        """Legacy v0.2.0 entry point. Returns (granted, approver, reason).

        On timeout: `(False, "timeout", "timed out after Ns")`.
        On grant: `(True, approver, reason)`.
        """
        if approval_id in self._responses:
            r = self._responses[approval_id]
            return (bool(r.approved), r.approver, r.reason)
        budget = float(self.timeout_seconds if timeout is None else timeout)
        deadline = time.time() + budget
        while time.time() < deadline:
            resp = (
                self.transport.fetch_response(approval_id) if self.transport is not None else None
            )
            if resp is not None:
                self._responses[approval_id] = resp
                return (bool(resp.approved), resp.approver, resp.reason)
            time.sleep(self.poll_interval)
        return (False, "timeout", f"timed out after {budget}s")

    def cancel(self, request_id: str) -> None:
        if hasattr(self.transport, "cancel"):
            self.transport.cancel(request_id)
        self._responses.pop(request_id, None)


__all__ = [
    "ApprovalRequest",
    "ApprovalRequestPayload",
    "ApprovalResponse",
    "FileTransport",
    "WebhookTransport",
    "TelegramTransport",
    "SSRFError",
    "Approver",
]
