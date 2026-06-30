"""Chain 5: out-of-band approval queue + localhost HTTP API.

Destructive ops come in → persisted to JSONL → exposed via HTTP on port 8813
so a human can list/grant/deny without ever touching stdin (the whole reason
this project exists: interactive prompts corrupt the stdio stream).

Uses only Python stdlib (http.server, json, threading) — no Flask, no FastAPI.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional

from gateway.types import ApprovalRequest, ApprovalStatus


class ApprovalQueue:
    """JSONL-backed approval queue with optional HTTP API.

    Thread-safe: a single internal lock guards the in-memory dict + JSONL append.
    HTTP server runs on its own daemon thread so callers don't block.
    """

    def __init__(
        self,
        path: Optional[Path | str] = None,
        http_port: Optional[int] = None,
    ) -> None:
        self.path = Path(path) if path else None
        self.http_port = http_port
        self._lock = threading.Lock()
        self._items: dict[str, ApprovalRequest] = {}
        self._http_server: Optional[ThreadingHTTPServer] = None
        self._http_thread: Optional[threading.Thread] = None

        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._load_from_disk()

    # ---------------- core API ----------------

    def submit(self, req: ApprovalRequest) -> str:
        """Record a new pending request. Returns approval_id."""
        with self._lock:
            self._items[req.approval_id] = req
            self._append_jsonl(req)
        return req.approval_id

    def get(self, approval_id: str) -> ApprovalRequest | None:
        with self._lock:
            req = self._items.get(approval_id)
        self._maybe_expire(req)
        return req

    def list(self, status: ApprovalStatus | None = None) -> list[ApprovalRequest]:
        with self._lock:
            items = list(self._items.values())
        for it in items:
            self._maybe_expire(it)
        if status is None:
            return items
        return [i for i in items if i.status == status]

    def grant(self, approval_id: str, decided_by: str, reason: str | None = None) -> bool:
        return self._decide(approval_id, decided_by, ApprovalStatus.GRANTED, reason)

    def deny(self, approval_id: str, decided_by: str, reason: str | None = None) -> bool:
        return self._decide(approval_id, decided_by, ApprovalStatus.DENIED, reason)

    def wait(
        self,
        approval_id: str,
        poll_interval: float = 0.5,
        timeout: float = 60.0,
    ) -> ApprovalRequest | None:
        """Block until status != PENDING or timeout. Returns final state or None."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            req = self.get(approval_id)
            if req is None or req.status != ApprovalStatus.PENDING:
                return req
            time.sleep(poll_interval)
        return self.get(approval_id)

    # ---------------- HTTP server ----------------

    def start_http(self, port: int | None = None) -> None:
        """Start the localhost HTTP API. Idempotent — won't double-bind."""
        if self._http_server is not None:
            return
        bind_port = port if port is not None else self.http_port
        if bind_port is None:
            bind_port = 8813

        queue = self

        class Handler(BaseHTTPRequestHandler):
            def _send_json(self, code: int, body: Any) -> None:
                payload = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def _read_body(self) -> dict:
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length <= 0:
                    return {}
                raw = self.rfile.read(length).decode("utf-8")
                try:
                    return json.loads(raw)
                except json.JSONDecodeError:
                    return {}

            def do_GET(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                if path == "/approvals":
                    pending = [asdict(r) for r in queue.list(ApprovalStatus.PENDING)]
                    self._send_json(HTTPStatus.OK, {"pending": pending})
                    return
                if path.startswith("/approvals/"):
                    aid = path[len("/approvals/") :]
                    req = queue.get(aid)
                    if req is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
                        return
                    self._send_json(HTTPStatus.OK, asdict(req))
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown route"})

            def do_POST(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                if path.startswith("/approvals/") and path.endswith("/grant"):
                    aid = path[len("/approvals/") : -len("/grant")]
                    body = self._read_body()
                    ok = queue.grant(aid, body.get("by", "anonymous"), body.get("reason"))
                    self._send_json(HTTPStatus.OK if ok else HTTPStatus.NOT_FOUND, {"granted": ok})
                    return
                if path.startswith("/approvals/") and path.endswith("/deny"):
                    aid = path[len("/approvals/") : -len("/deny")]
                    body = self._read_body()
                    ok = queue.deny(aid, body.get("by", "anonymous"), body.get("reason"))
                    self._send_json(HTTPStatus.OK if ok else HTTPStatus.NOT_FOUND, {"denied": ok})
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown route"})

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return  # quiet — caller can wrap if needed

        self._http_server = ThreadingHTTPServer(("127.0.0.1", bind_port), Handler)
        self._http_thread = threading.Thread(target=self._http_server.serve_forever, daemon=True)
        self._http_thread.start()

    def stop_http(self) -> None:
        if self._http_server is not None:
            self._http_server.shutdown()
            self._http_server.server_close()
            self._http_server = None
            self._http_thread = None

    # ---------------- internals ----------------

    def _decide(
        self,
        approval_id: str,
        decided_by: str,
        new_status: ApprovalStatus,
        reason: str | None,
    ) -> bool:
        with self._lock:
            req = self._items.get(approval_id)
            if req is None:
                return False
            if req.status != ApprovalStatus.PENDING:
                return False
            req.status = new_status
            req.decided_ts = time.time()
            req.decided_by = decided_by
            req.reason = reason
            self._append_jsonl(req)
            return True

    def _maybe_expire(self, req: ApprovalRequest | None) -> None:
        if req is None or req.status != ApprovalStatus.PENDING:
            return
        if req.expires_ts and req.expires_ts > 0 and time.time() > req.expires_ts:
            req.status = ApprovalStatus.EXPIRED
            req.decided_ts = time.time()
            with self._lock:
                self._append_jsonl(req)

    def _append_jsonl(self, req: ApprovalRequest) -> None:
        if self.path is None:
            return
        line = json.dumps(asdict(req), default=str)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
            f.flush()

    def _load_from_disk(self) -> None:
        if self.path is None or not self.path.exists():
            return
        with self.path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    raw = json.loads(line)
                except json.JSONDecodeError:
                    continue
                status_str = raw.get("status", "pending")
                try:
                    status = ApprovalStatus(status_str)
                except ValueError:
                    status = ApprovalStatus.PENDING
                req = ApprovalRequest(
                    approval_id=raw["approval_id"],
                    request_id=raw.get("request_id", ""),
                    created_ts=raw.get("created_ts", 0.0),
                    expires_ts=raw.get("expires_ts", 0.0),
                    client=raw.get("client", ""),
                    tool=raw.get("tool", ""),
                    args_redacted=raw.get("args_redacted", {}),
                    status=status,
                    decided_ts=raw.get("decided_ts"),
                    decided_by=raw.get("decided_by"),
                    reason=raw.get("reason"),
                )
                self._items[req.approval_id] = req


__all__ = ["ApprovalQueue"]
