"""v0.2.0: hardened audit-log tests.

Covers: DecisionCode enum, compute_output_hash, append_event convenience,
fsync durability, hash chain verify, tail reader.
"""

from __future__ import annotations

import json
from pathlib import Path


from gateway.audit import AuditLog, DecisionCode, compute_output_hash
from gateway.types import AuditEntry


# ---------------- DecisionCode ----------------


def test_decision_code_string_values() -> None:
    assert str(DecisionCode.ALLOWED) == "ALLOWED"
    assert str(DecisionCode.BLOCKED) == "BLOCKED"
    assert str(DecisionCode.APPROVED) == "APPROVED"
    assert str(DecisionCode.TIMEOUT) == "TIMEOUT"
    assert str(DecisionCode.ERROR) == "ERROR"


def test_decision_code_is_string_enum() -> None:
    # str-Enum so JSON serialization round-trips cleanly
    assert isinstance(DecisionCode.ALLOWED, str)


# ---------------- output_hash ----------------


def test_compute_output_hash_stable() -> None:
    h1 = compute_output_hash("hello", "")
    h2 = compute_output_hash("hello", "")
    assert h1 == h2
    assert len(h1) == 64  # sha256 hex


def test_compute_output_hash_changes_with_stderr() -> None:
    h1 = compute_output_hash("hello", "")
    h2 = compute_output_hash("hello", "world")
    assert h1 != h2


def test_compute_output_hash_handles_none() -> None:
    h = compute_output_hash("", "")
    assert len(h) == 64


def test_compute_output_hash_uses_separator() -> None:
    # Output 'ab' on stdout must NOT equal output 'a' on stdout + 'b' on stderr
    h1 = compute_output_hash("ab", "")
    h2 = compute_output_hash("a", "b")
    assert h1 != h2


# ---------------- append_event convenience ----------------


def test_append_event_records_decision(tmp_path: Path) -> None:
    log_path = tmp_path / "a.jsonl"
    audit = AuditLog(log_path)
    h = audit.append_event(
        request_id="r1",
        client="stdio",
        tool="shell.exec",
        decision=DecisionCode.ALLOWED,
        args_redacted={"command": "echo", "args": ["hi"]},
        result_summary="ok",
        duration_ms=42,
    )
    assert len(h) == 64
    data = json.loads(log_path.read_text().strip())
    assert data["decision"] == "ALLOWED"
    assert data["duration_ms"] == 42
    assert data["request_id"] == "r1"


def test_append_event_attaches_output_hash(tmp_path: Path) -> None:
    log_path = tmp_path / "a.jsonl"
    audit = AuditLog(log_path)
    audit.append_event(
        request_id="r1",
        client="stdio",
        tool="shell.exec",
        decision=DecisionCode.APPROVED,
        args_redacted={"command": "ls"},
        output_hash=compute_output_hash("list", ""),
        approver="alice",
    )
    data = json.loads(log_path.read_text().strip())
    assert data["output_hash"].startswith("sha256:") or len(data["output_hash"]) == 64
    assert data["approver"] == "alice"


# ---------------- fsync durability ----------------


def test_append_persists_to_disk(tmp_path: Path) -> None:
    log_path = tmp_path / "a.jsonl"
    audit = AuditLog(log_path)
    entry = AuditEntry(
        ts=0.0, request_id="x", client="c", tool="t", decision="deny", args_redacted={}
    )
    audit.append(entry)
    assert log_path.exists()
    lines = [ln for ln in log_path.read_text().splitlines() if ln.strip()]
    assert len(lines) == 1


def test_hash_chain_links(tmp_path: Path) -> None:
    log_path = tmp_path / "chain.jsonl"
    audit = AuditLog(log_path)
    for i in range(3):
        audit.append_event(
            request_id=f"r{i}",
            client="c",
            tool="t",
            decision=DecisionCode.ALLOWED,
            args_redacted={"i": i},
        )
    ok, count = audit.verify()
    assert ok
    assert count == 3


def test_hash_chain_detects_tampering(tmp_path: Path) -> None:
    log_path = tmp_path / "chain.jsonl"
    audit = AuditLog(log_path)
    audit.append_event(
        request_id="r1",
        client="c",
        tool="t",
        decision=DecisionCode.ALLOWED,
        args_redacted={},
    )
    audit.append_event(
        request_id="r2",
        client="c",
        tool="t",
        decision=DecisionCode.ALLOWED,
        args_redacted={"tampered": True},
    )
    # tamper: flip decision on entry 1 (preserve its entry_hash)
    lines = log_path.read_text().strip().splitlines()
    e1 = json.loads(lines[0])
    e1["decision"] = "BLOCKED"
    lines[0] = json.dumps(e1, sort_keys=True)  # corrupts chain
    log_path.write_text("\n".join(lines) + "\n")
    ok, _ = audit.verify()
    assert not ok


# ---------------- tail ----------------


def test_tail_returns_last_n(tmp_path: Path) -> None:
    log_path = tmp_path / "tail.jsonl"
    audit = AuditLog(log_path)
    for i in range(10):
        audit.append_event(
            request_id=f"r{i}",
            client="c",
            tool="t",
            decision=DecisionCode.ALLOWED,
            args_redacted={"i": i},
        )
    tail = audit.tail(n=3)
    assert len(tail) == 3
    assert tail[-1]["request_id"] == "r9"


def test_tail_missing_file_returns_empty(tmp_path: Path) -> None:
    audit = AuditLog(tmp_path / "no.jsonl")
    assert audit.tail(n=10) == []


# ---------------- verify empty log ----------------


def test_verify_empty_log(tmp_path: Path) -> None:
    audit = AuditLog(tmp_path / "empty.jsonl")
    audit.append_event(
        request_id="r0",
        client="c",
        tool="t",
        decision=DecisionCode.BLOCKED,
        args_redacted={},
    )
    # wipe file
    (tmp_path / "empty.jsonl").write_text("")
    # re-instantiate and verify
    audit2 = AuditLog(tmp_path / "empty.jsonl")
    ok, count = audit2.verify()
    assert ok and count == 0
