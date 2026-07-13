"""v0.2.0: secret-redaction tests with typed placeholders."""

from __future__ import annotations

import pytest

from gateway.redaction import (
    known_types,
    redact,
    redact_args,
    redact_output,
    register_custom_pattern,
)


@pytest.fixture(autouse=True)
def _reset_custom_patterns() -> None:
    """Snapshot + restore custom patterns so tests don't pollute each other."""
    from gateway.redaction import _PATTERNS

    saved = list(_PATTERNS)
    yield
    _PATTERNS.clear()
    _PATTERNS.extend(saved)


# ---------------- placeholder format ----------------


def test_openai_key_uses_typed_placeholder() -> None:
    out = redact("Bearer sk-abcdefghijklmnopqrstuv")
    assert "sk-" not in out
    assert "<REDACTED:OPENAI>" in out


def test_anthropic_key_typed() -> None:
    out = redact("key=sk-ant-abcdefghijklmnopqrstuv")
    assert "sk-ant-" not in out
    assert "<REDACTED:ANTHROPIC>" in out


def test_github_pat_typed() -> None:
    out = redact("export TOKEN=ghp_abcdefghijklmnopqrstuvwxyz1234")
    assert "ghp_" not in out
    assert "<REDACTED:GITHUB_PAT>" in out


def test_aws_key_typed() -> None:
    out = redact("creds=AKIA1234567890ABCDEF")
    assert "AKIA" not in out
    assert "<REDACTED:AWS>" in out


def test_google_key_typed() -> None:
    out = redact("AIzaSyA-1234567890ABCDEFGHIJKLMNOPQRSTUV")
    assert "AIza" not in out
    assert "<REDACTED:GOOGLE>" in out


def test_jwt_typed() -> None:
    out = redact("Token: eyJabc1234567890.eyJdef4567890.signature_xyz1234")
    assert "eyJ" not in out or "<REDACTED:JWT>" in out


def test_bearer_token_typed() -> None:
    out = redact("Authorization: Bearer abcdefghijklmnopqrstuv")
    assert "abcdefghijklmnopqrstuv" not in out
    assert "<REDACTED:BEARER>" in out


def test_private_key_typed() -> None:
    out = redact("with -----BEGIN RSA PRIVATE KEY----- block")
    assert "BEGIN" not in out
    assert "<REDACTED:PRIVATE_KEY>" in out


def test_env_var_assignment_typed() -> None:
    out = redact("API_KEY=supersecretvalue123")
    assert "supersecretvalue123" not in out
    assert "<REDACTED:ENV_VAR>" in out


# ---------------- nested structures ----------------


def test_nested_dict_redacts_recursively() -> None:
    payload = {"a": "hello", "b": {"c": "AKIA1234567890ABCDEF"}}
    out = redact(payload)
    assert out["a"] == "hello"
    assert "<REDACTED:AWS>" in out["b"]["c"]


def test_list_redacted() -> None:
    out = redact(["safe", "AKIA1234567890ABCDEF"])
    assert "safe" in out[0]
    assert "<REDACTED:AWS>" in out[1]


# ---------------- field-name redaction ----------------


def test_field_name_redacted_bare() -> None:
    out = redact_args({"password": "hunter2"}, keys=[])
    assert out["password"] == "[REDACTED]"


def test_field_in_keys_redacted_bare() -> None:
    out = redact_args({"my_field": "value"}, keys=["my_field"])
    assert out["my_field"] == "[REDACTED]"


def test_field_value_scanned_for_secrets() -> None:
    out = redact_args({"comment": "AKIA1234567890ABCDEF"}, keys=[])
    assert "<REDACTED:AWS>" in out["comment"]


# ---------------- redact_output ----------------


def test_redact_output_both_streams() -> None:
    so, se = redact_output(
        "stdout has AKIA1234567890ABCDEF", "stderr has sk-abcdefghijklmnopqrstuv"
    )
    assert "<REDACTED:AWS>" in so
    assert "<REDACTED:OPENAI>" in se


def test_redact_output_empty() -> None:
    so, se = redact_output("", "")
    assert so == "" and se == ""


def test_redact_output_handles_none_safe() -> None:
    so, se = redact_output(None, "AKIA1234567890ABCDEF")  # type: ignore[arg-type]
    assert so == "" or so is None
    assert "<REDACTED:AWS>" in se


# ---------------- custom patterns ----------------


def test_register_custom_pattern_works() -> None:
    register_custom_pattern(r"BAR_\d{6,}", "BAR_TOKEN")
    out = redact("authed as BAR_12345678")
    assert "<REDACTED:BAR_TOKEN>" in out


def test_register_custom_invalid_regex_skipped_or_raises() -> None:
    # The registry raises re.error on invalid patterns; caller decides
    import re

    with pytest.raises(re.error):
        register_custom_pattern(r"[bad(", "BAD")


# ---------------- known_types ----------------


def test_known_types_includes_core() -> None:
    types = known_types()
    for required in ["OPENAI", "ANTHROPIC", "GITHUB_PAT", "AWS", "JWT", "BEARER"]:
        assert required in types


def test_known_types_includes_custom() -> None:
    register_custom_pattern(r"QQQ_\d+", "QQQ")
    assert "QQQ" in known_types()
