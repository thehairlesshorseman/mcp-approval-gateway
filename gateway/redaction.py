"""v0.2.1: secret redaction with typed placeholders.

Replacement format: <REDACTED:TYPE> so callers know WHAT was redacted
without seeing the value. Type vocabulary: OPENAI, ANTHROPIC, GITHUB_PAT,
SLACK, AWS, GOOGLE, JWT, PRIVATE_KEY, BEARER, ENV_VAR.

Field-name based redaction uses bare [REDACTED] for clarity.
"""

from __future__ import annotations

import re
from typing import Any

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Specific token patterns FIRST so they win over generic ENV_VAR match.
    (re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"), "ANTHROPIC"),
    (re.compile(r"sk-[A-Za-z0-9_-]{20,}"), "OPENAI"),
    (re.compile(r"ghp_[A-Za-z0-9]{30,}"), "GITHUB_PAT"),
    (re.compile(r"github_pat_[A-Za-z0-9_]{60,}"), "GITHUB_FINE_PAT"),
    (re.compile(r"xox[abp]-[A-Za-z0-9-]{10,}"), "SLACK"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS"),
    (re.compile(r"AIza[0-9A-Za-z_-]{30,}"), "GOOGLE"),
    (
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "JWT",
    ),
    (re.compile(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----"), "PRIVATE_KEY"),
    (re.compile(r"Bearer\s+[A-Za-z0-9._\-]{20,}"), "BEARER"),
    # ENV_VAR = `KEY=value` (shell / .env). Skip values starting with known token prefixes.
    (
        re.compile(
            r"(?i)\b((?:api[_-]?key|secret|token|password|passwd|pwd|auth(?:_token)?|"
            r"access[_-]?key|client[_-]?secret)\s*=\s*)"
            r"(?!sk-ant-|sk-|ghp_|github_pat_|xox[abp]-|AKIA|AIza|eyJ|-----BEGIN|Bearer|<)"
            r"([^\s,;'\"<>]+)"
        ),
        "ENV_VAR",
    ),
    # ENV_VAR JSON form = {"KEY": "value"} or {"KEY":"value"} or "KEY": "value".
    # Skips values that are already placeholders (<REDACTED:...>), known tokens,
    # or pure numerics (likely non-secret). Type vocabulary is the same ENV_VAR.
    (
        re.compile(
            r'(?i)("(?:api[_-]?key|secret|token|password|passwd|pwd|auth(?:_token)?|'
            r"access[_-]?key|client[_-]?secret)\"\s*:\s*)"
            r"(?!sk-ant-|sk-|ghp_|github_pat_|xox[abp]-|AKIA|AIza|eyJ|-----BEGIN|Bearer|<)"
            r'"([^"\\]{4,})"'
        ),
        "ENV_VAR",
    ),
    # ENV_VAR YAML form = KEY: value (indented, value as bare word or quoted).
    (
        re.compile(
            r"(?im)^\s{0,8}((?:api[_-]?key|secret|token|password|passwd|pwd|auth(?:_token)?|"
            r"access[_-]?key|client[_-]?secret):\s+)"
            r"(?!sk-ant-|sk-|ghp_|github_pat_|xox[abp]-|AKIA|AIza|eyJ|-----BEGIN|Bearer|<)"
            r"([^\s,;'\"#]+)"
        ),
        "ENV_VAR",
    ),
]


def _format_placeholder(secret_type: str) -> str:
    return f"<REDACTED:{secret_type}>"


# Tightened: only match standalone secret-related field names, NOT substrings
# like "author" or "authority". Use word boundaries.
_FIELD_HINTS = re.compile(
    r"(?i)\b("
    r"api[_-]?key|"
    r"secret|"
    r"token|"
    r"password|"
    r"passwd|"
    r"pwd|"
    r"auth_token|"
    r"access[_-]?key|"
    r"client[_-]?secret|"
    r"credential"
    r")\b",
)

# Field names that look secret-ish but are commonly safe (avoid over-matching).
_FIELD_DENYLIST = frozenset(
    {
        "author",
        "authority",
        "auth_header",  # usually the value matters, not the name
        "authentication_type",
        "oauth_callback",
        "author_email",
        "author_name",
        "authorize_url",
        "authorized",
    }
)


_BARE_REDACTED = "[REDACTED]"


def redact(value: Any) -> Any:
    """Recursively walk a value and replace secrets with typed placeholders."""
    if isinstance(value, str):
        return _redact_string(value)
    if isinstance(value, dict):
        return {
            k: (redact(v) if not _is_secret_field(str(k)) else _BARE_REDACTED)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value


def redact_args(args: dict[str, Any], keys: list[str]) -> dict[str, Any]:
    """Redact specific keys by name AND scan all string values for secret patterns."""
    out: dict[str, Any] = {}
    for k, v in args.items():
        if k in keys or _is_secret_field(str(k)):
            out[k] = _BARE_REDACTED
        else:
            out[k] = redact(v)
    return out


def redact_output(stdout: str, stderr: str) -> tuple[str, str]:
    """Redact secrets in command output before returning to caller."""
    return _redact_string(stdout or ""), _redact_string(stderr or "")


def _is_secret_field(key: str) -> bool:
    """True iff `key` looks like a secret-bearing field name (with denylist)."""
    if key.lower() in _FIELD_DENYLIST:
        return False
    return bool(_FIELD_HINTS.search(key))


def _redact_string(s: str) -> str:
    for pat, secret_type in _PATTERNS:
        s = pat.sub(_format_placeholder(secret_type), s)
    return s


def register_custom_pattern(pattern: str, secret_type: str) -> None:
    """Register a custom redaction pattern at runtime.

    Used by policy/redaction.json loader. Pattern is compiled with default flags.
    Raises re.error if the pattern is invalid.
    """
    _PATTERNS.append((re.compile(pattern), secret_type))


def known_types() -> list[str]:
    """Return the list of registered secret types (for policy debugging)."""
    return sorted({t for _, t in _PATTERNS})


__all__ = [
    "redact",
    "redact_args",
    "redact_output",
    "register_custom_pattern",
    "known_types",
]
