"""Chain 8: secret redaction (regex + key pattern detector).

Implemented inline (chain 8 is small enough to do myself while agents cook).
"""

from __future__ import annotations

import re
from typing import Any

# Patterns for common secret formats
_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"sk-[A-Za-z0-9_-]{20,}"), "sk-***"),                # OpenAI
    (re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"), "sk-ant-***"),        # Anthropic
    (re.compile(r"ghp_[A-Za-z0-9]{30,}"), "ghp_***"),                # GitHub PAT
    (re.compile(r"github_pat_[A-Za-z0-9_]{60,}"), "github_pat_***"),
    (re.compile(r"xox[abp]-[A-Za-z0-9-]{10,}"), "xox*-***"),         # Slack
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AKIA***"),                    # AWS access key
    (re.compile(r"AIza[0-9A-Za-z_-]{30,}"), "AIza***"),              # Google API key
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt.***"),  # JWT
    (re.compile(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----"), "-----BEGIN *** PRIVATE KEY-----"),
]

# Field-name based redaction (case-insensitive)
_FIELD_HINTS = re.compile(
    r"(api[_-]?key|secret|token|password|passwd|pwd|auth|credential)",
    re.IGNORECASE,
)

_REDACTED = "[REDACTED]"


def redact(value: Any) -> Any:
    """Recursively walk a value and replace secrets with placeholders."""
    if isinstance(value, str):
        return _redact_string(value)
    if isinstance(value, dict):
        return {k: (redact(v) if not _FIELD_HINTS.search(str(k)) else _REDACTED) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value


def redact_args(args: dict[str, Any], keys: list[str]) -> dict[str, Any]:
    """Redact specific keys by name AND scan all string values for secret patterns."""
    out = {}
    for k, v in args.items():
        if k in keys or _FIELD_HINTS.search(str(k)):
            out[k] = _REDACTED
        else:
            out[k] = redact(v)
    return out


def _redact_string(s: str) -> str:
    for pat, repl in _PATTERNS:
        s = pat.sub(repl, s)
    return s