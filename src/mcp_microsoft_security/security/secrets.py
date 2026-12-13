"""Secret scrubbing and redaction utilities to prevent credential leakage in logs or errors."""

from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

SENSITIVE_KEY_SUBSTRINGS = (
    "secret",
    "token",
    "password",
    "passwd",
    "private_key",
    "client_secret",
    "authorization",
    "api_key",
    "apikey",
    "cert_password",
    "credential",
    "assertion",
)

_JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")
_BEARER_PATTERN = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")
_PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_KV_SECRET_PATTERN = re.compile(
    r"(?i)\b(client_secret|access_token|refresh_token|password|secret)\s*[:=]\s*['\"]?([^\s,'\";]+)['\"]?"
)


def is_sensitive_key(key: str) -> bool:
    """Return True when a dictionary key name could contain sensitive credentials."""
    lowered = key.lower()
    return any(part in lowered for part in SENSITIVE_KEY_SUBSTRINGS)


def redact_string(text: str) -> str:
    """Scrub JWTs, Bearer headers, private keys, and inline secret assignments from text."""
    if not text:
        return text
    cleaned = _PRIVATE_KEY_PATTERN.sub("[REDACTED_PRIVATE_KEY]", text)
    cleaned = _BEARER_PATTERN.sub("Bearer [REDACTED]", cleaned)
    cleaned = _JWT_PATTERN.sub("[REDACTED_JWT]", cleaned)
    cleaned = _KV_SECRET_PATTERN.sub(r"\1=[REDACTED]", cleaned)
    return cleaned


def redact_value(value: Any, *, key_hint: str | None = None) -> Any:
    """Recursively redact sensitive keys and secret patterns in arbitrary Python values."""
    if key_hint and is_sensitive_key(key_hint):
        return REDACTED
    if isinstance(value, str):
        return redact_string(value)
    if isinstance(value, dict):
        return redact_dict(value)
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_value(item) for item in value)
    return value


def redact_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of a mapping with sensitive keys and secret patterns redacted."""
    return {str(k): redact_value(v, key_hint=str(k)) for k, v in data.items()}
