"""Strict input validation for IOCs, identifiers, OData filters, and read-only KQL queries."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime

from mcp_microsoft_security.exceptions import ReadOnlyViolationError, ValidationError

_HEX_HASH_LENGTHS = {32: "MD5", 40: "SHA1", 64: "SHA256"}
_DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[A-Za-z]{2,63}$"
)
_TIMESPAN_PATTERN = re.compile(
    r"^P(?:\d+Y)?(?:\d+M)?(?:\d+W)?(?:\d+D)?(?:T(?:\d+H)?(?:\d+M)?(?:\d+S)?)?$"
)
_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9._:@/-]{1,256}$")
_KQL_COMMENT_LINE = re.compile(r"//[^\n]*")
_KQL_COMMENT_BLOCK = re.compile(r"/\*.*?\*/", re.DOTALL)
_KQL_STRING_LITERAL = re.compile(r"(?:@?\"(?:\\.|[^\"\\])*\"|@?'(?:\\.|[^'\\])*')")

# Explicitly forbidden KQL management / control / state-changing directives
_FORBIDDEN_KQL_PREFIXES = (
    ".drop",
    ".delete",
    ".alter",
    ".create",
    ".set",
    ".append",
    ".ingest",
    ".purge",
    ".clear",
    ".move",
    ".rename",
    ".execute",
    ".add",
    ".replace",
    ".cancel",
)


def validate_ip_address(ip: str) -> str:
    """Validate and normalize an IPv4 or IPv6 address."""
    cleaned = ip.strip()
    if not cleaned:
        raise ValidationError("IP address cannot be empty.")
    try:
        parsed = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValidationError(
            f"Invalid IP address format: '{cleaned}'.",
            remediation="Provide a valid IPv4 or IPv6 address (e.g., 203.0.113.10).",
        ) from exc
    return str(parsed)


def validate_file_hash(file_hash: str) -> tuple[str, str]:
    """Validate an MD5, SHA-1, or SHA-256 hex digest and return (normalized_hash, algorithm)."""
    cleaned = file_hash.strip().lower()
    if not cleaned or not re.fullmatch(r"[0-9a-f]+", cleaned):
        raise ValidationError(
            "Invalid file hash: must be a hexadecimal MD5 (32), SHA1 (40), or SHA256 (64) digest."
        )
    algorithm = _HEX_HASH_LENGTHS.get(len(cleaned))
    if not algorithm:
        raise ValidationError(
            f"Unsupported hash length ({len(cleaned)} hex chars). Expected MD5 (32), "
            "SHA1 (40), or SHA256 (64)."
        )
    return cleaned, algorithm


def validate_domain(domain: str) -> str:
    """Validate and normalize a DNS domain name."""
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned or not _DOMAIN_PATTERN.fullmatch(cleaned):
        raise ValidationError(
            f"Invalid domain name: '{domain}'.",
            remediation="Provide a valid FQDN such as 'malicious.example.com'.",
        )
    return cleaned


def validate_iso_datetime(value: str, *, field_name: str = "date") -> str:
    """Validate an ISO-8601 date or datetime string."""
    cleaned = value.strip()
    if not cleaned:
        raise ValidationError(f"{field_name} cannot be empty.")
    candidate = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
    try:
        datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise ValidationError(
            f"Invalid ISO-8601 {field_name}: '{value}'.",
            remediation="Use ISO-8601 format, e.g., '2026-12-01T00:00:00Z'.",
        ) from exc
    return cleaned


def validate_timespan(timespan: str) -> str:
    """Validate an ISO-8601 duration timespan (e.g. P1D, PT12H, P7D) or start/end interval."""
    cleaned = timespan.strip()
    if not cleaned:
        raise ValidationError("Timespan cannot be empty.")
    if "/" in cleaned:
        parts = cleaned.split("/")
        if len(parts) != 2:
            raise ValidationError("Interval timespan must have exactly '<start>/<end>'.")
        validate_iso_datetime(parts[0], field_name="timespan_start")
        validate_iso_datetime(parts[1], field_name="timespan_end")
        return cleaned
    if cleaned == "P" or cleaned == "PT" or not _TIMESPAN_PATTERN.fullmatch(cleaned):
        raise ValidationError(
            f"Invalid ISO-8601 timespan: '{timespan}'.",
            remediation="Use an ISO-8601 duration such as 'PT1H', 'PT24H', 'P1D', or 'P7D'.",
        )
    return cleaned


def validate_identifier(value: str, *, field_name: str = "id") -> str:
    """Validate a resource identifier to prevent path traversal or injection."""
    cleaned = value.strip()
    if not cleaned:
        raise ValidationError(f"{field_name} cannot be empty.")
    if ".." in cleaned or "\\" in cleaned or not _IDENTIFIER_PATTERN.fullmatch(cleaned):
        raise ValidationError(
            f"Invalid {field_name}: contains disallowed characters or path traversal sequence."
        )
    return cleaned


def validate_limit(limit: int | None, *, default: int = 50, maximum: int = 100) -> int:
    """Clamp and validate result limits."""
    if limit is None:
        return min(default, maximum)
    if limit < 1:
        raise ValidationError("limit must be >= 1.")
    return min(limit, maximum)


def escape_odata_string(value: str) -> str:
    """Escape single quotes for OData string literals."""
    return value.replace("'", "''")


def validate_kql_query(query: str, *, max_length: int = 16000) -> str:
    """Validate that a KQL query is non-empty, bounded, and strictly read-only."""
    if not isinstance(query, str) or not query.strip():
        raise ValidationError("KQL query cannot be empty.")

    cleaned = query.strip()
    if len(cleaned) > max_length:
        raise ValidationError(
            f"KQL query exceeds maximum allowed length ({max_length} characters)."
        )

    # Strip comments and string literals before inspecting control statements
    without_comments = _KQL_COMMENT_BLOCK.sub(" ", _KQL_COMMENT_LINE.sub(" ", cleaned))
    without_strings = _KQL_STRING_LITERAL.sub('""', without_comments)

    statements = [stmt.strip() for stmt in without_strings.split(";") if stmt.strip()]
    if not statements:
        raise ValidationError("KQL query contains no executable query statements.")

    for stmt in statements:
        lowered = stmt.lstrip().lower()
        if lowered.startswith("."):
            cmd = lowered.split(maxsplit=1)[0]
            if cmd.startswith(_FORBIDDEN_KQL_PREFIXES) or cmd.startswith("."):
                raise ReadOnlyViolationError(
                    f"KQL management/control command '{cmd}' is forbidden in read-only mode.",
                    remediation="Submit only read-only tabular KQL queries without dot-commands.",
                )

    return cleaned
