"""Retry delay and Retry-After header parsing helpers."""

from __future__ import annotations

from datetime import UTC, datetime
from email.utils import parsedate_to_datetime


def parse_retry_after(header_value: str | None) -> float | None:
    """Parse HTTP Retry-After header (seconds or HTTP-date) into delay seconds."""
    if not header_value:
        return None
    stripped = header_value.strip()
    if not stripped:
        return None
    try:
        seconds = float(stripped)
        return max(0.0, seconds)
    except ValueError:
        pass

    try:
        target_dt = parsedate_to_datetime(stripped)
        if target_dt.tzinfo is None:
            target_dt = target_dt.replace(tzinfo=UTC)
        delta = (target_dt - datetime.now(UTC)).total_seconds()
        return max(0.0, delta)
    except (TypeError, ValueError):
        return None


def compute_backoff_delay(
    attempt: int,
    *,
    retry_after: float | None = None,
    base_delay: float = 1.0,
    max_delay: float = 30.0,
) -> float:
    """Compute bounded exponential backoff delay, honoring Retry-After when supplied."""
    if retry_after is not None:
        return min(max(0.0, retry_after), max_delay)
    delay = base_delay * (2**attempt)
    return float(min(delay, max_delay))
