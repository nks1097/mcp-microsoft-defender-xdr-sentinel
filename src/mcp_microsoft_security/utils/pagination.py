"""Safe OData pagination helpers with SSRF host validation and hard caps."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlparse

from mcp_microsoft_security.exceptions import ValidationError


def validate_next_link(next_link: str, *, allowed_hosts: set[str]) -> str:
    """Ensure @odata.nextLink stays on HTTPS and an expected Microsoft API host."""
    parsed = urlparse(next_link)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValidationError("Invalid pagination link scheme or missing hostname.")
    host = parsed.hostname.lower()
    if host not in {h.lower() for h in allowed_hosts}:
        raise ValidationError(
            f"Pagination link host '{host}' is not in allowed hosts; aborted to prevent SSRF."
        )
    return next_link


async def paginate_odata(
    fetch_page: Callable[[str], Awaitable[dict[str, Any]]],
    initial_url: str,
    *,
    allowed_hosts: set[str],
    max_results: int = 100,
    max_pages: int = 10,
) -> tuple[list[dict[str, Any]], bool]:
    """Fetch OData pages up to max_results or max_pages. Returns (items, truncated)."""
    items: list[dict[str, Any]] = []
    next_url: str | None = initial_url
    pages = 0
    truncated = False

    while next_url and pages < max_pages and len(items) < max_results:
        payload = await fetch_page(next_url)
        pages += 1
        batch = payload.get("value", [])
        if isinstance(batch, list):
            for entry in batch:
                if isinstance(entry, dict):
                    items.append(entry)
                if len(items) >= max_results:
                    truncated = True
                    break

        raw_next = payload.get("@odata.nextLink") or payload.get("nextLink")
        if raw_next and len(items) < max_results:
            if pages >= max_pages:
                truncated = True
                break
            next_url = validate_next_link(str(raw_next), allowed_hosts=allowed_hosts)
        else:
            if raw_next and len(items) >= max_results:
                truncated = True
            next_url = None

    return items, truncated
