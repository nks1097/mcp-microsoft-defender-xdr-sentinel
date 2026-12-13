"""Centralized async HTTP client with Entra ID auth, rate limiting, retries, and error mapping."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any, Protocol

import httpx

from mcp_microsoft_security.exceptions import (
    AuthenticationError,
    AuthorizationError,
    ConnectivityError,
    NotFoundError,
    RateLimitError,
    ServiceTimeoutError,
    UpstreamServiceError,
    ValidationError,
)
from mcp_microsoft_security.security.permissions import MicrosoftService, get_permission_remediation
from mcp_microsoft_security.security.rate_limit import AsyncRateLimiter
from mcp_microsoft_security.security.secrets import redact_string
from mcp_microsoft_security.utils.logger import get_logger
from mcp_microsoft_security.utils.retry import compute_backoff_delay, parse_retry_after

if TYPE_CHECKING:
    from mcp_microsoft_security.config import Settings


class TokenProviderProtocol(Protocol):
    """Minimal protocol required by SecureHttpClient to acquire service-scoped bearer tokens."""

    async def get_token(self, service: MicrosoftService, *, force_refresh: bool = False) -> str: ...


class SecureHttpClient:
    """Async HTTP client enforcing per-service tokens, timeouts, retries, and error mapping."""

    def __init__(
        self,
        settings: Settings,
        token_manager: TokenProviderProtocol,
        rate_limiter: AsyncRateLimiter | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._settings = settings
        self._token_manager = token_manager
        self._rate_limiter = rate_limiter or AsyncRateLimiter(
            settings.rate_limit_requests_per_minute
        )
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            timeout=httpx.Timeout(settings.request_timeout),
            follow_redirects=False,
        )
        self._logger = get_logger("http_client")

    async def close(self) -> None:
        """Close the underlying httpx AsyncClient if owned."""
        if self._owns_client:
            await self._client.aclose()

    async def request_json(
        self,
        method: str,
        url: str,
        *,
        service: MicrosoftService,
        tool_name: str | None = None,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Execute an authenticated JSON HTTP request with retries and centralized error mapping."""
        max_attempts = self._settings.max_retries + 1
        refreshed_after_401 = False

        for attempt in range(max_attempts):
            await self._rate_limiter.acquire(service.value)
            token = await self._token_manager.get_token(service, force_refresh=refreshed_after_401)

            req_headers = {
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
            }
            if json_body is not None:
                req_headers["Content-Type"] = "application/json"
            if headers:
                req_headers.update(headers)

            try:
                response = await self._client.request(
                    method=method.upper(),
                    url=url,
                    params=params,
                    json=json_body,
                    headers=req_headers,
                )
            except httpx.TimeoutException as exc:
                if attempt < max_attempts - 1:
                    delay = compute_backoff_delay(attempt)
                    self._logger.warning(
                        "Request timeout (%s %s), retrying in %.2fs",
                        method,
                        url,
                        delay,
                        extra={"correlation_id": correlation_id},
                    )
                    await asyncio.sleep(delay)
                    continue
                raise ServiceTimeoutError(
                    f"Request to {service.value} timed out after "
                    f"{self._settings.request_timeout}s.",
                    service=service.value,
                    correlation_id=correlation_id,
                    remediation="Reduce query scope/timespan or increase REQUEST_TIMEOUT.",
                ) from exc
            except httpx.HTTPError as exc:
                if attempt < max_attempts - 1:
                    delay = compute_backoff_delay(attempt)
                    await asyncio.sleep(delay)
                    continue
                raise ConnectivityError(
                    f"Network error calling {service.value}: {redact_string(str(exc))}",
                    service=service.value,
                    correlation_id=correlation_id,
                    remediation="Check outbound HTTPS connectivity, DNS, and proxy settings.",
                ) from exc

            status = response.status_code

            if 200 <= status < 300:
                if not response.content:
                    return {}
                parsed = response.json()
                if isinstance(parsed, dict):
                    return parsed
                return {"value": parsed}

            if status == 401 and not refreshed_after_401:
                refreshed_after_401 = True
                self._logger.warning(
                    "Received HTTP 401 from %s; forcing token refresh and retrying once.",
                    service.value,
                    extra={"correlation_id": correlation_id},
                )
                continue

            if status == 429:
                retry_after = parse_retry_after(response.headers.get("Retry-After"))
                if attempt < max_attempts - 1:
                    delay = compute_backoff_delay(attempt, retry_after=retry_after)
                    self._logger.warning(
                        "Rate limited (429) by %s; waiting %.2fs before retry.",
                        service.value,
                        delay,
                        extra={"correlation_id": correlation_id},
                    )
                    await asyncio.sleep(delay)
                    continue
                raise RateLimitError(
                    f"Rate limit exceeded on {service.value} (HTTP 429).",
                    retry_after=retry_after,
                    status_code=429,
                    service=service.value,
                    correlation_id=correlation_id,
                    remediation="Wait for Retry-After window or lower query frequency.",
                )

            if status >= 500 and attempt < max_attempts - 1:
                delay = compute_backoff_delay(attempt)
                self._logger.warning(
                    "Upstream HTTP %d from %s; retrying in %.2fs.",
                    status,
                    service.value,
                    delay,
                    extra={"correlation_id": correlation_id},
                )
                await asyncio.sleep(delay)
                continue

            self._raise_mapped_error(
                response,
                service=service,
                tool_name=tool_name,
                correlation_id=correlation_id,
            )

        raise UpstreamServiceError(
            f"Exhausted retry attempts for {service.value}.",
            service=service.value,
            correlation_id=correlation_id,
        )

    def _raise_mapped_error(
        self,
        response: httpx.Response,
        *,
        service: MicrosoftService,
        tool_name: str | None,
        correlation_id: str | None,
    ) -> None:
        status = response.status_code
        detail = self._extract_safe_error_detail(response)

        if status == 400:
            raise ValidationError(
                f"Bad request (HTTP 400) from {service.value}: {detail}",
                status_code=400,
                service=service.value,
                correlation_id=correlation_id,
                remediation="Verify query syntax, OData filters, dates, and parameter formats.",
            )
        if status == 401:
            raise AuthenticationError(
                f"Authentication rejected (HTTP 401) by {service.value}: {detail}",
                status_code=401,
                service=service.value,
                correlation_id=correlation_id,
                remediation=(
                    "Verify AZURE_TENANT_ID, AZURE_CLIENT_ID, credentials, and token audience."
                ),
            )
        if status == 403:
            raise AuthorizationError(
                f"Insufficient permissions (HTTP 403) on {service.value}: {detail}",
                status_code=403,
                service=service.value,
                correlation_id=correlation_id,
                remediation=get_permission_remediation(service, tool_name),
            )
        if status == 404:
            raise NotFoundError(
                f"Requested resource/workspace not found (HTTP 404) on {service.value}: {detail}",
                status_code=404,
                service=service.value,
                correlation_id=correlation_id,
                remediation=(
                    "Verify resource ID, SENTINEL_WORKSPACE_ID, subscription, and resource group."
                ),
            )
        raise UpstreamServiceError(
            f"Upstream API error (HTTP {status}) from {service.value}: {detail}",
            status_code=status,
            service=service.value,
            correlation_id=correlation_id,
        )

    @staticmethod
    def _extract_safe_error_detail(response: httpx.Response) -> str:
        """Extract a concise, secret-redacted upstream error message."""
        try:
            payload = response.json()
            if isinstance(payload, dict):
                err = payload.get("error")
                if isinstance(err, dict):
                    code = err.get("code", "")
                    msg = err.get("message", "")
                    text = f"{code}: {msg}".strip(": ")
                    if text:
                        return redact_string(text[:500])
                msg = payload.get("message") or payload.get("error_description")
                if isinstance(msg, str) and msg:
                    return redact_string(msg[:500])
        except (ValueError, KeyError, TypeError):
            return redact_string((response.text or "No error details returned.")[:500])
        return redact_string((response.text or "No error details returned.")[:500])
