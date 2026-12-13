"""Unit tests for centralized HTTP error mapping, retries, and safe pagination."""

from __future__ import annotations

import httpx
import pytest
import respx

from mcp_microsoft_security.config import Settings
from mcp_microsoft_security.exceptions import (
    AuthenticationError,
    AuthorizationError,
    NotFoundError,
    RateLimitError,
    ServiceTimeoutError,
    UpstreamServiceError,
    ValidationError,
)
from mcp_microsoft_security.security.permissions import MicrosoftService
from mcp_microsoft_security.utils.http_client import SecureHttpClient
from mcp_microsoft_security.utils.pagination import paginate_odata, validate_next_link
from tests.conftest import FakeTokenManager


@pytest.mark.asyncio
async def test_http_client_maps_400_403_404_and_500(
    test_settings: Settings, fake_token_manager: FakeTokenManager
) -> None:
    client = SecureHttpClient(test_settings, fake_token_manager)
    try:
        with respx.mock(assert_all_called=False) as mock:
            mock.get("https://graph.microsoft.com/v1.0/bad").respond(
                400, json={"error": {"code": "BadRequest", "message": "Invalid filter"}}
            )
            mock.get("https://graph.microsoft.com/v1.0/forbidden").respond(
                403, json={"error": {"code": "Forbidden", "message": "Missing role"}}
            )
            mock.get("https://graph.microsoft.com/v1.0/missing").respond(
                404, json={"error": {"code": "NotFound"}}
            )
            mock.get("https://graph.microsoft.com/v1.0/down").respond(
                500, text="Internal Server Error"
            )

            with pytest.raises(ValidationError):
                await client.request_json(
                    "GET",
                    "https://graph.microsoft.com/v1.0/bad",
                    service=MicrosoftService.GRAPH,
                )

            with pytest.raises(AuthorizationError) as authz_exc:
                await client.request_json(
                    "GET",
                    "https://graph.microsoft.com/v1.0/forbidden",
                    service=MicrosoftService.GRAPH,
                    tool_name="get_alerts",
                )
            assert "SecurityAlert.Read.All" in (authz_exc.value.remediation or "")

            with pytest.raises(NotFoundError):
                await client.request_json(
                    "GET",
                    "https://graph.microsoft.com/v1.0/missing",
                    service=MicrosoftService.GRAPH,
                )

            with pytest.raises(UpstreamServiceError):
                await client.request_json(
                    "GET",
                    "https://graph.microsoft.com/v1.0/down",
                    service=MicrosoftService.GRAPH,
                )
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_http_client_401_refreshes_token_once(
    test_settings: Settings, fake_token_manager: FakeTokenManager
) -> None:
    client = SecureHttpClient(test_settings, fake_token_manager)
    seen_auth_headers: list[str] = []
    try:
        with respx.mock() as mock:
            route = mock.get("https://graph.microsoft.com/v1.0/security/alerts_v2")

            def _side_effect(request: httpx.Request) -> httpx.Response:
                seen_auth_headers.append(request.headers["Authorization"])
                if len(seen_auth_headers) == 1:
                    return httpx.Response(
                        401, json={"error": {"code": "InvalidAuthenticationToken"}}
                    )
                return httpx.Response(200, json={"value": []})

            route.side_effect = _side_effect
            res = await client.request_json(
                "GET",
                "https://graph.microsoft.com/v1.0/security/alerts_v2",
                service=MicrosoftService.GRAPH,
            )
            assert res == {"value": []}
            assert seen_auth_headers == [
                "Bearer token-for-microsoft_graph",
                "Bearer refreshed-for-microsoft_graph",
            ]
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_http_client_401_twice_raises_auth_error(
    test_settings: Settings, fake_token_manager: FakeTokenManager
) -> None:
    client = SecureHttpClient(test_settings, fake_token_manager)
    try:
        with respx.mock() as mock:
            mock.get("https://graph.microsoft.com/v1.0/security/alerts_v2").respond(401)
            with pytest.raises(AuthenticationError):
                await client.request_json(
                    "GET",
                    "https://graph.microsoft.com/v1.0/security/alerts_v2",
                    service=MicrosoftService.GRAPH,
                )
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_http_client_respects_429_retry_after_and_timeout(
    test_settings: Settings, fake_token_manager: FakeTokenManager
) -> None:
    client = SecureHttpClient(test_settings, fake_token_manager)
    try:
        with respx.mock() as mock:
            mock.get("https://api.security.microsoft.com/api/machines").respond(
                429, headers={"Retry-After": "0"}
            )
            with pytest.raises(RateLimitError) as exc_info:
                await client.request_json(
                    "GET",
                    "https://api.security.microsoft.com/api/machines",
                    service=MicrosoftService.DEFENDER_ENDPOINT,
                )
            assert exc_info.value.retry_after == 0.0

        with respx.mock() as mock:
            mock.get("https://api.security.microsoft.com/api/timeout").mock(
                side_effect=httpx.ReadTimeout("timed out")
            )
            with pytest.raises(ServiceTimeoutError):
                await client.request_json(
                    "GET",
                    "https://api.security.microsoft.com/api/timeout",
                    service=MicrosoftService.DEFENDER_ENDPOINT,
                )
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_pagination_follows_odata_next_link_and_blocks_ssrf() -> None:
    pages = {
        "https://graph.microsoft.com/v1.0/security/alerts_v2": {
            "value": [{"id": "1"}, {"id": "2"}],
            "@odata.nextLink": "https://graph.microsoft.com/v1.0/security/alerts_v2?$skiptoken=p2",
        },
        "https://graph.microsoft.com/v1.0/security/alerts_v2?$skiptoken=p2": {
            "value": [{"id": "3"}],
        },
    }

    async def _fetch(url: str) -> dict[str, object]:
        return pages[url]

    items, truncated = await paginate_odata(
        _fetch,
        "https://graph.microsoft.com/v1.0/security/alerts_v2",
        allowed_hosts={"graph.microsoft.com"},
        max_results=10,
    )
    assert [i["id"] for i in items] == ["1", "2", "3"]
    assert truncated is False

    with pytest.raises(ValidationError, match="SSRF"):
        validate_next_link(
            "https://evil.attacker.example/steal", allowed_hosts={"graph.microsoft.com"}
        )
