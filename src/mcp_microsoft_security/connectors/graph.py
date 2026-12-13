"""Base Microsoft Graph API connector using isolated Graph OAuth2 tokens."""

from __future__ import annotations

from typing import Any, ClassVar
from urllib.parse import urlencode

from mcp_microsoft_security.config import Settings
from mcp_microsoft_security.security.permissions import MicrosoftService
from mcp_microsoft_security.utils.http_client import SecureHttpClient
from mcp_microsoft_security.utils.pagination import paginate_odata


class GraphSecurityConnector:
    """Client for Microsoft Graph v1.0 Security endpoints."""

    BASE_URL = "https://graph.microsoft.com/v1.0"
    ALLOWED_HOSTS: ClassVar[set[str]] = {"graph.microsoft.com"}

    def __init__(self, http_client: SecureHttpClient, settings: Settings) -> None:
        self._http = http_client
        self._settings = settings

    def build_url(self, path: str, params: dict[str, Any] | None = None) -> str:
        """Construct a full Graph v1.0 URL with optional query parameters."""
        clean_path = path if path.startswith("/") else f"/{path}"
        url = f"{self.BASE_URL}{clean_path}"
        if params:
            filtered = {k: v for k, v in params.items() if v is not None}
            if filtered:
                url = f"{url}?{urlencode(filtered)}"
        return url

    async def get(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        tool_name: str | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Execute a GET request against Microsoft Graph."""
        url = self.build_url(path, params)
        return await self._http.request_json(
            "GET",
            url,
            service=MicrosoftService.GRAPH,
            tool_name=tool_name,
            correlation_id=correlation_id,
        )

    async def post(
        self,
        path: str,
        *,
        json_body: dict[str, Any],
        tool_name: str | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Execute a POST request against Microsoft Graph."""
        url = self.build_url(path)
        return await self._http.request_json(
            "POST",
            url,
            service=MicrosoftService.GRAPH,
            tool_name=tool_name,
            json_body=json_body,
            correlation_id=correlation_id,
        )

    async def paginate(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        max_results: int | None = None,
        tool_name: str | None = None,
        correlation_id: str | None = None,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Paginate an OData Graph collection safely up to max_results."""
        cap = min(max_results or self._settings.max_results, self._settings.max_results)
        initial_url = self.build_url(path, params)

        async def _fetch(next_url: str) -> dict[str, Any]:
            return await self._http.request_json(
                "GET",
                next_url,
                service=MicrosoftService.GRAPH,
                tool_name=tool_name,
                correlation_id=correlation_id,
            )

        return await paginate_odata(
            _fetch,
            initial_url,
            allowed_hosts=self.ALLOWED_HOSTS,
            max_results=cap,
        )
