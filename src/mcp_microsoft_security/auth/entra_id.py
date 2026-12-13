"""Per-service Microsoft Entra ID (MSAL) OAuth 2.0 Client Credentials authentication."""

from __future__ import annotations

import asyncio
import time
from typing import Any

import msal

from mcp_microsoft_security.auth.credential_provider import (
    CredentialProvider,
    build_credential_provider,
)
from mcp_microsoft_security.config import Settings
from mcp_microsoft_security.exceptions import AuthenticationError, ConfigurationError
from mcp_microsoft_security.security.permissions import MicrosoftService
from mcp_microsoft_security.security.secrets import redact_string
from mcp_microsoft_security.utils.logger import get_logger

_EXPIRY_SAFETY_BUFFER_SECONDS = 300


def get_scopes_for_service(service: MicrosoftService, settings: Settings) -> list[str]:
    """Return the exact OAuth2 scope list for each independent Microsoft API audience."""
    scope_map: dict[MicrosoftService, list[str]] = {
        MicrosoftService.GRAPH: ["https://graph.microsoft.com/.default"],
        MicrosoftService.DEFENDER_ENDPOINT: [settings.defender_api_audience],
        MicrosoftService.LOG_ANALYTICS: ["https://api.loganalytics.io/.default"],
        MicrosoftService.AZURE_MANAGEMENT: ["https://management.azure.com/.default"],
    }
    return scope_map[service]


class EntraIDAuthProvider:
    """Manages an isolated MSAL ConfidentialClientApplication and token cache for ONE service."""

    def __init__(
        self,
        *,
        settings: Settings,
        service: MicrosoftService,
        credential_provider: CredentialProvider | None = None,
        msal_app_factory: Any | None = None,
    ) -> None:
        self._settings = settings
        self._service = service
        self._scopes = get_scopes_for_service(service, settings)
        self._credential_provider = credential_provider
        self._msal_app_factory = msal_app_factory
        self._token_cache = msal.TokenCache()
        self._app: Any | None = None
        self._cached_access_token: str | None = None
        self._cached_expires_at: float = 0.0
        self._lock = asyncio.Lock()
        self._logger = get_logger(f"auth.{service.value}")

    @property
    def service(self) -> MicrosoftService:
        return self._service

    @property
    def scopes(self) -> list[str]:
        return list(self._scopes)

    def _ensure_msal_app(self) -> Any:
        if self._app is not None:
            return self._app

        if not self._settings.azure_tenant_id or not self._settings.azure_client_id:
            raise ConfigurationError(
                "AZURE_TENANT_ID and AZURE_CLIENT_ID are required for Entra ID authentication.",
                service=self._service.value,
                remediation="Configure AZURE_TENANT_ID and AZURE_CLIENT_ID in .env.",
            )

        provider = self._credential_provider or build_credential_provider(self._settings)
        authority = f"https://login.microsoftonline.com/{self._settings.azure_tenant_id}"
        credential = provider.get_msal_credential()

        if self._msal_app_factory is not None:
            self._app = self._msal_app_factory(
                client_id=self._settings.azure_client_id,
                authority=authority,
                client_credential=credential,
                token_cache=self._token_cache,
            )
        else:
            self._app = msal.ConfidentialClientApplication(
                client_id=self._settings.azure_client_id,
                authority=authority,
                client_credential=credential,
                token_cache=self._token_cache,
            )
        return self._app

    def _is_cached_token_valid(self) -> bool:
        if not self._cached_access_token:
            return False
        return time.time() < (self._cached_expires_at - _EXPIRY_SAFETY_BUFFER_SECONDS)

    async def get_access_token(self, *, force_refresh: bool = False) -> str:
        """Acquire a valid access token scoped strictly to this service."""
        async with self._lock:
            if not force_refresh and self._is_cached_token_valid():
                assert self._cached_access_token is not None
                return self._cached_access_token

            app = self._ensure_msal_app()

            if not force_refresh:
                silent_result = await asyncio.to_thread(
                    app.acquire_token_silent, self._scopes, None
                )
                if isinstance(silent_result, dict) and "access_token" in silent_result:
                    self._store_token_result(silent_result)
                    assert self._cached_access_token is not None
                    return self._cached_access_token

            result = await asyncio.to_thread(app.acquire_token_for_client, self._scopes)
            if not isinstance(result, dict) or "access_token" not in result:
                error_code = (
                    result.get("error", "unknown_error")
                    if isinstance(result, dict)
                    else "invalid_response"
                )
                error_desc = (
                    result.get("error_description", "No details returned by Entra ID.")
                    if isinstance(result, dict)
                    else "Invalid MSAL response."
                )
                raise AuthenticationError(
                    f"Failed to acquire Entra ID token for {self._service.value} "
                    f"({error_code}): {redact_string(str(error_desc))}",
                    service=self._service.value,
                    remediation=(
                        f"Verify app registration credentials, tenant ID, and permissions for "
                        f"scope {self._scopes[0]}."
                    ),
                )

            self._store_token_result(result)
            self._logger.debug(
                "Acquired new Entra ID token for %s (expires_in=%ss)",
                self._service.value,
                result.get("expires_in"),
            )
            assert self._cached_access_token is not None
            return self._cached_access_token

    def _store_token_result(self, result: dict[str, Any]) -> None:
        token = str(result["access_token"])
        expires_in = float(result.get("expires_in", 3599))
        self._cached_access_token = token
        self._cached_expires_at = time.time() + expires_in

    def clear_cache(self) -> None:
        """Invalidate in-memory token cache for this service."""
        self._cached_access_token = None
        self._cached_expires_at = 0.0
        self._token_cache = msal.TokenCache()
        self._app = None
