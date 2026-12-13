"""Central token manager orchestrating isolated EntraIDAuthProvider instances per API."""

from __future__ import annotations

from typing import Any

from mcp_microsoft_security.auth.credential_provider import CredentialProvider
from mcp_microsoft_security.auth.entra_id import EntraIDAuthProvider, get_scopes_for_service
from mcp_microsoft_security.config import Settings
from mcp_microsoft_security.security.permissions import MicrosoftService


class TokenManager:
    """Ensures every Microsoft API service uses its own isolated OAuth2 audience and cache."""

    def __init__(
        self,
        settings: Settings,
        *,
        credential_provider: CredentialProvider | None = None,
        msal_app_factory: Any | None = None,
    ) -> None:
        self._settings = settings
        self._providers: dict[MicrosoftService, EntraIDAuthProvider] = {
            service: EntraIDAuthProvider(
                settings=settings,
                service=service,
                credential_provider=credential_provider,
                msal_app_factory=msal_app_factory,
            )
            for service in MicrosoftService
        }

    def get_provider(self, service: MicrosoftService) -> EntraIDAuthProvider:
        """Return the isolated EntraIDAuthProvider for a given service."""
        return self._providers[service]

    async def get_token(self, service: MicrosoftService, *, force_refresh: bool = False) -> str:
        """Return a valid bearer token strictly scoped to the requested Microsoft service."""
        return await self._providers[service].get_access_token(force_refresh=force_refresh)

    def get_service_scope(self, service: MicrosoftService) -> str:
        """Return the configured OAuth2 scope for a service."""
        return get_scopes_for_service(service, self._settings)[0]

    def clear_all_caches(self) -> None:
        """Clear token caches across all services."""
        for provider in self._providers.values():
            provider.clear_cache()
