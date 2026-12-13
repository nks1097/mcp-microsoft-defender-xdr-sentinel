"""Shared pytest fixtures for unit tests (zero live Microsoft credentials required)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from mcp_microsoft_security.auth.token_manager import TokenManager
from mcp_microsoft_security.config import Settings
from mcp_microsoft_security.security.permissions import MicrosoftService
from mcp_microsoft_security.server import AppContext, build_app_context
from mcp_microsoft_security.utils.http_client import SecureHttpClient


class FakeTokenManager(TokenManager):
    """Test TokenManager issuing distinct deterministic fake tokens per Microsoft service."""

    def __init__(self, settings: Settings) -> None:
        super().__init__(settings)

    async def get_token(self, service: MicrosoftService, *, force_refresh: bool = False) -> str:
        prefix = "refreshed" if force_refresh else "token"
        return f"{prefix}-for-{service.value}"


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    """Create isolated, fully populated Settings pointing at temp log paths."""
    return Settings(
        AZURE_TENANT_ID="11111111-1111-1111-1111-111111111111",
        AZURE_CLIENT_ID="22222222-2222-2222-2222-222222222222",
        AZURE_CLIENT_SECRET=SecretStr("unit-test-only-placeholder-secret"),
        AZURE_SUBSCRIPTION_ID="33333333-3333-3333-3333-333333333333",
        AZURE_RESOURCE_GROUP="rg-secops-prod",
        SENTINEL_WORKSPACE_ID="44444444-4444-4444-4444-444444444444",
        SENTINEL_WORKSPACE_NAME="law-sentinel-prod",
        MAX_RETRIES=1,
        REQUEST_TIMEOUT=5.0,
        MAX_RESULTS=100,
        RATE_LIMIT_REQUESTS_PER_MINUTE=600,
        ENABLE_AUDIT_LOG=True,
        ENABLE_READ_ONLY=True,
        AUDIT_LOG_FILE_PATH=tmp_path / "audit.jsonl",
        LOG_FILE_PATH=tmp_path / "server.log",
    )


@pytest.fixture
def fake_token_manager(test_settings: Settings) -> FakeTokenManager:
    return FakeTokenManager(test_settings)


@pytest.fixture
def make_app_context(test_settings: Settings, fake_token_manager: FakeTokenManager) -> Any:
    """Factory creating an AppContext backed by an optional custom httpx MockTransport."""

    def _factory(transport: httpx.AsyncBaseTransport | None = None) -> AppContext:
        client = (
            httpx.AsyncClient(transport=transport) if transport is not None else httpx.AsyncClient()
        )
        secure_http = SecureHttpClient(test_settings, fake_token_manager, client=client)
        return build_app_context(
            test_settings,
            token_manager=fake_token_manager,
            http_client=secure_http,
        )

    return _factory
