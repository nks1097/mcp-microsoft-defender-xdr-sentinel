"""Optional live Microsoft Entra ID & Security API integration tests.

Skipped automatically unless RUN_INTEGRATION_TESTS=true and real credentials are configured.
"""

from __future__ import annotations

import os

import pytest

from mcp_microsoft_security.config import load_settings
from mcp_microsoft_security.security.permissions import MicrosoftService
from mcp_microsoft_security.server import build_app_context

RUN_LIVE = os.getenv("RUN_INTEGRATION_TESTS", "").lower() == "true"

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUN_LIVE,
        reason="Live integration tests disabled. Set RUN_INTEGRATION_TESTS=true to enable.",
    ),
]


@pytest.mark.asyncio
async def test_live_entra_id_tokens_and_read_only_queries() -> None:
    settings = load_settings(strict_auth=True)
    ctx = build_app_context(settings)
    try:
        graph_token = await ctx.token_manager.get_token(MicrosoftService.GRAPH)
        assert graph_token

        xdr_incidents = await ctx.defender_xdr.list_incidents(limit=1)
        assert "incidents" in xdr_incidents

        mde_machines = await ctx.defender_endpoint.list_machines(limit=1)
        assert "machines" in mde_machines

        if settings.is_log_analytics_configured:
            la_tables = await ctx.log_analytics.get_metadata()
            assert la_tables["table_count"] >= 0
    finally:
        await ctx.http_client.close()
