"""CLI diagnostic script to test Microsoft Entra ID token acquisition and read-only endpoints."""

from __future__ import annotations

import asyncio
import json
import sys
from typing import Any

from mcp_microsoft_security.config import load_settings, validate_settings
from mcp_microsoft_security.exceptions import MCPSecurityError
from mcp_microsoft_security.security.permissions import MicrosoftService
from mcp_microsoft_security.server import build_app_context
from mcp_microsoft_security.utils.logger import configure_logging


async def run_checks() -> int:
    """Test token acquisition and lightweight read-only API connectivity per service."""
    settings = load_settings(strict_auth=False)
    configure_logging(level=settings.log_level)
    report = validate_settings(settings, require_auth=False)

    results: dict[str, Any] = {
        "auth_configured": settings.is_auth_configured,
        "auth_method": settings.auth_method,
        "checks": {},
    }

    if not settings.is_auth_configured:
        results["status"] = "SKIPPED_NO_CREDENTIALS"
        results["warnings"] = report.warnings
        print(json.dumps(results, indent=2))
        return 0

    ctx = build_app_context(settings)
    try:
        # 1. Token checks per independent audience
        for service in MicrosoftService:
            if (
                service == MicrosoftService.LOG_ANALYTICS
                and not settings.is_log_analytics_configured
            ):
                results["checks"][f"token_{service.value}"] = (
                    "SKIPPED (SENTINEL_WORKSPACE_ID unset)"
                )
                continue
            if (
                service == MicrosoftService.AZURE_MANAGEMENT
                and not settings.is_sentinel_arm_configured
            ):
                results["checks"][f"token_{service.value}"] = "SKIPPED (Sentinel ARM config unset)"
                continue
            try:
                await ctx.token_manager.get_token(service)
                results["checks"][f"token_{service.value}"] = "OK"
            except MCPSecurityError as exc:
                results["checks"][f"token_{service.value}"] = exc.to_safe_dict()

        # 2. Lightweight read-only API probes
        probes = [
            ("graph_defender_xdr", ctx.defender_xdr.list_incidents(limit=1)),
            ("defender_for_endpoint", ctx.defender_endpoint.list_machines(limit=1)),
        ]
        if settings.is_log_analytics_configured:
            probes.append(("log_analytics_metadata", ctx.log_analytics.get_metadata()))
        if settings.is_sentinel_arm_configured:
            probes.append(("sentinel_arm_incidents", ctx.sentinel.list_incidents(limit=1)))

        for name, coro in probes:
            try:
                await coro
                results["checks"][name] = "OK"
            except MCPSecurityError as exc:
                results["checks"][name] = exc.to_safe_dict()

        results["status"] = "COMPLETED"
        print(json.dumps(results, indent=2))
        has_errors = any(isinstance(v, dict) for v in results["checks"].values())
        return 1 if has_errors else 0
    finally:
        await ctx.http_client.close()


def main() -> int:
    return asyncio.run(run_checks())


if __name__ == "__main__":
    sys.exit(main())
