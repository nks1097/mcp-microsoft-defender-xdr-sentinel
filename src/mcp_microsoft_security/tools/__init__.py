"""MCP tool registration and centralized audit/sanitization/error-handling wrapper."""

from __future__ import annotations

import time
import uuid
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any

from mcp.server.fastmcp import FastMCP

from mcp_microsoft_security.exceptions import MCPSecurityError
from mcp_microsoft_security.security.permissions import enforce_read_only
from mcp_microsoft_security.security.secrets import redact_string
from mcp_microsoft_security.utils.logger import get_logger
from mcp_microsoft_security.utils.sanitization import wrap_tool_response

if TYPE_CHECKING:
    from mcp_microsoft_security.server import AppContext

_logger = get_logger("tools")


async def execute_soc_tool(
    ctx: AppContext,
    *,
    tool_name: str,
    service_name: str,
    sources: list[str],
    params: dict[str, Any],
    handler: Callable[[str], Awaitable[Any]],
) -> dict[str, Any]:
    """Execute a read-only SOC tool with correlation ID, audit logging, and safe errors."""
    correlation_id = uuid.uuid4().hex
    started = time.perf_counter()

    try:
        enforce_read_only(ctx.settings)
        raw_result = await handler(correlation_id)
        duration_ms = (time.perf_counter() - started) * 1000.0
        ctx.audit_logger.log_event(
            correlation_id=correlation_id,
            tool=tool_name,
            service=service_name,
            params=params,
            duration_ms=duration_ms,
            outcome="success",
            http_status=200,
        )
        return wrap_tool_response(
            raw_result,
            tool_name=tool_name,
            sources=sources,
            correlation_id=correlation_id,
        )
    except MCPSecurityError as exc:
        duration_ms = (time.perf_counter() - started) * 1000.0
        if not exc.correlation_id:
            exc.correlation_id = correlation_id
        ctx.audit_logger.log_event(
            correlation_id=correlation_id,
            tool=tool_name,
            service=exc.service or service_name,
            params=params,
            duration_ms=duration_ms,
            outcome="error",
            http_status=exc.status_code,
            error_code=exc.code,
            error_message=exc.message,
        )
        return exc.to_safe_dict()
    except Exception as exc:
        duration_ms = (time.perf_counter() - started) * 1000.0
        safe_msg = redact_string(str(exc))
        _logger.error(
            "Unhandled error in tool '%s': %s",
            tool_name,
            safe_msg,
            extra={"correlation_id": correlation_id},
        )
        ctx.audit_logger.log_event(
            correlation_id=correlation_id,
            tool=tool_name,
            service=service_name,
            params=params,
            duration_ms=duration_ms,
            outcome="error",
            http_status=500,
            error_code="INTERNAL_ERROR",
            error_message=safe_msg,
        )
        return {
            "error": True,
            "code": "INTERNAL_ERROR",
            "message": "An unexpected internal error occurred while executing the tool.",
            "correlation_id": correlation_id,
        }


def register_all_tools(mcp: FastMCP, ctx: AppContext) -> None:
    """Register all 36 enterprise Microsoft Security MCP tools."""
    from mcp_microsoft_security.tools import (
        alerts,
        correlation,
        dashboard,
        hunting,
        incidents,
        investigation,
        machines,
        recommendations,
        sentinel_incidents,
        sentinel_kql,
        threat_intelligence,
        vulnerabilities,
    )

    alerts.register(mcp, ctx)
    incidents.register(mcp, ctx)
    hunting.register(mcp, ctx)
    machines.register(mcp, ctx)
    vulnerabilities.register(mcp, ctx)
    recommendations.register(mcp, ctx)
    sentinel_incidents.register(mcp, ctx)
    sentinel_kql.register(mcp, ctx)
    threat_intelligence.register(mcp, ctx)
    correlation.register(mcp, ctx)
    investigation.register(mcp, ctx)
    dashboard.register(mcp, ctx)
