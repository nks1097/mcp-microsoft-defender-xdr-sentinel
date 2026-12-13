"""MCP tools for Microsoft Defender XDR security alerts (Graph alerts_v2)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from mcp.server.fastmcp import FastMCP

from mcp_microsoft_security.tools import execute_soc_tool

if TYPE_CHECKING:
    from mcp_microsoft_security.server import AppContext


def register(mcp: FastMCP, ctx: AppContext) -> None:
    """Register Defender XDR alert query tools."""

    @mcp.tool()
    async def get_alerts(
        severity: str | None = None,
        status: str | None = None,
        start_date: str | None = None,
        end_date: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """List Microsoft Defender XDR security alerts (read-only).

        Args:
            severity: Optional filter (unknown, informational, low, medium, high).
            status: Optional filter (unknown, new, inProgress, resolved).
            start_date: Optional ISO-8601 start timestamp (e.g., 2026-12-01T00:00:00Z).
            end_date: Optional ISO-8601 end timestamp.
            limit: Maximum number of alerts to return (1-1000, capped by MAX_RESULTS).
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_alerts",
            service_name="microsoft_graph",
            sources=["Microsoft Graph Security (/security/alerts_v2)"],
            params={
                "severity": severity,
                "status": status,
                "start_date": start_date,
                "end_date": end_date,
                "limit": limit,
            },
            handler=lambda cid: ctx.incident_service.get_xdr_alerts(
                severity=severity,
                status=status,
                start_date=start_date,
                end_date=end_date,
                limit=limit,
                correlation_id=cid,
            ),
        )

    @mcp.tool()
    async def get_alert_details(alert_id: str) -> dict[str, Any]:
        """Get full details and evidence for a specific Defender XDR alert.

        Args:
            alert_id: Microsoft Graph security alert ID.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_alert_details",
            service_name="microsoft_graph",
            sources=["Microsoft Graph Security (/security/alerts_v2/{alertId})"],
            params={"alert_id": alert_id},
            handler=lambda cid: ctx.incident_service.get_xdr_alert_details(
                alert_id, correlation_id=cid
            ),
        )
