"""MCP tools for cross-platform SOC incident and indicator correlation."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from mcp.server.fastmcp import FastMCP

from mcp_microsoft_security.tools import execute_soc_tool

if TYPE_CHECKING:
    from mcp_microsoft_security.server import AppContext


def register(mcp: FastMCP, ctx: AppContext) -> None:
    """Register SOC correlation tools."""

    @mcp.tool()
    async def correlate_incidents(
        incident_id: str | None = None,
        lookback_hours: int = 72,
        limit: int = 30,
    ) -> dict[str, Any]:
        """Correlate incidents between Microsoft Defender XDR and Microsoft Sentinel.

        Matches exact providerIncidentId links as well as title/keyword overlaps while
        explicitly distinguishing verified links from potential matches.

        Args:
            incident_id: Optional Defender XDR incident ID to focus correlation on.
            lookback_hours: Time window in hours (default 72).
            limit: Maximum incidents to evaluate per platform.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="correlate_incidents",
            service_name="soc_correlation",
            sources=["Microsoft Defender XDR", "Microsoft Sentinel"],
            params={
                "incident_id": incident_id,
                "lookback_hours": lookback_hours,
                "limit": limit,
            },
            handler=lambda cid: ctx.correlation_service.correlate_incidents(
                incident_id=incident_id,
                lookback_hours=lookback_hours,
                limit=limit,
                correlation_id=cid,
            ),
        )

    @mcp.tool()
    async def correlate_indicators(
        indicator: str | None = None,
        lookback_hours: int = 72,
        limit: int = 30,
    ) -> dict[str, Any]:
        """Search and correlate shared IOCs across alerts, custom TI indicators, and Sentinel.

        Args:
            indicator: Optional specific IOC value (IP, hash, domain, URL) to trace across sources.
            lookback_hours: Time window in hours (default 72).
            limit: Maximum correlated indicators to return.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="correlate_indicators",
            service_name="soc_correlation",
            sources=[
                "Microsoft Defender XDR",
                "Microsoft Defender for Endpoint",
                "Microsoft Sentinel",
            ],
            params={
                "indicator": indicator,
                "lookback_hours": lookback_hours,
                "limit": limit,
            },
            handler=lambda cid: ctx.correlation_service.correlate_indicators(
                indicator=indicator,
                lookback_hours=lookback_hours,
                limit=limit,
                correlation_id=cid,
            ),
        )
