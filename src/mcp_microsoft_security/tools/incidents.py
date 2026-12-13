"""MCP tools for Microsoft Defender XDR security incidents."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from mcp.server.fastmcp import FastMCP

from mcp_microsoft_security.tools import execute_soc_tool

if TYPE_CHECKING:
    from mcp_microsoft_security.server import AppContext


def register(mcp: FastMCP, ctx: AppContext) -> None:
    """Register Defender XDR incident query tools."""

    @mcp.tool()
    async def get_incidents(
        status: str | None = None,
        severity: str | None = None,
        start_date: str | None = None,
        end_date: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """List Microsoft Defender XDR security incidents (read-only).

        Args:
            status: Optional filter (active, resolved, redirected, inProgress).
            severity: Optional filter (unknown, informational, low, medium, high).
            start_date: Optional ISO-8601 start timestamp.
            end_date: Optional ISO-8601 end timestamp.
            limit: Maximum number of incidents to return.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_incidents",
            service_name="microsoft_graph",
            sources=["Microsoft Graph Security (/security/incidents)"],
            params={
                "status": status,
                "severity": severity,
                "start_date": start_date,
                "end_date": end_date,
                "limit": limit,
            },
            handler=lambda cid: ctx.incident_service.get_xdr_incidents(
                status=status,
                severity=severity,
                start_date=start_date,
                end_date=end_date,
                limit=limit,
                correlation_id=cid,
            ),
        )

    @mcp.tool()
    async def get_incident_details(incident_id: str) -> dict[str, Any]:
        """Get full details for a Microsoft Defender XDR incident.

        Args:
            incident_id: Defender XDR incident identifier.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_incident_details",
            service_name="microsoft_graph",
            sources=["Microsoft Graph Security (/security/incidents/{incidentId})"],
            params={"incident_id": incident_id},
            handler=lambda cid: ctx.incident_service.get_xdr_incident_details(
                incident_id, correlation_id=cid
            ),
        )

    @mcp.tool()
    async def get_incident_alerts(incident_id: str, limit: int = 50) -> dict[str, Any]:
        """List all alerts correlated to a Microsoft Defender XDR incident.

        Args:
            incident_id: Defender XDR incident identifier.
            limit: Maximum alerts to return.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_incident_alerts",
            service_name="microsoft_graph",
            sources=["Microsoft Graph Security (/security/alerts_v2)"],
            params={"incident_id": incident_id, "limit": limit},
            handler=lambda cid: ctx.incident_service.get_xdr_incident_alerts(
                incident_id, limit=limit, correlation_id=cid
            ),
        )

    @mcp.tool()
    async def get_incident_entities(incident_id: str) -> dict[str, Any]:
        """Extract categorized entities (IPs, devices, users, files, URLs) from an incident.

        Args:
            incident_id: Defender XDR incident identifier.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_incident_entities",
            service_name="microsoft_graph",
            sources=["Microsoft Graph Security (/security/alerts_v2 evidence)"],
            params={"incident_id": incident_id},
            handler=lambda cid: ctx.incident_service.get_xdr_incident_entities(
                incident_id, correlation_id=cid
            ),
        )
