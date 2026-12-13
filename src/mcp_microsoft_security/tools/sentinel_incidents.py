"""MCP tools for Microsoft Sentinel incidents, entities, and analytics rules."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from mcp.server.fastmcp import FastMCP

from mcp_microsoft_security.tools import execute_soc_tool

if TYPE_CHECKING:
    from mcp_microsoft_security.server import AppContext


def register(mcp: FastMCP, ctx: AppContext) -> None:
    """Register Microsoft Sentinel incident, entity, and rule tools."""

    @mcp.tool()
    async def get_sentinel_incidents(
        severity: str | None = None,
        status: str | None = None,
        start_date: str | None = None,
        end_date: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """List Microsoft Sentinel incidents via ARM REST API or SecurityIncident KQL.

        Args:
            severity: Optional filter (Informational, Low, Medium, High).
            status: Optional filter (New, Active, Closed).
            start_date: Optional ISO-8601 start timestamp.
            end_date: Optional ISO-8601 end timestamp.
            limit: Maximum number of incidents to return.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_sentinel_incidents",
            service_name="microsoft_sentinel",
            sources=["Microsoft Sentinel REST API / Log Analytics SecurityIncident"],
            params={
                "severity": severity,
                "status": status,
                "start_date": start_date,
                "end_date": end_date,
                "limit": limit,
            },
            handler=lambda cid: ctx.incident_service.get_sentinel_incidents(
                severity=severity,
                status=status,
                start_date=start_date,
                end_date=end_date,
                limit=limit,
                correlation_id=cid,
            ),
        )

    @mcp.tool()
    async def get_sentinel_incident_details(incident_id: str) -> dict[str, Any]:
        """Retrieve detailed information for a specific Microsoft Sentinel incident.

        Args:
            incident_id: Sentinel incident ID (ARM incident name or IncidentNumber).
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_sentinel_incident_details",
            service_name="microsoft_sentinel",
            sources=["Microsoft Sentinel REST API / Log Analytics SecurityIncident"],
            params={"incident_id": incident_id},
            handler=lambda cid: ctx.incident_service.get_sentinel_incident_details(
                incident_id, correlation_id=cid
            ),
        )

    @mcp.tool()
    async def get_sentinel_analytics_rules(limit: int = 50) -> dict[str, Any]:
        """List Microsoft Sentinel analytics rules (requires ARM workspace configuration & RBAC).

        Args:
            limit: Maximum number of analytics rules to return.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_sentinel_analytics_rules",
            service_name="azure_management",
            sources=["Microsoft Sentinel ARM REST API (/alertRules)"],
            params={"limit": limit},
            handler=lambda cid: ctx.incident_service.get_sentinel_analytics_rules(
                limit=limit, correlation_id=cid
            ),
        )

    @mcp.tool()
    async def get_sentinel_entities(incident_id: str) -> dict[str, Any]:
        """List entities associated with a Microsoft Sentinel incident (requires ARM config & RBAC).

        Args:
            incident_id: Sentinel incident resource name / GUID.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_sentinel_entities",
            service_name="azure_management",
            sources=["Microsoft Sentinel ARM REST API (/incidents/{id}/entities)"],
            params={"incident_id": incident_id},
            handler=lambda cid: ctx.incident_service.get_sentinel_entities(
                incident_id, correlation_id=cid
            ),
        )
