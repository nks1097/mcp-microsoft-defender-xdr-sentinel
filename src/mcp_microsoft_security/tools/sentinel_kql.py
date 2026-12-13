"""MCP tools for Microsoft Sentinel / Azure Monitor Log Analytics KQL queries and tables."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from mcp.server.fastmcp import FastMCP

from mcp_microsoft_security.tools import execute_soc_tool

if TYPE_CHECKING:
    from mcp_microsoft_security.server import AppContext


def register(mcp: FastMCP, ctx: AppContext) -> None:
    """Register Sentinel KQL and Log Analytics metadata tools."""

    @mcp.tool()
    async def run_sentinel_query(
        query: str,
        timespan: str = "P1D",
        limit: int | None = None,
    ) -> dict[str, Any]:
        """Execute a read-only KQL query against the Sentinel Log Analytics workspace.

        Uses Azure Monitor Logs API (api.loganalytics.azure.com). Control/dot commands
        are blocked.

        Args:
            query: Read-only KQL query string (e.g., 'SecurityIncident | take 10').
            timespan: ISO-8601 duration (e.g., 'P1D', 'PT12H', 'P7D') or '<start>/<end>'.
            limit: Optional row cap (defaults to MAX_RESULTS).
        """
        return await execute_soc_tool(
            ctx,
            tool_name="run_sentinel_query",
            service_name="azure_log_analytics",
            sources=["Azure Monitor Logs API (/v1/workspaces/{workspaceId}/query)"],
            params={"query_length": len(query), "timespan": timespan, "limit": limit},
            handler=lambda cid: ctx.hunting_service.run_sentinel_kql(
                query,
                timespan=timespan,
                limit=limit,
                correlation_id=cid,
            ),
        )

    @mcp.tool()
    async def get_sentinel_tables() -> dict[str, Any]:
        """Retrieve available tables and column schemas in the Sentinel Log Analytics workspace."""
        return await execute_soc_tool(
            ctx,
            tool_name="get_sentinel_tables",
            service_name="azure_log_analytics",
            sources=["Azure Monitor Logs API (/v1/workspaces/{workspaceId}/metadata)"],
            params={},
            handler=lambda cid: ctx.hunting_service.get_sentinel_tables(correlation_id=cid),
        )
