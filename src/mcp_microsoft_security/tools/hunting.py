"""MCP tool for Microsoft Defender XDR Advanced Hunting (KQL)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from mcp.server.fastmcp import FastMCP

from mcp_microsoft_security.tools import execute_soc_tool

if TYPE_CHECKING:
    from mcp_microsoft_security.server import AppContext


def register(mcp: FastMCP, ctx: AppContext) -> None:
    """Register Defender XDR Advanced Hunting tool."""

    @mcp.tool()
    async def run_advanced_hunting(
        query: str,
        timespan: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """Execute a read-only KQL Advanced Hunting query in Microsoft Defender XDR.

        State-changing or KQL control commands (dot-commands such as .drop, .set, .alter)
        are strictly blocked.

        Args:
            query: Read-only KQL query string (e.g., 'DeviceProcessEvents | take 10').
            timespan: Optional ISO-8601 duration (e.g., 'P1D', 'PT12H').
            limit: Optional row cap (defaults to MAX_RESULTS).
        """
        return await execute_soc_tool(
            ctx,
            tool_name="run_advanced_hunting",
            service_name="microsoft_graph",
            sources=["Microsoft Graph Security (/security/runHuntingQuery)"],
            params={"query_length": len(query), "timespan": timespan, "limit": limit},
            handler=lambda cid: ctx.hunting_service.run_xdr_hunting(
                query,
                timespan=timespan,
                limit=limit,
                correlation_id=cid,
            ),
        )
