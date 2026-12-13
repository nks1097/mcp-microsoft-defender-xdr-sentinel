"""MCP tool for Microsoft Defender for Endpoint security recommendations (TVM)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from mcp.server.fastmcp import FastMCP

from mcp_microsoft_security.tools import execute_soc_tool

if TYPE_CHECKING:
    from mcp_microsoft_security.server import AppContext


def register(mcp: FastMCP, ctx: AppContext) -> None:
    """Register Defender for Endpoint security recommendations tool."""

    @mcp.tool()
    async def get_security_recommendations(
        machine_id: str | None = None,
        severity: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Query TVM security recommendations for a device or organization-wide.

        Args:
            machine_id: Optional MDE machine ID; if omitted, lists all recommendations.
            severity: Optional severity filter (Low, Medium, High, Critical).
            limit: Maximum number of recommendations to return.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_security_recommendations",
            service_name="defender_for_endpoint",
            sources=["Microsoft Defender for Endpoint TVM Recommendations API"],
            params={"machine_id": machine_id, "severity": severity, "limit": limit},
            handler=lambda cid: ctx.defender_endpoint.list_recommendations(
                machine_id=machine_id,
                severity=severity,
                limit=limit,
                correlation_id=cid,
            ),
        )
