"""MCP tool for Microsoft Defender for Endpoint vulnerabilities (TVM)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from mcp.server.fastmcp import FastMCP

from mcp_microsoft_security.tools import execute_soc_tool

if TYPE_CHECKING:
    from mcp_microsoft_security.server import AppContext


def register(mcp: FastMCP, ctx: AppContext) -> None:
    """Register Defender for Endpoint vulnerability query tool."""

    @mcp.tool()
    async def get_vulnerabilities(
        machine_id: str | None = None,
        severity: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Query detected software vulnerabilities across a machine or the organization.

        Args:
            machine_id: Optional MDE machine ID; if omitted, queries organization-wide.
            severity: Optional severity filter (Low, Medium, High, Critical).
            limit: Maximum number of vulnerability records to return.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_vulnerabilities",
            service_name="defender_for_endpoint",
            sources=["Microsoft Defender for Endpoint TVM Vulnerabilities API"],
            params={"machine_id": machine_id, "severity": severity, "limit": limit},
            handler=lambda cid: ctx.defender_endpoint.list_vulnerabilities(
                machine_id=machine_id,
                severity=severity,
                limit=limit,
                correlation_id=cid,
            ),
        )
