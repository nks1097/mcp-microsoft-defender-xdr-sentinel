"""MCP tools for Microsoft Defender for Endpoint machines, alerts, and exposure."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from mcp.server.fastmcp import FastMCP

from mcp_microsoft_security.tools import execute_soc_tool

if TYPE_CHECKING:
    from mcp_microsoft_security.server import AppContext


def register(mcp: FastMCP, ctx: AppContext) -> None:
    """Register Defender for Endpoint device and exposure tools."""

    @mcp.tool()
    async def get_machines(
        machine_id: str | None = None,
        health_status: str | None = None,
        risk_score: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Query Microsoft Defender for Endpoint machine inventory.

        Args:
            machine_id: Optional specific MDE machine ID.
            health_status: Optional filter (Active, Inactive, ImpairedCommunication, NoSensorData).
            risk_score: Optional filter (None, Low, Medium, High, Informational).
            limit: Maximum number of machines to return.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_machines",
            service_name="defender_for_endpoint",
            sources=["Microsoft Defender for Endpoint (/api/machines)"],
            params={
                "machine_id": machine_id,
                "health_status": health_status,
                "risk_score": risk_score,
                "limit": limit,
            },
            handler=lambda cid: ctx.defender_endpoint.list_machines(
                machine_id=machine_id,
                health_status=health_status,
                risk_score=risk_score,
                limit=limit,
                correlation_id=cid,
            ),
        )

    @mcp.tool()
    async def get_machine_details(machine_id: str) -> dict[str, Any]:
        """Retrieve complete details for a Defender for Endpoint machine.

        Args:
            machine_id: Defender for Endpoint machine ID.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_machine_details",
            service_name="defender_for_endpoint",
            sources=["Microsoft Defender for Endpoint (/api/machines/{id})"],
            params={"machine_id": machine_id},
            handler=lambda cid: ctx.defender_endpoint.get_machine(machine_id, correlation_id=cid),
        )

    @mcp.tool()
    async def get_machine_alerts(machine_id: str, limit: int = 50) -> dict[str, Any]:
        """List security alerts associated with a specific endpoint.

        Args:
            machine_id: Defender for Endpoint machine ID.
            limit: Maximum number of alerts to return.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_machine_alerts",
            service_name="defender_for_endpoint",
            sources=["Microsoft Defender for Endpoint (/api/machines/{id}/alerts)"],
            params={"machine_id": machine_id, "limit": limit},
            handler=lambda cid: ctx.defender_endpoint.get_machine_alerts(
                machine_id, limit=limit, correlation_id=cid
            ),
        )

    @mcp.tool()
    async def get_machine_exposure(machine_id: str | None = None) -> dict[str, Any]:
        """Query exposure score by machine groups and optional device exposure posture.

        Args:
            machine_id: Optional MDE machine ID for device exposureLevel and riskScore.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_machine_exposure",
            service_name="defender_for_endpoint",
            sources=["Microsoft Defender for Endpoint (/api/exposureScore/ByMachineGroups)"],
            params={"machine_id": machine_id},
            handler=lambda cid: ctx.defender_endpoint.get_machine_exposure(
                machine_id=machine_id, correlation_id=cid
            ),
        )
