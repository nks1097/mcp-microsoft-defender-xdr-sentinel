"""MCP tools for multi-source SOC entity investigation, timelines, and technical summaries."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from mcp.server.fastmcp import FastMCP

from mcp_microsoft_security.tools import execute_soc_tool

if TYPE_CHECKING:
    from mcp_microsoft_security.server import AppContext


def register(mcp: FastMCP, ctx: AppContext) -> None:
    """Register SOC investigation and timeline tools."""

    @mcp.tool()
    async def investigate_ip(ip_address: str, timespan: str = "P7D") -> dict[str, Any]:
        """Run a multi-source SOC investigation for an IP address.

        Queries Microsoft Threat Intelligence, Defender XDR Advanced Hunting, and
        Sentinel Log Analytics.

        Args:
            ip_address: IPv4 or IPv6 address.
            timespan: ISO-8601 lookback duration (default 'P7D').
        """
        return await execute_soc_tool(
            ctx,
            tool_name="investigate_ip",
            service_name="soc_investigation",
            sources=[
                "Microsoft Threat Intelligence",
                "Defender XDR Advanced Hunting",
                "Microsoft Sentinel Log Analytics",
            ],
            params={"ip_address": ip_address, "timespan": timespan},
            handler=lambda cid: ctx.investigation_service.investigate_ip(
                ip_address, timespan=timespan, correlation_id=cid
            ),
        )

    @mcp.tool()
    async def investigate_hash(file_hash: str, timespan: str = "P7D") -> dict[str, Any]:
        """Run a multi-source SOC investigation for a file hash (MD5, SHA-1, or SHA-256).

        Args:
            file_hash: Hexadecimal MD5, SHA-1, or SHA-256 digest.
            timespan: ISO-8601 lookback duration (default 'P7D').
        """
        return await execute_soc_tool(
            ctx,
            tool_name="investigate_hash",
            service_name="soc_investigation",
            sources=[
                "Microsoft Threat Intelligence",
                "Defender XDR Advanced Hunting",
                "Microsoft Sentinel Log Analytics",
            ],
            params={"file_hash": file_hash, "timespan": timespan},
            handler=lambda cid: ctx.investigation_service.investigate_hash(
                file_hash, timespan=timespan, correlation_id=cid
            ),
        )

    @mcp.tool()
    async def investigate_domain(domain: str, timespan: str = "P7D") -> dict[str, Any]:
        """Run a multi-source SOC investigation for a DNS domain name.

        Args:
            domain: Fully qualified domain name.
            timespan: ISO-8601 lookback duration (default 'P7D').
        """
        return await execute_soc_tool(
            ctx,
            tool_name="investigate_domain",
            service_name="soc_investigation",
            sources=[
                "Microsoft Threat Intelligence",
                "Defender XDR Advanced Hunting",
                "Microsoft Sentinel Log Analytics",
            ],
            params={"domain": domain, "timespan": timespan},
            handler=lambda cid: ctx.investigation_service.investigate_domain(
                domain, timespan=timespan, correlation_id=cid
            ),
        )

    @mcp.tool()
    async def investigate_machine(machine_id: str) -> dict[str, Any]:
        """Compile a full endpoint security investigation for a Defender for Endpoint machine.

        Aggregates machine profile, active alerts, vulnerabilities, security recommendations,
        and exposure posture.

        Args:
            machine_id: Defender for Endpoint machine ID.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="investigate_machine",
            service_name="soc_investigation",
            sources=["Microsoft Defender for Endpoint"],
            params={"machine_id": machine_id},
            handler=lambda cid: ctx.investigation_service.investigate_machine(
                machine_id, correlation_id=cid
            ),
        )

    @mcp.tool()
    async def build_incident_timeline(
        incident_id: str,
        source: str = "auto",
    ) -> dict[str, Any]:
        """Construct a chronological UTC timeline for an incident across XDR and Sentinel.

        Args:
            incident_id: Incident ID to investigate.
            source: Source selector ('auto', 'defender_xdr', or 'sentinel').
        """
        return await execute_soc_tool(
            ctx,
            tool_name="build_incident_timeline",
            service_name="soc_investigation",
            sources=["Microsoft Defender XDR", "Microsoft Sentinel"],
            params={"incident_id": incident_id, "source": source},
            handler=lambda cid: ctx.investigation_service.build_incident_timeline(
                incident_id, source=source, correlation_id=cid
            ),
        )

    @mcp.tool()
    async def generate_investigation_summary(
        incident_id: str,
        source: str = "auto",
    ) -> dict[str, Any]:
        """Generate a structured SOC technical investigation summary for an incident.

        Produces executive summary, severity, entities, IOCs, devices, timeline,
        confirmed evidence, analytical hypotheses (separated from facts), sources consulted,
        information gaps, and investigation recommendations.

        Args:
            incident_id: Incident ID to summarize.
            source: Source selector ('auto', 'defender_xdr', or 'sentinel').
        """
        return await execute_soc_tool(
            ctx,
            tool_name="generate_investigation_summary",
            service_name="soc_investigation",
            sources=[
                "Microsoft Defender XDR",
                "Microsoft Defender for Endpoint",
                "Microsoft Sentinel",
                "Microsoft Threat Intelligence",
            ],
            params={"incident_id": incident_id, "source": source},
            handler=lambda cid: ctx.investigation_service.generate_investigation_summary(
                incident_id, source=source, correlation_id=cid
            ),
        )
