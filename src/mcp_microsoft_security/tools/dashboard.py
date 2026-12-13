"""MCP tools for the SOC Executive Dashboard Engine (read-only metrics & Workbook builder)."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from mcp.server.fastmcp import FastMCP

from mcp_microsoft_security.dashboard.models import DashboardSectionId
from mcp_microsoft_security.tools import execute_soc_tool

if TYPE_CHECKING:
    from mcp_microsoft_security.server import AppContext


def register(mcp: FastMCP, ctx: AppContext) -> None:
    """Register read-only SOC Executive Dashboard MCP tools."""

    @mcp.tool()
    async def validate_soc_dashboard_sources(
        check_sentinel: bool = True,
        check_defender_xdr: bool = True,
    ) -> dict[str, Any]:
        """Validate Sentinel Log Analytics and Defender XDR tables/columns for the SOC Dashboard.

        Checks live workspace metadata and hunting schemas before generating queries so
        missing tables or fields are reported without breaking visualizations.

        Args:
            check_sentinel: Validate Log Analytics / Sentinel tables via metadata API.
            check_defender_xdr: Probe Defender XDR Advanced Hunting tables.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="validate_soc_dashboard_sources",
            service_name="soc_dashboard",
            sources=[
                "Azure Monitor Logs Metadata",
                "Microsoft Defender XDR Advanced Hunting",
            ],
            params={
                "check_sentinel": check_sentinel,
                "check_defender_xdr": check_defender_xdr,
            },
            handler=lambda cid: ctx.dashboard_engine.validate_sources(
                check_sentinel=check_sentinel,
                check_defender_xdr=check_defender_xdr,
                correlation_id=cid,
            ),
        )

    @mcp.tool()
    async def get_soc_executive_metrics(
        timespan: str = "P7D",
        severity: list[str] | None = None,
        sections: list[DashboardSectionId] | None = None,
        include_xdr: bool = True,
        limit: int = 25,
    ) -> dict[str, Any]:
        """Collect live read-only SOC Executive Dashboard KPIs across 7 security domains.

        Domains: soc_overview, defender_xdr, endpoint_security, identity_security,
        vulnerability_management, threat_intelligence, mitre_attack.

        Args:
            timespan: ISO-8601 duration (e.g., 'PT24H', 'P7D', 'P30D').
            severity: Optional severity filter list (e.g., ['Critical', 'High']).
            sections: Optional list of section IDs to query; defaults to all 7 sections.
            include_xdr: Include Defender XDR Advanced Hunting queries alongside Sentinel KQL.
            limit: Maximum rows per table query (1-100).
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_soc_executive_metrics",
            service_name="soc_dashboard",
            sources=[
                "Microsoft Sentinel Log Analytics",
                "Microsoft Defender XDR Advanced Hunting",
            ],
            params={
                "timespan": timespan,
                "severity": severity,
                "sections": sections,
                "include_xdr": include_xdr,
                "limit": limit,
            },
            handler=lambda cid: ctx.dashboard_engine.collect_executive_metrics(
                timespan=timespan,
                severity=severity,
                sections=sections,
                include_xdr=include_xdr,
                limit=limit,
                correlation_id=cid,
            ),
        )

    @mcp.tool()
    async def generate_soc_executive_workbook(
        output_directory: str | None = None,
        location: str = "brazilsouth",
        validate_live_schema: bool = False,
        include_payloads: bool = True,
    ) -> dict[str, Any]:
        """Generate the standalone SOC Executive Dashboard Workbook (Notebook/1.0 + ARM).

        Does NOT modify the existing Threat Intelligence workbook or perform any Azure writes.

        Args:
            output_directory: Optional local directory path to export JSON artifacts.
            location: Azure region for the ARM template parameter default.
            validate_live_schema: Also run live table/column validation against the workspace.
            include_payloads: Include full Notebook/1.0 and ARM template JSON in the response.
        """
        target_dir = Path(output_directory) if output_directory else None
        return await execute_soc_tool(
            ctx,
            tool_name="generate_soc_executive_workbook",
            service_name="soc_dashboard",
            sources=["SOC Dashboard Workbook Builder"],
            params={
                "output_directory": output_directory,
                "location": location,
                "validate_live_schema": validate_live_schema,
                "include_payloads": include_payloads,
            },
            handler=lambda cid: ctx.dashboard_engine.generate_workbook_artifacts(
                output_dir=target_dir,
                location=location,
                include_payloads=include_payloads,
                validate_live_schema=validate_live_schema,
                correlation_id=cid,
            ),
        )

    @mcp.tool()
    async def check_workbook_publish_readiness() -> dict[str, Any]:
        """Check read-only Azure ARM / Defender Workbook publishing prerequisites and RBAC."""
        return await execute_soc_tool(
            ctx,
            tool_name="check_workbook_publish_readiness",
            service_name="azure_management",
            sources=["Azure Resource Manager (Workspace & Microsoft.Insights/workbooks)"],
            params={},
            handler=lambda cid: ctx.dashboard_engine.check_publish_readiness(
                correlation_id=cid
            ),
        )
