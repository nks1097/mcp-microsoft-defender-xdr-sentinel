"""MCP tools for Microsoft Threat Intelligence and custom Defender indicators."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from mcp.server.fastmcp import FastMCP

from mcp_microsoft_security.tools import execute_soc_tool

if TYPE_CHECKING:
    from mcp_microsoft_security.server import AppContext


def register(mcp: FastMCP, ctx: AppContext) -> None:
    """Register Threat Intelligence MCP tools."""

    @mcp.tool()
    async def get_threat_indicators(
        indicator_type: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """List Defender custom threat indicators and Microsoft Graph TI articles.

        Args:
            indicator_type: Optional filter (FileSha256, FileSha1, FileMd5, IpAddress, DomainName).
            limit: Maximum number of indicators per source.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_threat_indicators",
            service_name="threat_intelligence",
            sources=[
                "Microsoft Defender for Endpoint (/api/indicators)",
                "Microsoft Graph Threat Intelligence (/security/threatIntelligence/articles)",
            ],
            params={"indicator_type": indicator_type, "limit": limit},
            handler=lambda cid: ctx.threat_intelligence.get_indicators(
                indicator_type=indicator_type,
                limit=limit,
                correlation_id=cid,
            ),
        )

    @mcp.tool()
    async def get_indicator_details(indicator_id: str) -> dict[str, Any]:
        """Retrieve detailed metadata for a specific threat indicator ID.

        Args:
            indicator_id: Defender indicator ID or Graph TI articleIndicator ID.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="get_indicator_details",
            service_name="threat_intelligence",
            sources=[
                "Microsoft Defender for Endpoint (/api/indicators/{id})",
                "Microsoft Graph Threat Intelligence",
            ],
            params={"indicator_id": indicator_id},
            handler=lambda cid: ctx.threat_intelligence.get_indicator_details(
                indicator_id, correlation_id=cid
            ),
        )

    @mcp.tool()
    async def search_ip_reputation(ip_address: str) -> dict[str, Any]:
        """Query Microsoft Threat Intelligence reputation, passive DNS, and tenant IOCs for an IP.

        Args:
            ip_address: IPv4 or IPv6 address to look up.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="search_ip_reputation",
            service_name="threat_intelligence",
            sources=[
                "Microsoft Graph TI (/security/threatIntelligence/hosts/{ip})",
                "Microsoft Defender for Endpoint (/api/indicators)",
            ],
            params={"ip_address": ip_address},
            handler=lambda cid: ctx.threat_intelligence.search_ip_reputation(
                ip_address, correlation_id=cid
            ),
        )

    @mcp.tool()
    async def search_file_hash(file_hash: str) -> dict[str, Any]:
        """Search tenant Defender indicators and Defender XDR alerts for a file hash.

        Args:
            file_hash: MD5 (32 hex), SHA-1 (40 hex), or SHA-256 (64 hex) hash.
        """
        return await execute_soc_tool(
            ctx,
            tool_name="search_file_hash",
            service_name="threat_intelligence",
            sources=[
                "Microsoft Defender for Endpoint (/api/indicators)",
                "Microsoft Graph Security (/security/alerts_v2)",
            ],
            params={"file_hash": file_hash},
            handler=lambda cid: ctx.threat_intelligence.search_file_hash(
                file_hash, correlation_id=cid
            ),
        )

    @mcp.tool()
    async def search_domain_indicator(domain: str) -> dict[str, Any]:
        """Search Microsoft Graph TI reputation, passive DNS, and Defender IOCs for a domain.

        Args:
            domain: Fully qualified domain name (e.g., 'example.com').
        """
        return await execute_soc_tool(
            ctx,
            tool_name="search_domain_indicator",
            service_name="threat_intelligence",
            sources=[
                "Microsoft Graph TI (/security/threatIntelligence/hosts/{domain})",
                "Microsoft Defender for Endpoint (/api/indicators)",
            ],
            params={"domain": domain},
            handler=lambda cid: ctx.threat_intelligence.search_domain_indicator(
                domain, correlation_id=cid
            ),
        )
