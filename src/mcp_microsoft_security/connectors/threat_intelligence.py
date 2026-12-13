"""Microsoft Threat Intelligence connector combining Graph TI and Defender Indicators."""

from __future__ import annotations

from typing import Any

from mcp_microsoft_security.config import Settings
from mcp_microsoft_security.connectors.defender_endpoint import DefenderEndpointConnector
from mcp_microsoft_security.connectors.graph import GraphSecurityConnector
from mcp_microsoft_security.exceptions import MCPSecurityError, NotFoundError
from mcp_microsoft_security.security.validation import (
    escape_odata_string,
    validate_domain,
    validate_file_hash,
    validate_identifier,
    validate_ip_address,
    validate_limit,
)

_ALLOWED_INDICATOR_TYPES = {
    "FileSha1",
    "FileSha256",
    "FileMd5",
    "IpAddress",
    "DomainName",
    "Url",
    "CertificateThumbprint",
}


class ThreatIntelligenceConnector:
    """Queries official Microsoft Graph Threat Intelligence and Defender for Endpoint TI."""

    def __init__(
        self,
        graph: GraphSecurityConnector,
        defender_endpoint: DefenderEndpointConnector,
        settings: Settings,
    ) -> None:
        self._graph = graph
        self._defender = defender_endpoint
        self._settings = settings

    async def get_indicators(
        self,
        *,
        indicator_type: str | None = None,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """List custom Defender TI indicators and Microsoft Graph TI intelligence articles."""
        cap = validate_limit(limit, default=50, maximum=self._settings.max_results)
        filter_expr: str | None = None
        if indicator_type:
            cleaned_type = indicator_type.strip()
            if cleaned_type in _ALLOWED_INDICATOR_TYPES:
                filter_expr = f"indicatorType eq '{escape_odata_string(cleaned_type)}'"

        results: dict[str, Any] = {
            "defender_indicators": [],
            "graph_threat_articles": [],
            "source_errors": [],
            "limitations": [
                "Microsoft Graph /security/threatIntelligence requires an active Microsoft "
                "Defender XDR or Sentinel license and ThreatIntelligence.Read.All permission.",
                "Defender /api/indicators returns tenant-configured custom threat indicators "
                "(requires Ti.Read.All).",
            ],
        }

        try:
            mde_res = await self._defender.list_indicators(
                filter_expr=filter_expr,
                limit=cap,
                correlation_id=correlation_id,
            )
            results["defender_indicators"] = mde_res["indicators"]
        except MCPSecurityError as exc:
            results["source_errors"].append({"source": "defender_indicators", **exc.to_safe_dict()})

        try:
            articles, _ = await self._graph.paginate(
                "/security/threatIntelligence/articles",
                params={"$top": min(cap, 25)},
                max_results=min(cap, 25),
                tool_name="get_threat_indicators",
                correlation_id=correlation_id,
            )
            results["graph_threat_articles"] = articles
        except MCPSecurityError as exc:
            results["source_errors"].append({"source": "graph_ti_articles", **exc.to_safe_dict()})

        results["total_defender_indicators"] = len(results["defender_indicators"])
        results["total_graph_articles"] = len(results["graph_threat_articles"])
        return results

    async def get_indicator_details(
        self,
        indicator_id: str,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Retrieve details for a specific Defender indicator or Graph TI article/indicator."""
        safe_id = validate_identifier(indicator_id, field_name="indicator_id")
        errors: list[dict[str, Any]] = []

        try:
            mde_item = await self._defender.get_indicator(safe_id, correlation_id=correlation_id)
            return {"source": "defender_indicators", "indicator": mde_item}
        except NotFoundError:
            pass
        except MCPSecurityError as exc:
            errors.append({"source": "defender_indicators", **exc.to_safe_dict()})

        try:
            graph_item = await self._graph.get(
                f"/security/threatIntelligence/articleIndicators/{safe_id}",
                tool_name="get_indicator_details",
                correlation_id=correlation_id,
            )
            return {"source": "graph_article_indicators", "indicator": graph_item}
        except NotFoundError:
            pass
        except MCPSecurityError as exc:
            errors.append({"source": "graph_article_indicators", **exc.to_safe_dict()})

        if errors:
            return {
                "indicator_id": safe_id,
                "found": False,
                "source_errors": errors,
            }
        raise NotFoundError(
            f"Threat indicator '{safe_id}' not found in Defender TI or Graph TI.",
            service="threat_intelligence",
            correlation_id=correlation_id,
        )

    async def search_ip_reputation(
        self,
        ip_address: str,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Look up IP reputation, host intelligence, passive DNS, and tenant IOCs."""
        normalized_ip = validate_ip_address(ip_address)
        result: dict[str, Any] = {
            "ip_address": normalized_ip,
            "graph_host": None,
            "graph_reputation": None,
            "passive_dns_reverse": [],
            "defender_custom_indicators": [],
            "source_errors": [],
            "limitations": [
                "Reputation verdicts come exclusively from Microsoft Graph Threat Intelligence "
                "and tenant Defender indicators; no third-party or fabricated scoring is added."
            ],
        }

        try:
            result["graph_host"] = await self._graph.get(
                f"/security/threatIntelligence/hosts/{normalized_ip}",
                tool_name="search_ip_reputation",
                correlation_id=correlation_id,
            )
        except NotFoundError:
            pass
        except MCPSecurityError as exc:
            result["source_errors"].append({"source": "graph_host", **exc.to_safe_dict()})

        try:
            result["graph_reputation"] = await self._graph.get(
                f"/security/threatIntelligence/hosts/{normalized_ip}/reputation",
                tool_name="search_ip_reputation",
                correlation_id=correlation_id,
            )
        except NotFoundError:
            pass
        except MCPSecurityError as exc:
            result["source_errors"].append({"source": "graph_reputation", **exc.to_safe_dict()})

        try:
            pdns, _ = await self._graph.paginate(
                f"/security/threatIntelligence/hosts/{normalized_ip}/passiveDnsReverse",
                params={"$top": 25},
                max_results=25,
                tool_name="search_ip_reputation",
                correlation_id=correlation_id,
            )
            result["passive_dns_reverse"] = pdns
        except NotFoundError:
            pass
        except MCPSecurityError as exc:
            result["source_errors"].append(
                {"source": "graph_passive_dns_reverse", **exc.to_safe_dict()}
            )

        try:
            mde_ind = await self._defender.list_indicators(
                filter_expr=f"indicatorValue eq '{escape_odata_string(normalized_ip)}'",
                limit=25,
                correlation_id=correlation_id,
            )
            result["defender_custom_indicators"] = mde_ind["indicators"]
        except MCPSecurityError as exc:
            result["source_errors"].append({"source": "defender_indicators", **exc.to_safe_dict()})

        return result

    async def search_file_hash(
        self,
        file_hash: str,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Search tenant Defender IOCs and Graph alerts/TI for a file hash (MD5/SHA1/SHA256)."""
        normalized_hash, algorithm = validate_file_hash(file_hash)
        result: dict[str, Any] = {
            "file_hash": normalized_hash,
            "hash_algorithm": algorithm,
            "defender_custom_indicators": [],
            "graph_related_alerts": [],
            "source_errors": [],
            "limitations": [
                "Microsoft Graph /security/threatIntelligence does not expose a direct standalone "
                "public hash-reputation lookup endpoint comparable to VirusTotal; this tool checks "
                "Defender custom indicators (/api/indicators) and Defender XDR alert evidence."
            ],
        }

        try:
            mde_ind = await self._defender.list_indicators(
                filter_expr=f"indicatorValue eq '{escape_odata_string(normalized_hash)}'",
                limit=25,
                correlation_id=correlation_id,
            )
            result["defender_custom_indicators"] = mde_ind["indicators"]
        except MCPSecurityError as exc:
            result["source_errors"].append({"source": "defender_indicators", **exc.to_safe_dict()})

        try:
            alerts, _ = await self._graph.paginate(
                "/security/alerts_v2",
                params={"$top": 50, "$orderby": "createdDateTime desc"},
                max_results=50,
                tool_name="search_file_hash",
                correlation_id=correlation_id,
            )
            matching_alerts = [
                a for a in alerts if normalized_hash in repr(a.get("evidence", [])).lower()
            ]
            result["graph_related_alerts"] = matching_alerts
        except MCPSecurityError as exc:
            result["source_errors"].append({"source": "graph_alerts_v2", **exc.to_safe_dict()})

        return result

    async def search_domain_indicator(
        self,
        domain: str,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Search Graph TI host, reputation, passive DNS, and Defender IOCs for a domain."""
        normalized_domain = validate_domain(domain)
        result: dict[str, Any] = {
            "domain": normalized_domain,
            "graph_host": None,
            "graph_reputation": None,
            "passive_dns": [],
            "defender_custom_indicators": [],
            "source_errors": [],
            "limitations": [
                "Domain reputation and passive DNS depend on Microsoft Defender XDR / Sentinel "
                "licensing and ThreatIntelligence.Read.All permission."
            ],
        }

        try:
            result["graph_host"] = await self._graph.get(
                f"/security/threatIntelligence/hosts/{normalized_domain}",
                tool_name="search_domain_indicator",
                correlation_id=correlation_id,
            )
        except NotFoundError:
            pass
        except MCPSecurityError as exc:
            result["source_errors"].append({"source": "graph_host", **exc.to_safe_dict()})

        try:
            result["graph_reputation"] = await self._graph.get(
                f"/security/threatIntelligence/hosts/{normalized_domain}/reputation",
                tool_name="search_domain_indicator",
                correlation_id=correlation_id,
            )
        except NotFoundError:
            pass
        except MCPSecurityError as exc:
            result["source_errors"].append({"source": "graph_reputation", **exc.to_safe_dict()})

        try:
            pdns, _ = await self._graph.paginate(
                f"/security/threatIntelligence/hosts/{normalized_domain}/passiveDns",
                params={"$top": 25},
                max_results=25,
                tool_name="search_domain_indicator",
                correlation_id=correlation_id,
            )
            result["passive_dns"] = pdns
        except NotFoundError:
            pass
        except MCPSecurityError as exc:
            result["source_errors"].append({"source": "graph_passive_dns", **exc.to_safe_dict()})

        try:
            mde_ind = await self._defender.list_indicators(
                filter_expr=f"indicatorValue eq '{escape_odata_string(normalized_domain)}'",
                limit=25,
                correlation_id=correlation_id,
            )
            result["defender_custom_indicators"] = mde_ind["indicators"]
        except MCPSecurityError as exc:
            result["source_errors"].append({"source": "defender_indicators", **exc.to_safe_dict()})

        return result
