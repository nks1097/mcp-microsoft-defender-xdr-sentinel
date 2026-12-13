"""Least-privilege Microsoft permission catalog and read-only policy enforcement."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

from mcp_microsoft_security.exceptions import ReadOnlyViolationError

if TYPE_CHECKING:
    from mcp_microsoft_security.config import Settings


class MicrosoftService(StrEnum):
    """Distinct Microsoft API audiences with isolated OAuth2 token caches."""

    GRAPH = "microsoft_graph"
    DEFENDER_ENDPOINT = "defender_for_endpoint"
    LOG_ANALYTICS = "azure_log_analytics"
    AZURE_MANAGEMENT = "azure_management"


@dataclass(frozen=True, slots=True)
class ToolPermissionSpec:
    """Documents the exact least-privilege permissions required by an MCP tool."""

    tool_name: str
    services: tuple[MicrosoftService, ...]
    graph_app_permissions: tuple[str, ...] = ()
    defender_app_permissions: tuple[str, ...] = ()
    azure_rbac_roles: tuple[str, ...] = ()
    delegated_notes: str = (
        "Application permissions (Client Credentials) recommended for SOC daemon."
    )


TOOL_PERMISSIONS: dict[str, ToolPermissionSpec] = {
    # Defender XDR (Microsoft Graph Security)
    "get_alerts": ToolPermissionSpec(
        tool_name="get_alerts",
        services=(MicrosoftService.GRAPH,),
        graph_app_permissions=("SecurityAlert.Read.All",),
    ),
    "get_alert_details": ToolPermissionSpec(
        tool_name="get_alert_details",
        services=(MicrosoftService.GRAPH,),
        graph_app_permissions=("SecurityAlert.Read.All",),
    ),
    "get_incidents": ToolPermissionSpec(
        tool_name="get_incidents",
        services=(MicrosoftService.GRAPH,),
        graph_app_permissions=("SecurityIncident.Read.All",),
    ),
    "get_incident_details": ToolPermissionSpec(
        tool_name="get_incident_details",
        services=(MicrosoftService.GRAPH,),
        graph_app_permissions=("SecurityIncident.Read.All",),
    ),
    "get_incident_alerts": ToolPermissionSpec(
        tool_name="get_incident_alerts",
        services=(MicrosoftService.GRAPH,),
        graph_app_permissions=("SecurityAlert.Read.All", "SecurityIncident.Read.All"),
    ),
    "get_incident_entities": ToolPermissionSpec(
        tool_name="get_incident_entities",
        services=(MicrosoftService.GRAPH,),
        graph_app_permissions=("SecurityAlert.Read.All", "SecurityIncident.Read.All"),
    ),
    "run_advanced_hunting": ToolPermissionSpec(
        tool_name="run_advanced_hunting",
        services=(MicrosoftService.GRAPH,),
        graph_app_permissions=("ThreatHunting.Read.All",),
    ),
    # Defender for Endpoint
    "get_machines": ToolPermissionSpec(
        tool_name="get_machines",
        services=(MicrosoftService.DEFENDER_ENDPOINT,),
        defender_app_permissions=("Machine.Read.All",),
    ),
    "get_machine_details": ToolPermissionSpec(
        tool_name="get_machine_details",
        services=(MicrosoftService.DEFENDER_ENDPOINT,),
        defender_app_permissions=("Machine.Read.All",),
    ),
    "get_machine_alerts": ToolPermissionSpec(
        tool_name="get_machine_alerts",
        services=(MicrosoftService.DEFENDER_ENDPOINT,),
        defender_app_permissions=("Alert.Read.All", "Machine.Read.All"),
    ),
    "get_vulnerabilities": ToolPermissionSpec(
        tool_name="get_vulnerabilities",
        services=(MicrosoftService.DEFENDER_ENDPOINT,),
        defender_app_permissions=("Vulnerability.Read.All",),
    ),
    "get_security_recommendations": ToolPermissionSpec(
        tool_name="get_security_recommendations",
        services=(MicrosoftService.DEFENDER_ENDPOINT,),
        defender_app_permissions=("SecurityRecommendation.Read.All",),
    ),
    "get_machine_exposure": ToolPermissionSpec(
        tool_name="get_machine_exposure",
        services=(MicrosoftService.DEFENDER_ENDPOINT,),
        defender_app_permissions=(
            "Score.Read.All",
            "Machine.Read.All",
            "Vulnerability.Read.All",
            "SecurityRecommendation.Read.All",
        ),
    ),
    # Microsoft Sentinel & Log Analytics
    "get_sentinel_incidents": ToolPermissionSpec(
        tool_name="get_sentinel_incidents",
        services=(MicrosoftService.AZURE_MANAGEMENT, MicrosoftService.LOG_ANALYTICS),
        azure_rbac_roles=("Microsoft Sentinel Reader", "Log Analytics Reader"),
    ),
    "get_sentinel_incident_details": ToolPermissionSpec(
        tool_name="get_sentinel_incident_details",
        services=(MicrosoftService.AZURE_MANAGEMENT, MicrosoftService.LOG_ANALYTICS),
        azure_rbac_roles=("Microsoft Sentinel Reader", "Log Analytics Reader"),
    ),
    "run_sentinel_query": ToolPermissionSpec(
        tool_name="run_sentinel_query",
        services=(MicrosoftService.LOG_ANALYTICS,),
        azure_rbac_roles=("Log Analytics Reader",),
    ),
    "get_sentinel_tables": ToolPermissionSpec(
        tool_name="get_sentinel_tables",
        services=(MicrosoftService.LOG_ANALYTICS,),
        azure_rbac_roles=("Log Analytics Reader",),
    ),
    "get_sentinel_analytics_rules": ToolPermissionSpec(
        tool_name="get_sentinel_analytics_rules",
        services=(MicrosoftService.AZURE_MANAGEMENT,),
        azure_rbac_roles=("Microsoft Sentinel Reader",),
    ),
    "get_sentinel_entities": ToolPermissionSpec(
        tool_name="get_sentinel_entities",
        services=(MicrosoftService.AZURE_MANAGEMENT,),
        azure_rbac_roles=("Microsoft Sentinel Reader",),
    ),
    # Threat Intelligence
    "get_threat_indicators": ToolPermissionSpec(
        tool_name="get_threat_indicators",
        services=(MicrosoftService.GRAPH, MicrosoftService.DEFENDER_ENDPOINT),
        graph_app_permissions=("ThreatIntelligence.Read.All",),
        defender_app_permissions=("Ti.Read.All",),
    ),
    "get_indicator_details": ToolPermissionSpec(
        tool_name="get_indicator_details",
        services=(MicrosoftService.GRAPH, MicrosoftService.DEFENDER_ENDPOINT),
        graph_app_permissions=("ThreatIntelligence.Read.All",),
        defender_app_permissions=("Ti.Read.All",),
    ),
    "search_ip_reputation": ToolPermissionSpec(
        tool_name="search_ip_reputation",
        services=(MicrosoftService.GRAPH, MicrosoftService.DEFENDER_ENDPOINT),
        graph_app_permissions=("ThreatIntelligence.Read.All",),
        defender_app_permissions=("Ti.Read.All",),
    ),
    "search_file_hash": ToolPermissionSpec(
        tool_name="search_file_hash",
        services=(MicrosoftService.GRAPH, MicrosoftService.DEFENDER_ENDPOINT),
        graph_app_permissions=("ThreatIntelligence.Read.All", "SecurityAlert.Read.All"),
        defender_app_permissions=("Ti.Read.All",),
    ),
    "search_domain_indicator": ToolPermissionSpec(
        tool_name="search_domain_indicator",
        services=(MicrosoftService.GRAPH, MicrosoftService.DEFENDER_ENDPOINT),
        graph_app_permissions=("ThreatIntelligence.Read.All",),
        defender_app_permissions=("Ti.Read.All",),
    ),
    # Correlation & Investigation
    "correlate_incidents": ToolPermissionSpec(
        tool_name="correlate_incidents",
        services=(
            MicrosoftService.GRAPH,
            MicrosoftService.AZURE_MANAGEMENT,
            MicrosoftService.LOG_ANALYTICS,
        ),
        graph_app_permissions=("SecurityIncident.Read.All", "SecurityAlert.Read.All"),
        azure_rbac_roles=("Microsoft Sentinel Reader", "Log Analytics Reader"),
    ),
    "correlate_indicators": ToolPermissionSpec(
        tool_name="correlate_indicators",
        services=(
            MicrosoftService.GRAPH,
            MicrosoftService.DEFENDER_ENDPOINT,
            MicrosoftService.LOG_ANALYTICS,
        ),
        graph_app_permissions=(
            "ThreatIntelligence.Read.All",
            "SecurityAlert.Read.All",
            "SecurityIncident.Read.All",
        ),
        defender_app_permissions=("Ti.Read.All", "Alert.Read.All", "Machine.Read.All"),
        azure_rbac_roles=("Log Analytics Reader",),
    ),
    "investigate_ip": ToolPermissionSpec(
        tool_name="investigate_ip",
        services=(
            MicrosoftService.GRAPH,
            MicrosoftService.DEFENDER_ENDPOINT,
            MicrosoftService.LOG_ANALYTICS,
        ),
        graph_app_permissions=(
            "ThreatIntelligence.Read.All",
            "SecurityAlert.Read.All",
            "ThreatHunting.Read.All",
        ),
        defender_app_permissions=("Ti.Read.All", "Machine.Read.All"),
        azure_rbac_roles=("Log Analytics Reader",),
    ),
    "investigate_hash": ToolPermissionSpec(
        tool_name="investigate_hash",
        services=(
            MicrosoftService.GRAPH,
            MicrosoftService.DEFENDER_ENDPOINT,
            MicrosoftService.LOG_ANALYTICS,
        ),
        graph_app_permissions=(
            "ThreatIntelligence.Read.All",
            "SecurityAlert.Read.All",
            "ThreatHunting.Read.All",
        ),
        defender_app_permissions=("Ti.Read.All", "Alert.Read.All"),
        azure_rbac_roles=("Log Analytics Reader",),
    ),
    "investigate_domain": ToolPermissionSpec(
        tool_name="investigate_domain",
        services=(
            MicrosoftService.GRAPH,
            MicrosoftService.DEFENDER_ENDPOINT,
            MicrosoftService.LOG_ANALYTICS,
        ),
        graph_app_permissions=(
            "ThreatIntelligence.Read.All",
            "SecurityAlert.Read.All",
            "ThreatHunting.Read.All",
        ),
        defender_app_permissions=("Ti.Read.All",),
        azure_rbac_roles=("Log Analytics Reader",),
    ),
    "investigate_machine": ToolPermissionSpec(
        tool_name="investigate_machine",
        services=(
            MicrosoftService.DEFENDER_ENDPOINT,
            MicrosoftService.GRAPH,
            MicrosoftService.LOG_ANALYTICS,
        ),
        graph_app_permissions=("SecurityAlert.Read.All", "ThreatHunting.Read.All"),
        defender_app_permissions=(
            "Machine.Read.All",
            "Alert.Read.All",
            "Vulnerability.Read.All",
            "SecurityRecommendation.Read.All",
            "Score.Read.All",
        ),
        azure_rbac_roles=("Log Analytics Reader",),
    ),
    "build_incident_timeline": ToolPermissionSpec(
        tool_name="build_incident_timeline",
        services=(
            MicrosoftService.GRAPH,
            MicrosoftService.AZURE_MANAGEMENT,
            MicrosoftService.LOG_ANALYTICS,
        ),
        graph_app_permissions=("SecurityIncident.Read.All", "SecurityAlert.Read.All"),
        azure_rbac_roles=("Microsoft Sentinel Reader", "Log Analytics Reader"),
    ),
    "generate_investigation_summary": ToolPermissionSpec(
        tool_name="generate_investigation_summary",
        services=(
            MicrosoftService.GRAPH,
            MicrosoftService.DEFENDER_ENDPOINT,
            MicrosoftService.AZURE_MANAGEMENT,
            MicrosoftService.LOG_ANALYTICS,
        ),
        graph_app_permissions=(
            "SecurityIncident.Read.All",
            "SecurityAlert.Read.All",
            "ThreatIntelligence.Read.All",
        ),
        defender_app_permissions=("Machine.Read.All", "Ti.Read.All"),
        azure_rbac_roles=("Microsoft Sentinel Reader", "Log Analytics Reader"),
    ),
    # SOC Executive Dashboard Engine (Read-Only)
    "validate_soc_dashboard_sources": ToolPermissionSpec(
        tool_name="validate_soc_dashboard_sources",
        services=(MicrosoftService.LOG_ANALYTICS, MicrosoftService.GRAPH),
        graph_app_permissions=("ThreatHunting.Read.All",),
        azure_rbac_roles=("Log Analytics Reader",),
    ),
    "get_soc_executive_metrics": ToolPermissionSpec(
        tool_name="get_soc_executive_metrics",
        services=(MicrosoftService.LOG_ANALYTICS, MicrosoftService.GRAPH),
        graph_app_permissions=("ThreatHunting.Read.All",),
        azure_rbac_roles=("Log Analytics Reader",),
    ),
    "generate_soc_executive_workbook": ToolPermissionSpec(
        tool_name="generate_soc_executive_workbook",
        services=(MicrosoftService.LOG_ANALYTICS, MicrosoftService.GRAPH),
        graph_app_permissions=("ThreatHunting.Read.All",),
        azure_rbac_roles=("Log Analytics Reader",),
    ),
    "check_workbook_publish_readiness": ToolPermissionSpec(
        tool_name="check_workbook_publish_readiness",
        services=(MicrosoftService.AZURE_MANAGEMENT,),
        azure_rbac_roles=("Microsoft Sentinel Reader", "Workbook Reader"),
    ),
}


def enforce_read_only(settings: Settings, *, is_mutation: bool = False) -> None:
    """Enforce read-only mode across the server."""
    if not settings.enable_read_only or is_mutation:
        raise ReadOnlyViolationError(
            "Operation blocked: MCP-Microsoft-Security operates strictly in READ-ONLY mode.",
            remediation=(
                "Keep ENABLE_READ_ONLY=true and use native Microsoft portals or an approved "
                "remediation workflow with explicit human confirmation for write actions."
            ),
        )


def get_permission_remediation(
    service: MicrosoftService,
    tool_name: str | None = None,
) -> str:
    """Build an actionable least-privilege remediation hint when HTTP 403 occurs."""
    spec = TOOL_PERMISSIONS.get(tool_name or "")
    parts: list[str] = []

    if spec:
        if spec.graph_app_permissions:
            parts.append(
                "Microsoft Graph Application Permissions: "
                + ", ".join(spec.graph_app_permissions)
                + " (with Admin Consent)"
            )
        if spec.defender_app_permissions:
            parts.append(
                "Microsoft Defender for Endpoint (WindowsDefenderATP) Application Permissions: "
                + ", ".join(spec.defender_app_permissions)
                + " (with Admin Consent)"
            )
        if spec.azure_rbac_roles:
            parts.append(
                "Azure RBAC Roles on Sentinel/Workspace scope: " + ", ".join(spec.azure_rbac_roles)
            )

    if not parts:
        fallback_by_service = {
            MicrosoftService.GRAPH: (
                "Verify Microsoft Graph Application Permissions (e.g., SecurityAlert.Read.All, "
                "SecurityIncident.Read.All, ThreatHunting.Read.All, ThreatIntelligence.Read.All) "
                "and confirm Admin Consent is granted."
            ),
            MicrosoftService.DEFENDER_ENDPOINT: (
                "Verify WindowsDefenderATP / Microsoft Defender for Endpoint Application "
                "Permissions (e.g., Machine.Read.All, Alert.Read.All, Vulnerability.Read.All, "
                "SecurityRecommendation.Read.All, Score.Read.All, Ti.Read.All) and Admin Consent."
            ),
            MicrosoftService.LOG_ANALYTICS: (
                "Assign Azure RBAC role 'Log Analytics Reader' to the Service Principal on the "
                "Log Analytics Workspace scope."
            ),
            MicrosoftService.AZURE_MANAGEMENT: (
                "Assign Azure RBAC role 'Microsoft Sentinel Reader' (and 'Log Analytics Reader') "
                "to the Service Principal on the Sentinel Workspace or Resource Group scope."
            ),
        }
        return fallback_by_service[service]

    return "Verify required permissions and admin consent: " + " | ".join(parts)
