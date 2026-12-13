"""Microsoft Sentinel REST API (ARM) + Log Analytics KQL connector."""

from __future__ import annotations

from typing import Any, ClassVar
from urllib.parse import urlencode

from mcp_microsoft_security.config import Settings
from mcp_microsoft_security.connectors.log_analytics import LogAnalyticsConnector
from mcp_microsoft_security.exceptions import ConfigurationError, NotFoundError, ValidationError
from mcp_microsoft_security.security.permissions import MicrosoftService
from mcp_microsoft_security.security.validation import (
    escape_odata_string,
    validate_identifier,
    validate_iso_datetime,
    validate_limit,
)
from mcp_microsoft_security.utils.http_client import SecureHttpClient
from mcp_microsoft_security.utils.pagination import paginate_odata

_ALLOWED_SENTINEL_SEVERITIES = {"Informational", "Low", "Medium", "High"}
_ALLOWED_SENTINEL_STATUSES = {"New", "Active", "Closed"}


class SentinelConnector:
    """Connector for Microsoft Sentinel ARM REST API and Log Analytics KQL queries."""

    ARM_BASE_URL = "https://management.azure.com"
    ALLOWED_HOSTS: ClassVar[set[str]] = {"management.azure.com"}

    def __init__(
        self,
        http_client: SecureHttpClient,
        log_analytics: LogAnalyticsConnector,
        settings: Settings,
    ) -> None:
        self._http = http_client
        self._log_analytics = log_analytics
        self._settings = settings

    @property
    def arm_configured(self) -> bool:
        return self._settings.is_sentinel_arm_configured

    def _build_arm_base_path(self) -> str:
        if not self._settings.is_sentinel_arm_configured:
            raise ConfigurationError(
                "Microsoft Sentinel ARM coordinates are incomplete. AZURE_SUBSCRIPTION_ID, "
                "AZURE_RESOURCE_GROUP, and SENTINEL_WORKSPACE_NAME are required.",
                service=MicrosoftService.AZURE_MANAGEMENT.value,
                remediation=(
                    "Set AZURE_SUBSCRIPTION_ID, AZURE_RESOURCE_GROUP, and SENTINEL_WORKSPACE_NAME "
                    "in .env, and assign 'Microsoft Sentinel Reader' RBAC role."
                ),
            )
        return (
            f"{self.ARM_BASE_URL}/subscriptions/{self._settings.azure_subscription_id}"
            f"/resourceGroups/{self._settings.azure_resource_group}"
            f"/providers/Microsoft.OperationalInsights/workspaces/{self._settings.sentinel_workspace_name}"
            f"/providers/Microsoft.SecurityInsights"
        )

    def _build_arm_url(self, resource_path: str, params: dict[str, Any] | None = None) -> str:
        base = self._build_arm_base_path()
        clean = resource_path if resource_path.startswith("/") else f"/{resource_path}"
        query: dict[str, Any] = {"api-version": self._settings.sentinel_api_version}
        if params:
            for key, val in params.items():
                if val is not None:
                    query[key] = val
        return f"{base}{clean}?{urlencode(query)}"

    async def list_incidents(
        self,
        *,
        severity: str | None = None,
        status: str | None = None,
        start_date: str | None = None,
        end_date: str | None = None,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """List Sentinel incidents via ARM REST API, or SecurityIncident KQL if ARM RG is unset."""
        cap = validate_limit(limit, default=50, maximum=self._settings.max_results)
        norm_sev = _normalize_sentinel_severity(severity)
        norm_status = _normalize_sentinel_status(status)
        iso_start = (
            validate_iso_datetime(start_date, field_name="start_date") if start_date else None
        )
        iso_end = validate_iso_datetime(end_date, field_name="end_date") if end_date else None

        if self.arm_configured:
            clauses: list[str] = []
            if norm_sev:
                clauses.append(f"properties/severity eq '{norm_sev}'")
            if norm_status:
                clauses.append(f"properties/status eq '{norm_status}'")
            if iso_start:
                clauses.append(f"properties/createdTimeUtc ge {iso_start}")
            if iso_end:
                clauses.append(f"properties/createdTimeUtc le {iso_end}")

            params: dict[str, Any] = {
                "$top": min(cap, 100),
                "$orderby": "properties/createdTimeUtc desc",
            }
            if clauses:
                params["$filter"] = " and ".join(clauses)

            initial_url = self._build_arm_url("/incidents", params)

            async def _fetch(next_url: str) -> dict[str, Any]:
                return await self._http.request_json(
                    "GET",
                    next_url,
                    service=MicrosoftService.AZURE_MANAGEMENT,
                    tool_name="get_sentinel_incidents",
                    correlation_id=correlation_id,
                )

            items, truncated = await paginate_odata(
                _fetch,
                initial_url,
                allowed_hosts=self.ALLOWED_HOSTS,
                max_results=cap,
            )
            return {
                "source_plane": "azure_resource_manager",
                "incidents": items,
                "count": len(items),
                "truncated": truncated,
                "endpoint": "GET .../providers/Microsoft.SecurityInsights/incidents",
            }

        # Fallback to Log Analytics SecurityIncident table when ARM coordinates are incomplete
        kql_filters: list[str] = []
        if norm_sev:
            kql_filters.append(f"| where Severity == '{norm_sev}'")
        if norm_status:
            kql_filters.append(f"| where Status == '{norm_status}'")
        if iso_start:
            kql_filters.append(f"| where CreatedTime >= datetime('{iso_start}')")
        if iso_end:
            kql_filters.append(f"| where CreatedTime <= datetime('{iso_end}')")

        kql = (
            "SecurityIncident\n"
            "| summarize arg_max(TimeGenerated, *) by IncidentNumber\n"
            + ("\n".join(kql_filters) + "\n" if kql_filters else "")
            + f"| order by CreatedTime desc\n| take {cap}"
        )
        res = await self._log_analytics.run_query(
            kql,
            timespan="P30D",
            limit=cap,
            tool_name="get_sentinel_incidents",
            correlation_id=correlation_id,
        )
        rows = res["tables"][0]["rows"] if res["tables"] else []
        return {
            "source_plane": "log_analytics_kql",
            "incidents": rows,
            "count": len(rows),
            "truncated": res["truncated"],
            "note": (
                "Queried via SecurityIncident KQL table because AZURE_RESOURCE_GROUP or "
                "SENTINEL_WORKSPACE_NAME is not configured for ARM REST API."
            ),
        }

    async def get_incident(
        self,
        incident_id: str,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Get Sentinel incident details via ARM REST API or SecurityIncident KQL fallback."""
        safe_id = validate_identifier(incident_id, field_name="incident_id")
        if self.arm_configured:
            url = self._build_arm_url(f"/incidents/{safe_id}")
            data = await self._http.request_json(
                "GET",
                url,
                service=MicrosoftService.AZURE_MANAGEMENT,
                tool_name="get_sentinel_incident_details",
                correlation_id=correlation_id,
            )
            return {
                "source_plane": "azure_resource_manager",
                "incident": data,
            }

        escaped = escape_odata_string(safe_id)
        kql = (
            "SecurityIncident\n"
            f"| where IncidentName == '{escaped}' or tostring(IncidentNumber) == '{escaped}'\n"
            "| summarize arg_max(TimeGenerated, *) by IncidentNumber\n"
            "| take 1"
        )
        res = await self._log_analytics.run_query(
            kql,
            timespan="P90D",
            limit=1,
            tool_name="get_sentinel_incident_details",
            correlation_id=correlation_id,
        )
        rows = res["tables"][0]["rows"] if res["tables"] else []
        if not rows:
            raise NotFoundError(
                f"Sentinel incident '{safe_id}' not found in SecurityIncident table.",
                service=MicrosoftService.LOG_ANALYTICS.value,
                correlation_id=correlation_id,
            )
        return {
            "source_plane": "log_analytics_kql",
            "incident": rows[0],
        }

    async def get_incident_entities(
        self,
        incident_id: str,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """List entities for a Sentinel incident via POST .../incidents/{id}/entities."""
        safe_id = validate_identifier(incident_id, field_name="incident_id")
        url = self._build_arm_url(f"/incidents/{safe_id}/entities")
        payload = await self._http.request_json(
            "POST",
            url,
            service=MicrosoftService.AZURE_MANAGEMENT,
            tool_name="get_sentinel_entities",
            correlation_id=correlation_id,
        )
        entities = payload.get("entities", [])
        metadata = payload.get("metaData", [])
        return {
            "incident_id": safe_id,
            "entities": entities,
            "entity_count": len(entities) if isinstance(entities, list) else 0,
            "metadata": metadata,
            "endpoint": (
                "POST .../providers/Microsoft.SecurityInsights/incidents/{incidentId}/entities"
            ),
        }

    async def list_analytics_rules(
        self,
        *,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """List Sentinel analytics rules via ARM GET .../alertRules."""
        cap = validate_limit(limit, default=50, maximum=self._settings.max_results)
        initial_url = self._build_arm_url("/alertRules")

        async def _fetch(next_url: str) -> dict[str, Any]:
            return await self._http.request_json(
                "GET",
                next_url,
                service=MicrosoftService.AZURE_MANAGEMENT,
                tool_name="get_sentinel_analytics_rules",
                correlation_id=correlation_id,
            )

        items, truncated = await paginate_odata(
            _fetch,
            initial_url,
            allowed_hosts=self.ALLOWED_HOSTS,
            max_results=cap,
        )
        return {
            "rules": items,
            "count": len(items),
            "truncated": truncated,
            "endpoint": "GET .../providers/Microsoft.SecurityInsights/alertRules",
        }

    async def run_kql(
        self,
        query: str,
        *,
        timespan: str | None = "P1D",
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Run a read-only KQL query on the Sentinel Log Analytics workspace."""
        return await self._log_analytics.run_query(
            query,
            timespan=timespan,
            limit=limit,
            tool_name="run_sentinel_query",
            correlation_id=correlation_id,
        )

    async def get_tables(self, *, correlation_id: str | None = None) -> dict[str, Any]:
        """List available tables and schemas in the Sentinel Log Analytics workspace."""
        return await self._log_analytics.get_metadata(correlation_id=correlation_id)


def _normalize_sentinel_severity(severity: str | None) -> str | None:
    if not severity:
        return None
    norm = severity.strip().capitalize()
    if norm not in _ALLOWED_SENTINEL_SEVERITIES:
        raise ValidationError(
            f"Invalid Sentinel severity '{severity}'. Allowed: "
            + ", ".join(sorted(_ALLOWED_SENTINEL_SEVERITIES))
        )
    return norm


def _normalize_sentinel_status(status: str | None) -> str | None:
    if not status:
        return None
    norm = status.strip().capitalize()
    if norm not in _ALLOWED_SENTINEL_STATUSES:
        raise ValidationError(
            f"Invalid Sentinel status '{status}'. Allowed: "
            + ", ".join(sorted(_ALLOWED_SENTINEL_STATUSES))
        )
    return norm
