"""Microsoft Defender for Endpoint (MDE) REST API connector."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlencode, urlparse

from mcp_microsoft_security.config import Settings
from mcp_microsoft_security.exceptions import ValidationError
from mcp_microsoft_security.security.permissions import MicrosoftService
from mcp_microsoft_security.security.validation import (
    escape_odata_string,
    validate_identifier,
    validate_limit,
)
from mcp_microsoft_security.utils.http_client import SecureHttpClient
from mcp_microsoft_security.utils.pagination import paginate_odata


class DefenderEndpointConnector:
    """Exclusive connector for Microsoft Defender for Endpoint REST APIs."""

    def __init__(self, http_client: SecureHttpClient, settings: Settings) -> None:
        self._http = http_client
        self._settings = settings
        base = settings.defender_api_audience.removesuffix("/.default").rstrip("/")
        self.base_url = base
        host = urlparse(base).hostname or "api.security.microsoft.com"
        self.allowed_hosts = {
            host,
            "api.security.microsoft.com",
            "api.securitycenter.microsoft.com",
        }

    def _build_url(self, path: str, params: dict[str, Any] | None = None) -> str:
        clean_path = path if path.startswith("/") else f"/{path}"
        url = f"{self.base_url}{clean_path}"
        if params:
            filtered = {k: v for k, v in params.items() if v is not None}
            if filtered:
                url = f"{url}?{urlencode(filtered)}"
        return url

    async def _get(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        tool_name: str | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        return await self._http.request_json(
            "GET",
            self._build_url(path, params),
            service=MicrosoftService.DEFENDER_ENDPOINT,
            tool_name=tool_name,
            correlation_id=correlation_id,
        )

    async def _paginate(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        max_results: int | None = None,
        tool_name: str | None = None,
        correlation_id: str | None = None,
    ) -> tuple[list[dict[str, Any]], bool]:
        cap = validate_limit(max_results, default=50, maximum=self._settings.max_results)
        initial_url = self._build_url(path, params)

        async def _fetch(next_url: str) -> dict[str, Any]:
            return await self._http.request_json(
                "GET",
                next_url,
                service=MicrosoftService.DEFENDER_ENDPOINT,
                tool_name=tool_name,
                correlation_id=correlation_id,
            )

        return await paginate_odata(
            _fetch,
            initial_url,
            allowed_hosts=self.allowed_hosts,
            max_results=cap,
        )

    async def list_machines(
        self,
        *,
        machine_id: str | None = None,
        health_status: str | None = None,
        risk_score: str | None = None,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """List endpoints via GET /api/machines or fetch a specific machine if machine_id is set."""
        if machine_id:
            machine = await self.get_machine(machine_id, correlation_id=correlation_id)
            return {
                "machines": [machine],
                "count": 1,
                "truncated": False,
                "endpoint": "GET /api/machines/{machine_id}",
            }

        clauses: list[str] = []
        if health_status:
            allowed_health = {
                "Active",
                "Inactive",
                "ImpairedCommunication",
                "NoSensorData",
                "NoSensorDataImpairedCommunication",
            }
            if health_status not in allowed_health:
                raise ValidationError(
                    f"Invalid health_status '{health_status}'. "
                    f"Allowed: {', '.join(sorted(allowed_health))}."
                )
            clauses.append(f"healthStatus eq '{escape_odata_string(health_status)}'")
        if risk_score:
            allowed_risk = {"None", "Low", "Medium", "High", "Informational"}
            if risk_score not in allowed_risk:
                raise ValidationError(
                    f"Invalid risk_score '{risk_score}'. "
                    f"Allowed: {', '.join(sorted(allowed_risk))}."
                )
            clauses.append(f"riskScore eq '{escape_odata_string(risk_score)}'")

        cap = validate_limit(limit, default=50, maximum=self._settings.max_results)
        params: dict[str, Any] = {"$top": cap}
        if clauses:
            params["$filter"] = " and ".join(clauses)

        items, truncated = await self._paginate(
            "/api/machines",
            params=params,
            max_results=cap,
            tool_name="get_machines",
            correlation_id=correlation_id,
        )
        return {
            "machines": items,
            "count": len(items),
            "truncated": truncated,
            "endpoint": "GET /api/machines",
        }

    async def get_machine(
        self,
        machine_id: str,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Get detailed endpoint inventory via GET /api/machines/{id}."""
        safe_id = validate_identifier(machine_id, field_name="machine_id")
        return await self._get(
            f"/api/machines/{safe_id}",
            tool_name="get_machine_details",
            correlation_id=correlation_id,
        )

    async def get_machine_alerts(
        self,
        machine_id: str,
        *,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Get alerts associated with a machine via GET /api/machines/{id}/alerts."""
        safe_id = validate_identifier(machine_id, field_name="machine_id")
        cap = validate_limit(limit, default=50, maximum=self._settings.max_results)
        items, truncated = await self._paginate(
            f"/api/machines/{safe_id}/alerts",
            params={"$top": cap},
            max_results=cap,
            tool_name="get_machine_alerts",
            correlation_id=correlation_id,
        )
        return {
            "machine_id": safe_id,
            "alerts": items,
            "count": len(items),
            "truncated": truncated,
            "endpoint": f"GET /api/machines/{safe_id}/alerts",
        }

    async def list_vulnerabilities(
        self,
        *,
        machine_id: str | None = None,
        severity: str | None = None,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """List detected TVM vulnerabilities per machine or organization-wide."""
        cap = validate_limit(limit, default=50, maximum=self._settings.max_results)
        params: dict[str, Any] = {"$top": cap}
        if severity:
            allowed_sev = {"Low", "Medium", "High", "Critical"}
            norm = severity.strip().capitalize()
            if norm not in allowed_sev:
                raise ValidationError(
                    f"Invalid severity '{severity}'. Allowed: {', '.join(sorted(allowed_sev))}."
                )
            params["$filter"] = f"severity eq '{norm}'"

        if machine_id:
            safe_id = validate_identifier(machine_id, field_name="machine_id")
            path = f"/api/machines/{safe_id}/vulnerabilities"
        else:
            path = "/api/vulnerabilities/machinesVulnerabilities"

        items, truncated = await self._paginate(
            path,
            params=params,
            max_results=cap,
            tool_name="get_vulnerabilities",
            correlation_id=correlation_id,
        )
        return {
            "machine_id": machine_id,
            "vulnerabilities": items,
            "count": len(items),
            "truncated": truncated,
            "endpoint": f"GET {path}",
        }

    async def list_recommendations(
        self,
        *,
        machine_id: str | None = None,
        severity: str | None = None,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """List TVM security recommendations for a machine or organization."""
        cap = validate_limit(limit, default=50, maximum=self._settings.max_results)
        params: dict[str, Any] = {"$top": cap}
        if severity:
            allowed_sev = {"Low", "Medium", "High", "Critical"}
            norm = severity.strip().capitalize()
            if norm not in allowed_sev:
                raise ValidationError(
                    f"Invalid severity '{severity}'. Allowed: {', '.join(sorted(allowed_sev))}."
                )
            params["$filter"] = f"severity eq '{norm}'"

        if machine_id:
            safe_id = validate_identifier(machine_id, field_name="machine_id")
            path = f"/api/machines/{safe_id}/recommendations"
        else:
            path = "/api/recommendations"

        items, truncated = await self._paginate(
            path,
            params=params,
            max_results=cap,
            tool_name="get_security_recommendations",
            correlation_id=correlation_id,
        )
        return {
            "machine_id": machine_id,
            "recommendations": items,
            "count": len(items),
            "truncated": truncated,
            "endpoint": f"GET {path}",
        }

    async def get_machine_exposure(
        self,
        *,
        machine_id: str | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Get device exposureLevel/riskScore and organization exposureScore by machine groups."""
        org_exposure = await self._get(
            "/api/exposureScore/ByMachineGroups",
            tool_name="get_machine_exposure",
            correlation_id=correlation_id,
        )
        result: dict[str, Any] = {
            "organization_exposure_by_machine_groups": org_exposure.get("value", org_exposure),
            "endpoints_queried": ["GET /api/exposureScore/ByMachineGroups"],
        }

        if machine_id:
            safe_id = validate_identifier(machine_id, field_name="machine_id")
            machine = await self.get_machine(safe_id, correlation_id=correlation_id)
            vulns = await self.list_vulnerabilities(
                machine_id=safe_id,
                limit=50,
                correlation_id=correlation_id,
            )
            recs = await self.list_recommendations(
                machine_id=safe_id,
                limit=50,
                correlation_id=correlation_id,
            )
            result["machine_exposure"] = {
                "machine_id": safe_id,
                "computer_dns_name": machine.get("computerDnsName"),
                "exposure_level": machine.get("exposureLevel"),
                "risk_score": machine.get("riskScore"),
                "health_status": machine.get("healthStatus"),
                "rbac_group_name": machine.get("rbacGroupName"),
                "os_platform": machine.get("osPlatform"),
                "vulnerability_sample_count": vulns["count"],
                "recommendation_sample_count": recs["count"],
            }
            result["endpoints_queried"].extend(
                [
                    f"GET /api/machines/{safe_id}",
                    f"GET /api/machines/{safe_id}/vulnerabilities",
                    f"GET /api/machines/{safe_id}/recommendations",
                ]
            )
        return result

    async def list_indicators(
        self,
        *,
        filter_expr: str | None = None,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """List custom threat indicators via GET /api/indicators."""
        cap = validate_limit(limit, default=50, maximum=self._settings.max_results)
        params: dict[str, Any] = {"$top": cap}
        if filter_expr:
            params["$filter"] = filter_expr

        items, truncated = await self._paginate(
            "/api/indicators",
            params=params,
            max_results=cap,
            tool_name="get_threat_indicators",
            correlation_id=correlation_id,
        )
        return {
            "indicators": items,
            "count": len(items),
            "truncated": truncated,
            "endpoint": "GET /api/indicators",
        }

    async def get_indicator(
        self,
        indicator_id: str,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Retrieve a specific MDE indicator via GET /api/indicators/{id}."""
        safe_id = validate_identifier(indicator_id, field_name="indicator_id")
        return await self._get(
            f"/api/indicators/{safe_id}",
            tool_name="get_indicator_details",
            correlation_id=correlation_id,
        )
