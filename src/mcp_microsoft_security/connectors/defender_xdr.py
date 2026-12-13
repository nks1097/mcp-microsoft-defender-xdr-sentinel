"""Microsoft Defender XDR connector via Microsoft Graph Security API."""

from __future__ import annotations

from typing import Any

from mcp_microsoft_security.config import Settings
from mcp_microsoft_security.connectors.graph import GraphSecurityConnector
from mcp_microsoft_security.exceptions import ValidationError
from mcp_microsoft_security.security.validation import (
    escape_odata_string,
    validate_identifier,
    validate_iso_datetime,
    validate_kql_query,
    validate_limit,
    validate_timespan,
)

_ALLOWED_SEVERITIES = {"unknown", "informational", "low", "medium", "high"}
_ALLOWED_STATUSES = {"unknown", "new", "inProgress", "resolved", "active", "redirected"}


def _build_odata_filter(
    *,
    severity: str | None = None,
    status: str | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
    date_field: str = "createdDateTime",
    extra_clauses: list[str] | None = None,
) -> str | None:
    clauses: list[str] = list(extra_clauses or [])
    if severity:
        sev = severity.strip().lower()
        if sev not in _ALLOWED_SEVERITIES:
            raise ValidationError(
                f"Invalid severity '{severity}'. Allowed: {', '.join(sorted(_ALLOWED_SEVERITIES))}."
            )
        clauses.append(f"severity eq '{sev}'")
    if status:
        raw_status = status.strip()
        if raw_status not in _ALLOWED_STATUSES:
            raise ValidationError(
                f"Invalid status '{status}'. Allowed: {', '.join(sorted(_ALLOWED_STATUSES))}."
            )
        clauses.append(f"status eq '{raw_status}'")
    if start_date:
        iso_start = validate_iso_datetime(start_date, field_name="start_date")
        clauses.append(f"{date_field} ge {iso_start}")
    if end_date:
        iso_end = validate_iso_datetime(end_date, field_name="end_date")
        clauses.append(f"{date_field} le {iso_end}")
    return " and ".join(clauses) if clauses else None


class DefenderXDRConnector:
    """Connector for Microsoft Defender XDR via Microsoft Graph /security endpoints."""

    def __init__(self, graph: GraphSecurityConnector, settings: Settings) -> None:
        self._graph = graph
        self._settings = settings

    async def list_alerts(
        self,
        *,
        severity: str | None = None,
        status: str | None = None,
        start_date: str | None = None,
        end_date: str | None = None,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """List Defender XDR alerts via GET /security/alerts_v2."""
        cap = validate_limit(limit, default=50, maximum=self._settings.max_results)
        odata_filter = _build_odata_filter(
            severity=severity,
            status=status,
            start_date=start_date,
            end_date=end_date,
            date_field="createdDateTime",
        )
        params: dict[str, Any] = {
            "$top": min(cap, 100),
            "$orderby": "createdDateTime desc",
        }
        if odata_filter:
            params["$filter"] = odata_filter

        items, truncated = await self._graph.paginate(
            "/security/alerts_v2",
            params=params,
            max_results=cap,
            tool_name="get_alerts",
            correlation_id=correlation_id,
        )
        return {
            "alerts": items,
            "count": len(items),
            "truncated": truncated,
            "endpoint": "GET /security/alerts_v2",
        }

    async def get_alert(
        self,
        alert_id: str,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Get full details for a Defender XDR alert via GET /security/alerts_v2/{alertId}."""
        safe_id = validate_identifier(alert_id, field_name="alert_id")
        return await self._graph.get(
            f"/security/alerts_v2/{safe_id}",
            tool_name="get_alert_details",
            correlation_id=correlation_id,
        )

    async def list_incidents(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        start_date: str | None = None,
        end_date: str | None = None,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """List Defender XDR incidents via GET /security/incidents."""
        cap = validate_limit(limit, default=50, maximum=self._settings.max_results)
        odata_filter = _build_odata_filter(
            severity=severity,
            status=status,
            start_date=start_date,
            end_date=end_date,
            date_field="createdDateTime",
        )
        params: dict[str, Any] = {
            "$top": min(cap, 100),
            "$orderby": "createdDateTime desc",
        }
        if odata_filter:
            params["$filter"] = odata_filter

        items, truncated = await self._graph.paginate(
            "/security/incidents",
            params=params,
            max_results=cap,
            tool_name="get_incidents",
            correlation_id=correlation_id,
        )
        return {
            "incidents": items,
            "count": len(items),
            "truncated": truncated,
            "endpoint": "GET /security/incidents",
        }

    async def get_incident(
        self,
        incident_id: str,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Get Defender XDR incident details via GET /security/incidents/{incidentId}."""
        safe_id = validate_identifier(incident_id, field_name="incident_id")
        return await self._graph.get(
            f"/security/incidents/{safe_id}",
            tool_name="get_incident_details",
            correlation_id=correlation_id,
        )

    async def get_incident_alerts(
        self,
        incident_id: str,
        *,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """List alerts associated with a Defender XDR incident."""
        safe_id = validate_identifier(incident_id, field_name="incident_id")
        cap = validate_limit(limit, default=50, maximum=self._settings.max_results)
        escaped = escape_odata_string(safe_id)
        items, truncated = await self._graph.paginate(
            "/security/alerts_v2",
            params={
                "$filter": f"incidentId eq '{escaped}'",
                "$top": min(cap, 100),
                "$orderby": "createdDateTime desc",
            },
            max_results=cap,
            tool_name="get_incident_alerts",
            correlation_id=correlation_id,
        )
        return {
            "incident_id": safe_id,
            "alerts": items,
            "count": len(items),
            "truncated": truncated,
            "endpoint": "GET /security/alerts_v2",
        }

    async def get_incident_entities(
        self,
        incident_id: str,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Extract and categorize unique evidence entities from all alerts of an incident."""
        alerts_res = await self.get_incident_alerts(
            incident_id,
            limit=self._settings.max_results,
            correlation_id=correlation_id,
        )
        categorized: dict[str, list[dict[str, Any]]] = {
            "ips": [],
            "devices": [],
            "users": [],
            "files": [],
            "urls": [],
            "processes": [],
            "other": [],
        }
        seen_keys: set[str] = set()

        for alert in alerts_res["alerts"]:
            alert_id = alert.get("id")
            for ev in alert.get("evidence", []) or []:
                if not isinstance(ev, dict):
                    continue
                odata_type = str(ev.get("@odata.type", "")).lower()
                item = {**ev, "source_alert_id": alert_id}

                if "ip" in odata_type:
                    key = f"ip:{ev.get('ipAddress')}"
                    bucket = "ips"
                elif "device" in odata_type:
                    key = f"device:{ev.get('mdeDeviceId') or ev.get('deviceDnsName')}"
                    bucket = "devices"
                elif "user" in odata_type:
                    acct = ev.get("userAccount") or {}
                    key = f"user:{acct.get('userPrincipalName') or acct.get('accountName') or ev}"
                    bucket = "users"
                elif "file" in odata_type:
                    fd = ev.get("fileDetails") or {}
                    key = f"file:{fd.get('sha256') or fd.get('sha1') or fd.get('fileName') or ev}"
                    bucket = "files"
                elif "url" in odata_type:
                    key = f"url:{ev.get('url')}"
                    bucket = "urls"
                elif "process" in odata_type:
                    img = ev.get("imageFile") or {}
                    cmd_line = ev.get("processCommandLine")
                    key = f"proc:{ev.get('processId')}:{img.get('fileName')}:{cmd_line}"
                    bucket = "processes"
                else:
                    key = f"other:{odata_type}:{ev!r}"
                    bucket = "other"

                if key not in seen_keys:
                    seen_keys.add(key)
                    categorized[bucket].append(item)

        total = sum(len(v) for v in categorized.values())
        return {
            "incident_id": incident_id,
            "alerts_inspected": alerts_res["count"],
            "entity_count": total,
            "entities": categorized,
        }

    async def run_advanced_hunting(
        self,
        query: str,
        *,
        timespan: str | None = None,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Execute a validated read-only KQL Advanced Hunting query via Graph."""
        validated_kql = validate_kql_query(query)
        cap = validate_limit(
            limit, default=self._settings.max_results, maximum=self._settings.max_results
        )

        effective_kql = validated_kql
        if timespan:
            validated_ts = validate_timespan(timespan)
            if "Timestamp" not in validated_kql and "ago(" not in validated_kql:
                kql_duration = _iso_duration_to_kql_timespan(validated_ts)
                if kql_duration:
                    effective_kql = f"let _timespan = {kql_duration};\n{validated_kql}"

        # Enforce upper row limit if query has no explicit take/limit
        lowered = effective_kql.lower()
        if "| take " not in lowered and "| limit " not in lowered:
            effective_kql = f"{effective_kql}\n| take {cap}"

        body: dict[str, Any] = {"Query": effective_kql}
        payload = await self._graph.post(
            "/security/runHuntingQuery",
            json_body=body,
            tool_name="run_advanced_hunting",
            correlation_id=correlation_id,
        )

        schema = payload.get("schema", [])
        results = payload.get("results", [])
        truncated = False
        if isinstance(results, list) and len(results) > cap:
            results = results[:cap]
            truncated = True

        return {
            "query_executed": effective_kql,
            "schema": schema,
            "results": results,
            "row_count": len(results) if isinstance(results, list) else 0,
            "truncated": truncated,
            "endpoint": "POST /security/runHuntingQuery",
        }


def _iso_duration_to_kql_timespan(duration: str) -> str | None:
    """Convert simple ISO-8601 durations (P1D, PT12H) into KQL timespan literals."""
    if duration.startswith("PT") and duration.endswith("H") and duration[2:-1].isdigit():
        return f"{duration[2:-1]}h"
    if duration.startswith("PT") and duration.endswith("M") and duration[2:-1].isdigit():
        return f"{duration[2:-1]}m"
    if duration.startswith("P") and duration.endswith("D") and duration[1:-1].isdigit():
        return f"{duration[1:-1]}d"
    return None
