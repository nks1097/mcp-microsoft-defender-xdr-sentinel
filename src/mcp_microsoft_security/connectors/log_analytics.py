"""Azure Monitor Logs API connector for Microsoft Sentinel / Log Analytics workspaces."""

from __future__ import annotations

from typing import Any

from mcp_microsoft_security.config import Settings
from mcp_microsoft_security.exceptions import ConfigurationError
from mcp_microsoft_security.security.permissions import MicrosoftService
from mcp_microsoft_security.security.validation import (
    validate_kql_query,
    validate_limit,
    validate_timespan,
)
from mcp_microsoft_security.utils.http_client import SecureHttpClient


class LogAnalyticsConnector:
    """Data-plane client for Azure Monitor Logs API (api.loganalytics.azure.com)."""

    BASE_URL = "https://api.loganalytics.azure.com/v1"

    def __init__(self, http_client: SecureHttpClient, settings: Settings) -> None:
        self._http = http_client
        self._settings = settings

    def _require_workspace_id(self) -> str:
        if not self._settings.sentinel_workspace_id:
            raise ConfigurationError(
                "SENTINEL_WORKSPACE_ID is not configured.",
                service=MicrosoftService.LOG_ANALYTICS.value,
                remediation="Set SENTINEL_WORKSPACE_ID (Workspace GUID) in .env.",
            )
        return self._settings.sentinel_workspace_id

    async def run_query(
        self,
        query: str,
        *,
        timespan: str | None = "P1D",
        limit: int | None = None,
        tool_name: str = "run_sentinel_query",
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Execute a validated read-only KQL query on the Log Analytics workspace."""
        workspace_id = self._require_workspace_id()
        validated_kql = validate_kql_query(query)
        cap = validate_limit(
            limit,
            default=self._settings.max_results,
            maximum=self._settings.max_results,
        )

        effective_kql = validated_kql
        lowered = effective_kql.lower()
        if "| take " not in lowered and "| limit " not in lowered:
            effective_kql = f"{effective_kql}\n| take {cap}"

        body: dict[str, Any] = {"query": effective_kql}
        if timespan:
            body["timespan"] = validate_timespan(timespan)

        url = f"{self.BASE_URL}/workspaces/{workspace_id}/query"
        payload = await self._http.request_json(
            "POST",
            url,
            service=MicrosoftService.LOG_ANALYTICS,
            tool_name=tool_name,
            json_body=body,
            correlation_id=correlation_id,
        )

        parsed_tables, total_rows, truncated = _parse_log_analytics_tables(payload, cap=cap)
        return {
            "workspace_id": workspace_id,
            "query_executed": effective_kql,
            "timespan": body.get("timespan"),
            "tables": parsed_tables,
            "row_count": total_rows,
            "truncated": truncated,
            "endpoint": f"POST /v1/workspaces/{workspace_id}/query",
        }

    async def get_metadata(
        self,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Retrieve available Log Analytics / Sentinel tables and schema metadata."""
        workspace_id = self._require_workspace_id()
        url = f"{self.BASE_URL}/workspaces/{workspace_id}/metadata"
        payload = await self._http.request_json(
            "GET",
            url,
            service=MicrosoftService.LOG_ANALYTICS,
            tool_name="get_sentinel_tables",
            correlation_id=correlation_id,
        )

        raw_tables = payload.get("tables", [])
        tables: list[dict[str, Any]] = []
        if isinstance(raw_tables, list):
            for tbl in raw_tables:
                if not isinstance(tbl, dict):
                    continue
                cols = tbl.get("columns", [])
                tables.append(
                    {
                        "name": tbl.get("name"),
                        "category": tbl.get("category"),
                        "description": tbl.get("description"),
                        "column_count": len(cols) if isinstance(cols, list) else 0,
                        "columns": [
                            {"name": c.get("name"), "type": c.get("type")}
                            for c in (cols[:50] if isinstance(cols, list) else [])
                            if isinstance(c, dict)
                        ],
                    }
                )

        return {
            "workspace_id": workspace_id,
            "table_count": len(tables),
            "tables": tables,
            "endpoint": f"GET /v1/workspaces/{workspace_id}/metadata",
        }


def _parse_log_analytics_tables(
    payload: dict[str, Any],
    *,
    cap: int,
) -> tuple[list[dict[str, Any]], int, bool]:
    """Convert Azure Monitor Logs columnar tables into structured records."""
    raw_tables = payload.get("tables", [])
    parsed_tables: list[dict[str, Any]] = []
    total_rows = 0
    truncated = False

    if not isinstance(raw_tables, list):
        return parsed_tables, 0, False

    for table in raw_tables:
        if not isinstance(table, dict):
            continue
        columns_meta = table.get("columns", [])
        col_names = [
            str(col.get("name", f"col_{idx}"))
            for idx, col in enumerate(columns_meta)
            if isinstance(col, dict)
        ]
        raw_rows = table.get("rows", [])
        records: list[dict[str, Any]] = []

        if isinstance(raw_rows, list):
            if len(raw_rows) > cap:
                truncated = True
            for row in raw_rows[:cap]:
                if isinstance(row, list):
                    record = {
                        col_names[i] if i < len(col_names) else f"col_{i}": val
                        for i, val in enumerate(row)
                    }
                    records.append(record)

        total_rows += len(records)
        parsed_tables.append(
            {
                "name": table.get("name", "PrimaryResult"),
                "columns": columns_meta,
                "rows": records,
                "row_count": len(records),
            }
        )

    return parsed_tables, total_rows, truncated
