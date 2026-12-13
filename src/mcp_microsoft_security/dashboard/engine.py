"""SOC Dashboard Engine orchestrating schema checks, live metrics, and Workbook export."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcp_microsoft_security.config import Settings
from mcp_microsoft_security.connectors.defender_xdr import DefenderXDRConnector
from mcp_microsoft_security.connectors.log_analytics import LogAnalyticsConnector
from mcp_microsoft_security.dashboard.kql_catalog import (
    DEFENDER_XDR_HUNTING_QUERIES,
    SENTINEL_DASHBOARD_QUERIES,
    get_queries_for_section,
    render_live_kql,
)
from mcp_microsoft_security.dashboard.models import (
    DashboardSectionId,
    KQLQuerySpec,
    SchemaValidationReport,
    SectionMetricsResult,
    WorkbookBuildResult,
    WorkbookPublishReadiness,
)
from mcp_microsoft_security.dashboard.schema_validator import DashboardSchemaValidator
from mcp_microsoft_security.dashboard.workbook_builder import (
    SOC_DASHBOARD_DISPLAY_NAME,
    SOC_DASHBOARD_WORKBOOK_ID,
    build_arm_template,
    build_workbook_definition,
)
from mcp_microsoft_security.exceptions import MCPSecurityError
from mcp_microsoft_security.security.permissions import MicrosoftService
from mcp_microsoft_security.security.validation import validate_limit, validate_timespan
from mcp_microsoft_security.utils.http_client import SecureHttpClient

_ALL_SECTIONS: tuple[DashboardSectionId, ...] = (
    "soc_overview",
    "defender_xdr",
    "endpoint_security",
    "identity_security",
    "vulnerability_management",
    "threat_intelligence",
    "mitre_attack",
)


class SOCDashboardEngine:
    """Orchestrates SOC Executive Dashboard validation, live KPIs, and Workbook generation."""

    def __init__(
        self,
        *,
        settings: Settings,
        http_client: SecureHttpClient,
        log_analytics: LogAnalyticsConnector,
        defender_xdr: DefenderXDRConnector,
    ) -> None:
        self._settings = settings
        self._http = http_client
        self._la = log_analytics
        self._xdr = defender_xdr
        self._validator = DashboardSchemaValidator(log_analytics, defender_xdr)

    async def validate_sources(
        self,
        *,
        check_sentinel: bool = True,
        check_defender_xdr: bool = True,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Validate Sentinel and Defender XDR schemas against required dashboard queries."""
        report: SchemaValidationReport = await self._validator.validate_all(
            check_sentinel=check_sentinel,
            check_defender_xdr=check_defender_xdr,
            correlation_id=correlation_id,
        )
        return report.model_dump()

    async def collect_executive_metrics(
        self,
        *,
        timespan: str = "P7D",
        severity: list[str] | None = None,
        sections: list[DashboardSectionId] | None = None,
        include_xdr: bool = True,
        limit: int = 25,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Execute validated read-only KQL queries per section across Sentinel & Defender XDR."""
        ts = validate_timespan(timespan)
        cap = validate_limit(limit, default=25, maximum=self._settings.max_results)
        target_sections = list(sections) if sections else list(_ALL_SECTIONS)

        section_outputs: dict[str, dict[str, Any]] = {}
        sources_consulted: set[str] = set()
        information_gaps: list[str] = []

        for sec in target_sections:
            sec_result = SectionMetricsResult(section=sec)
            specs: list[KQLQuerySpec] = get_queries_for_section(sec)
            for spec in specs:
                if spec.source == "defender_xdr_hunting" and not include_xdr:
                    continue
                try:
                    kql = render_live_kql(spec, severities=severity, limit=cap)
                    if spec.source == "sentinel_log_analytics":
                        raw = await self._la.run_query(
                            kql,
                            timespan=ts,
                            limit=cap,
                            tool_name="get_soc_executive_metrics",
                            correlation_id=correlation_id,
                        )
                        rows = raw["tables"][0]["rows"] if raw.get("tables") else []
                        sources_consulted.add("Microsoft Sentinel Log Analytics")
                        sec_result.queries_executed.append(
                            {
                                "id": spec.id,
                                "title": spec.title,
                                "source": spec.source,
                                "visualization": spec.visualization,
                                "row_count": len(rows),
                                "rows": rows,
                                "truncated": raw.get("truncated", False),
                            }
                        )
                    else:
                        hunt_ts = ts if spec.has_timestamp_column else None
                        raw = await self._xdr.run_advanced_hunting(
                            kql,
                            timespan=hunt_ts,
                            limit=cap,
                            correlation_id=correlation_id,
                        )
                        rows = raw.get("results", [])
                        sources_consulted.add("Microsoft Defender XDR Advanced Hunting")
                        sec_result.queries_executed.append(
                            {
                                "id": spec.id,
                                "title": spec.title,
                                "source": spec.source,
                                "visualization": spec.visualization,
                                "row_count": len(rows),
                                "rows": rows,
                                "truncated": raw.get("truncated", False),
                            }
                        )
                except MCPSecurityError as exc:
                    sec_result.errors.append(
                        {
                            "id": spec.id,
                            "source": spec.source,
                            **exc.to_safe_dict(),
                        }
                    )
                    information_gaps.append(f"{spec.id} ({spec.source}): {exc.message}")

            section_outputs[sec] = sec_result.model_dump()

        return {
            "dashboard_name": SOC_DASHBOARD_DISPLAY_NAME,
            "timespan": ts,
            "severity_filter": severity or ["All"],
            "sections": section_outputs,
            "sources_consulted": sorted(sources_consulted),
            "information_gaps": information_gaps,
        }

    async def check_publish_readiness(
        self,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Read-only diagnostic of ARM / Microsoft Defender Workbook publishing prerequisites."""
        sub_ok = bool(self._settings.azure_subscription_id)
        rg_ok = bool(self._settings.azure_resource_group)
        ws_ok = bool(
            self._settings.sentinel_workspace_id and self._settings.sentinel_workspace_name
        )

        ws_location: str | None = None
        ws_sku: str | None = None
        arm_wb_read = False
        notes: list[str] = []

        if self._settings.enable_read_only:
            notes.append(
                "ENABLE_READ_ONLY=true: automated ARM PUT publishing is intentionally disabled "
                "in v1; export artifacts and import manually or deploy via Azure CLI."
            )

        if sub_ok and rg_ok and self._settings.sentinel_workspace_name:
            ws_url = (
                f"https://management.azure.com/subscriptions/{self._settings.azure_subscription_id}"
                f"/resourceGroups/{self._settings.azure_resource_group}"
                f"/providers/Microsoft.OperationalInsights/workspaces/"
                f"{self._settings.sentinel_workspace_name}?api-version=2023-09-01"
            )
            try:
                ws_data = await self._http.request_json(
                    "GET",
                    ws_url,
                    service=MicrosoftService.AZURE_MANAGEMENT,
                    tool_name="check_workbook_publish_readiness",
                    correlation_id=correlation_id,
                )
                ws_location = str(ws_data.get("location") or "") or None
                sku_obj = ws_data.get("properties", {}).get("sku", {})
                if isinstance(sku_obj, dict) and sku_obj.get("name"):
                    ws_sku = str(sku_obj["name"])
            except MCPSecurityError as exc:
                notes.append(f"Workspace ARM lookup failed: {exc.message}")

            wb_url = (
                f"https://management.azure.com/subscriptions/{self._settings.azure_subscription_id}"
                f"/resourceGroups/{self._settings.azure_resource_group}"
                f"/providers/Microsoft.Insights/workbooks"
                f"?api-version=2023-06-01&category=sentinel"
            )
            try:
                await self._http.request_json(
                    "GET",
                    wb_url,
                    service=MicrosoftService.AZURE_MANAGEMENT,
                    tool_name="check_workbook_publish_readiness",
                    correlation_id=correlation_id,
                )
                arm_wb_read = True
            except MCPSecurityError as exc:
                notes.append(
                    f"Microsoft.Insights/workbooks read check returned error: {exc.message}. "
                    "Assign Azure RBAC role 'Workbook Contributor' on the Resource Group for "
                    "automated ARM deployment."
                )
        else:
            notes.append(
                "Set AZURE_SUBSCRIPTION_ID, AZURE_RESOURCE_GROUP, SENTINEL_WORKSPACE_ID, "
                "and SENTINEL_WORKSPACE_NAME for full ARM readiness verification."
            )

        recommended_method = (
            "Manual import in Microsoft Defender -> Dashboards & reports -> Workbooks -> "
            "Add workbook -> Advanced Editor (Notebook/1.0 JSON), OR Azure CLI deployment of "
            "SOC_Executive_Dashboard.arm.json by a principal with 'Workbook Contributor'."
        )

        readiness = WorkbookPublishReadiness(
            workbook_display_name=SOC_DASHBOARD_DISPLAY_NAME,
            workbook_id=SOC_DASHBOARD_WORKBOOK_ID,
            subscription_configured=sub_ok,
            resource_group_configured=rg_ok,
            workspace_configured=ws_ok,
            workspace_location=ws_location,
            workspace_sku=ws_sku,
            arm_workbooks_read_access=arm_wb_read,
            automatic_publish_supported=False,
            read_only_mode_enabled=self._settings.enable_read_only,
            recommended_publish_method=recommended_method,
            notes=notes,
        )
        return readiness.model_dump()

    async def generate_workbook_artifacts(
        self,
        *,
        output_dir: Path | None = None,
        location: str = "brazilsouth",
        include_payloads: bool = True,
        validate_live_schema: bool = False,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Generate Notebook/1.0 JSON and ARM Template for SOC Executive Dashboard."""
        wb_def = build_workbook_definition(
            workspace_name=self._settings.sentinel_workspace_name,
            include_hunting_reference=True,
        )
        arm_tpl = build_arm_template(
            wb_def,
            display_name=SOC_DASHBOARD_DISPLAY_NAME,
            workbook_id=SOC_DASHBOARD_WORKBOOK_ID,
            default_location=location,
            default_workspace_name=self._settings.sentinel_workspace_name or "",
        )

        written_files: list[str] = []
        if output_dir is not None:
            output_dir.mkdir(parents=True, exist_ok=True)
            wb_path = output_dir / "SOC_Executive_Dashboard.workbook.json"
            arm_path = output_dir / "SOC_Executive_Dashboard.arm.json"
            wb_path.write_text(
                json.dumps(wb_def, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
            arm_path.write_text(
                json.dumps(arm_tpl, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
            written_files = [str(wb_path), str(arm_path)]

        build_res = WorkbookBuildResult(
            workbook_display_name=SOC_DASHBOARD_DISPLAY_NAME,
            workbook_id=SOC_DASHBOARD_WORKBOOK_ID,
            sections=list(_ALL_SECTIONS),
            sentinel_query_count=len(SENTINEL_DASHBOARD_QUERIES),
            defender_xdr_reference_count=len(DEFENDER_XDR_HUNTING_QUERIES),
            output_files=written_files,
            workbook_definition=wb_def if include_payloads else None,
            arm_template=arm_tpl if include_payloads else None,
        )
        output = build_res.model_dump(exclude_none=True)

        if validate_live_schema:
            output["schema_validation"] = await self.validate_sources(
                check_sentinel=self._settings.is_log_analytics_configured,
                check_defender_xdr=True,
                correlation_id=correlation_id,
            )

        return output
