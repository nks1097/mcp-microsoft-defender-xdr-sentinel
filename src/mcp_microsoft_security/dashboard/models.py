"""Pydantic models for the SOC Executive Dashboard Engine and Workbook generator."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

DashboardSource = Literal["sentinel_log_analytics", "defender_xdr_hunting"]

DashboardSectionId = Literal[
    "soc_overview",
    "defender_xdr",
    "endpoint_security",
    "identity_security",
    "vulnerability_management",
    "threat_intelligence",
    "mitre_attack",
]

VisualizationKind = Literal["tiles", "timechart", "barchart", "piechart", "table"]


class KQLQuerySpec(BaseModel):
    """Metadata and dual KQL representation (live MCP + Azure Workbook) for a metric."""

    id: str
    title: str
    section: DashboardSectionId
    source: DashboardSource
    visualization: VisualizationKind
    description: str
    required_tables: tuple[str, ...]
    required_columns: dict[str, tuple[str, ...]] = Field(default_factory=dict)
    kql_template: str
    workbook_kql: str | None = None
    supports_severity_filter: bool = False
    severity_column: str | None = None
    has_timestamp_column: bool = True


class TableValidationResult(BaseModel):
    """Validation status for a single table against live or cached metadata."""

    table: str
    source: DashboardSource
    exists: bool
    missing_columns: list[str] = Field(default_factory=list)
    available_columns_count: int = 0
    sample_row_count: int | None = None
    error: str | None = None


class SchemaValidationReport(BaseModel):
    """Aggregated schema validation report across Sentinel and Defender XDR."""

    sentinel_checked: bool = False
    defender_xdr_checked: bool = False
    valid_queries: list[str] = Field(default_factory=list)
    degraded_queries: list[dict[str, Any]] = Field(default_factory=list)
    tables: list[TableValidationResult] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class SectionMetricsResult(BaseModel):
    """Collected read-only metrics for a single SOC dashboard section."""

    section: DashboardSectionId
    queries_executed: list[dict[str, Any]] = Field(default_factory=list)
    errors: list[dict[str, Any]] = Field(default_factory=list)


class WorkbookPublishReadiness(BaseModel):
    """Read-only verification of Azure ARM / Defender Workbook publishing prerequisites."""

    workbook_display_name: str
    workbook_id: str
    subscription_configured: bool
    resource_group_configured: bool
    workspace_configured: bool
    workspace_location: str | None = None
    workspace_sku: str | None = None
    arm_workbooks_read_access: bool = False
    automatic_publish_supported: bool = False
    read_only_mode_enabled: bool = True
    required_rbac_role: str = "Workbook Contributor"
    recommended_publish_method: str
    notes: list[str] = Field(default_factory=list)


class WorkbookBuildResult(BaseModel):
    """Generated SOC Executive Dashboard Workbook artifacts and validation summary."""

    workbook_display_name: str
    workbook_id: str
    schema_version: str = "Notebook/1.0"
    arm_category: str = "sentinel"
    sections: list[DashboardSectionId]
    sentinel_query_count: int
    defender_xdr_reference_count: int
    output_files: list[str] = Field(default_factory=list)
    workbook_definition: dict[str, Any] | None = None
    arm_template: dict[str, Any] | None = None
