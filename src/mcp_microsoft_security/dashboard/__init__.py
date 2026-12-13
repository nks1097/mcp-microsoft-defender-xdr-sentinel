"""SOC Executive Dashboard Engine: validated KQL, workbook builder, and metrics."""

from mcp_microsoft_security.dashboard.engine import SOCDashboardEngine
from mcp_microsoft_security.dashboard.kql_catalog import (
    DEFENDER_XDR_HUNTING_QUERIES,
    SENTINEL_DASHBOARD_QUERIES,
    get_queries_for_section,
    render_live_kql,
)
from mcp_microsoft_security.dashboard.models import (
    DashboardSectionId,
    DashboardSource,
    KQLQuerySpec,
    SchemaValidationReport,
    SectionMetricsResult,
    TableValidationResult,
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

__all__ = [
    "DEFENDER_XDR_HUNTING_QUERIES",
    "SENTINEL_DASHBOARD_QUERIES",
    "SOC_DASHBOARD_DISPLAY_NAME",
    "SOC_DASHBOARD_WORKBOOK_ID",
    "DashboardSchemaValidator",
    "DashboardSectionId",
    "DashboardSource",
    "KQLQuerySpec",
    "SOCDashboardEngine",
    "SchemaValidationReport",
    "SectionMetricsResult",
    "TableValidationResult",
    "WorkbookBuildResult",
    "WorkbookPublishReadiness",
    "build_arm_template",
    "build_workbook_definition",
    "get_queries_for_section",
    "render_live_kql",
]
