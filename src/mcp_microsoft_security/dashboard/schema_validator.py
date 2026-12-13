"""Live schema and column validator for Sentinel Log Analytics and Defender XDR tables."""

from __future__ import annotations

from typing import Any

from mcp_microsoft_security.connectors.defender_xdr import DefenderXDRConnector
from mcp_microsoft_security.connectors.log_analytics import LogAnalyticsConnector
from mcp_microsoft_security.dashboard.kql_catalog import (
    DEFENDER_XDR_HUNTING_QUERIES,
    SENTINEL_DASHBOARD_QUERIES,
)
from mcp_microsoft_security.dashboard.models import (
    KQLQuerySpec,
    SchemaValidationReport,
    TableValidationResult,
)
from mcp_microsoft_security.exceptions import MCPSecurityError


class DashboardSchemaValidator:
    """Validates required tables and columns before generating or executing KQL queries."""

    def __init__(
        self,
        log_analytics: LogAnalyticsConnector,
        defender_xdr: DefenderXDRConnector,
    ) -> None:
        self._la = log_analytics
        self._xdr = defender_xdr

    async def validate_all(
        self,
        *,
        check_sentinel: bool = True,
        check_defender_xdr: bool = True,
        correlation_id: str | None = None,
    ) -> SchemaValidationReport:
        """Validate all Sentinel and Defender XDR catalog queries against live schemas."""
        report = SchemaValidationReport()
        sentinel_columns: dict[str, set[str]] = {}
        xdr_columns: dict[str, set[str]] = {}
        xdr_sample_counts: dict[str, int] = {}
        xdr_errors: dict[str, str] = {}

        if check_sentinel:
            try:
                meta = await self._la.get_metadata(correlation_id=correlation_id)
                report.sentinel_checked = True
                for tbl in meta.get("tables", []):
                    if not isinstance(tbl, dict) or not tbl.get("name"):
                        continue
                    cols = {
                        str(c.get("name"))
                        for c in (tbl.get("columns") or [])
                        if isinstance(c, dict) and c.get("name")
                    }
                    sentinel_columns[str(tbl["name"])] = cols
            except MCPSecurityError as exc:
                report.warnings.append(f"Sentinel metadata validation skipped: {exc.message}")

        if check_defender_xdr:
            xdr_tables_needed = sorted(
                {t for q in DEFENDER_XDR_HUNTING_QUERIES for t in q.required_tables}
            )
            any_success = False
            for tbl_name in xdr_tables_needed:
                try:
                    probe = await self._xdr.run_advanced_hunting(
                        f"{tbl_name} | take 1",
                        limit=1,
                        correlation_id=correlation_id,
                    )
                    any_success = True
                    cols = {
                        str(c.get("name"))
                        for c in (probe.get("schema") or [])
                        if isinstance(c, dict) and c.get("name")
                    }
                    xdr_columns[tbl_name] = cols
                    xdr_sample_counts[tbl_name] = int(probe.get("row_count", 0))
                except MCPSecurityError as exc:
                    xdr_errors[tbl_name] = exc.message
            report.defender_xdr_checked = any_success
            if xdr_errors:
                report.warnings.append(
                    "Some Defender XDR hunting probes failed: " + "; ".join(xdr_errors.values())
                )

        # Evaluate each required table once
        seen_tables: set[tuple[str, str]] = set()
        for spec in SENTINEL_DASHBOARD_QUERIES:
            for tbl_name in spec.required_tables:
                if (spec.source, tbl_name) in seen_tables:
                    continue
                seen_tables.add((spec.source, tbl_name))
                req_cols = spec.required_columns.get(tbl_name, ())
                avail = sentinel_columns.get(tbl_name)
                if not report.sentinel_checked:
                    report.tables.append(
                        TableValidationResult(
                            table=tbl_name,
                            source=spec.source,
                            exists=False,
                            error="Log Analytics metadata not checked.",
                        )
                    )
                elif avail is None:
                    report.tables.append(
                        TableValidationResult(
                            table=tbl_name,
                            source=spec.source,
                            exists=False,
                            missing_columns=list(req_cols),
                        )
                    )
                else:
                    missing = [c for c in req_cols if c not in avail]
                    report.tables.append(
                        TableValidationResult(
                            table=tbl_name,
                            source=spec.source,
                            exists=True,
                            missing_columns=missing,
                            available_columns_count=len(avail),
                        )
                    )

        for spec in DEFENDER_XDR_HUNTING_QUERIES:
            for tbl_name in spec.required_tables:
                if (spec.source, tbl_name) in seen_tables:
                    continue
                seen_tables.add((spec.source, tbl_name))
                req_cols = spec.required_columns.get(tbl_name, ())
                avail = xdr_columns.get(tbl_name)
                if avail is None:
                    report.tables.append(
                        TableValidationResult(
                            table=tbl_name,
                            source=spec.source,
                            exists=False,
                            missing_columns=list(req_cols),
                            error=xdr_errors.get(tbl_name),
                        )
                    )
                else:
                    missing = [c for c in req_cols if c not in avail]
                    report.tables.append(
                        TableValidationResult(
                            table=tbl_name,
                            source=spec.source,
                            exists=True,
                            missing_columns=missing,
                            available_columns_count=len(avail),
                            sample_row_count=xdr_sample_counts.get(tbl_name),
                        )
                    )

        # Evaluate each query specification
        for spec in SENTINEL_DASHBOARD_QUERIES:
            self._classify_query(
                spec,
                checked=report.sentinel_checked,
                table_columns=sentinel_columns,
                report=report,
            )

        for spec in DEFENDER_XDR_HUNTING_QUERIES:
            self._classify_query(
                spec,
                checked=report.defender_xdr_checked,
                table_columns=xdr_columns,
                report=report,
                errors=xdr_errors,
            )

        return report

    @staticmethod
    def _classify_query(
        spec: KQLQuerySpec,
        *,
        checked: bool,
        table_columns: dict[str, set[str]],
        report: SchemaValidationReport,
        errors: dict[str, str] | None = None,
    ) -> None:
        if not checked:
            report.degraded_queries.append(
                {
                    "id": spec.id,
                    "source": spec.source,
                    "reason": "Source schema not checked.",
                }
            )
            return

        issues: list[dict[str, Any]] = []
        for tbl_name in spec.required_tables:
            avail = table_columns.get(tbl_name)
            if avail is None:
                err = (errors or {}).get(tbl_name, "Table not found in workspace metadata")
                issues.append({"table": tbl_name, "issue": err})
                continue
            req_cols = spec.required_columns.get(tbl_name, ())
            missing = [c for c in req_cols if c not in avail]
            if missing:
                issues.append({"table": tbl_name, "missing_columns": missing})

        if issues:
            report.degraded_queries.append(
                {
                    "id": spec.id,
                    "source": spec.source,
                    "issues": issues,
                }
            )
        else:
            report.valid_queries.append(spec.id)
