"""Unit tests for SOC Executive Dashboard Engine, KQL catalog, and Workbook builder."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from mcp_microsoft_security.config import Settings
from mcp_microsoft_security.dashboard.kql_catalog import (
    ALL_DASHBOARD_QUERIES,
    DEFENDER_XDR_HUNTING_QUERIES,
    SENTINEL_DASHBOARD_QUERIES,
    render_live_kql,
)
from mcp_microsoft_security.dashboard.workbook_builder import (
    SOC_DASHBOARD_DISPLAY_NAME,
    SOC_DASHBOARD_WORKBOOK_ID,
    build_arm_template,
    build_workbook_definition,
)
from mcp_microsoft_security.exceptions import ValidationError
from mcp_microsoft_security.security.validation import validate_kql_query
from mcp_microsoft_security.server import build_app_context, create_server
from mcp_microsoft_security.utils.http_client import SecureHttpClient
from tests.conftest import FakeTokenManager
from tests.unit.test_connectors import _build_respx_router


def _extract_payload(call_result: Any) -> dict[str, Any]:
    if (
        isinstance(call_result, tuple)
        and len(call_result) == 2
        and isinstance(call_result[1], dict)
    ):
        return call_result[1]
    if isinstance(call_result, list) and call_result:
        text = getattr(call_result[0], "text", "")
        if text:
            return dict(json.loads(text))
    raise AssertionError(f"Unexpected tool response: {call_result}")


def test_all_catalog_queries_are_valid_read_only_kql() -> None:
    assert len(SENTINEL_DASHBOARD_QUERIES) >= 15
    assert len(DEFENDER_XDR_HUNTING_QUERIES) >= 6

    for spec in ALL_DASHBOARD_QUERIES:
        rendered = render_live_kql(spec, severities=["Critical", "High"], limit=25)
        assert validate_kql_query(rendered) == rendered
        assert spec.source in {"sentinel_log_analytics", "defender_xdr_hunting"}

        if spec.id.startswith("xdr_tvm_"):
            assert spec.has_timestamp_column is False
            assert "Timestamp" not in rendered
            assert "IsExploitAvailable" not in rendered

    with pytest.raises(ValidationError):
        render_live_kql(SENTINEL_DASHBOARD_QUERIES[0], severities=["InvalidSeverity"])


def test_workbook_definition_and_arm_template_structure() -> None:
    wb = build_workbook_definition(workspace_name="law-sentinel-example")
    assert wb["version"] == "Notebook/1.0"
    assert isinstance(wb["items"], list)

    # Verify global parameters TimeRange and Severity
    param_blocks = [i for i in wb["items"] if i.get("type") == 9]
    assert len(param_blocks) == 1
    param_names = {p["name"] for p in param_blocks[0]["content"]["parameters"]}
    assert param_names == {"TimeRange", "Severity"}

    # Verify all 7 section tabs exist
    tab_blocks = [i for i in wb["items"] if i.get("type") == 11]
    assert len(tab_blocks) == 1
    tab_targets = [lnk["subTarget"] for lnk in tab_blocks[0]["content"]["links"]]
    assert tab_targets == [
        "soc_overview",
        "defender_xdr",
        "endpoint_security",
        "identity_security",
        "vulnerability_management",
        "threat_intelligence",
        "mitre_attack",
    ]

    # Verify KQL query tiles inside section groups use Log Analytics queryType=0
    groups = [i for i in wb["items"] if i.get("type") == 12]
    assert len(groups) == 7
    kql_tiles = [
        child
        for grp in groups
        for child in grp["content"]["items"]
        if child.get("type") == 3
    ]
    assert len(kql_tiles) == len(SENTINEL_DASHBOARD_QUERIES)
    for tile in kql_tiles:
        assert tile["content"]["queryType"] == 0
        assert tile["content"]["resourceType"] == "microsoft.operationalinsights/workspaces"
        assert "ThreatIntelligenceIndicator\n" not in tile["content"]["query"]

    arm = build_arm_template(
        wb,
        default_location="brazilsouth",
        default_workspace_name="law-sentinel-example",
    )
    res = arm["resources"][0]
    assert res["type"] == "Microsoft.Insights/workbooks"
    assert res["kind"] == "shared"
    assert res["properties"]["category"] == "sentinel"
    assert res["properties"]["version"] == "Notebook/1.0"
    assert SOC_DASHBOARD_DISPLAY_NAME == "SOC Executive Dashboard"
    assert len(SOC_DASHBOARD_WORKBOOK_ID) == 36
    # Round-trip serializedData JSON
    parsed_serialized = json.loads(res["properties"]["serializedData"])
    assert parsed_serialized["version"] == "Notebook/1.0"


@pytest.mark.asyncio
async def test_dashboard_engine_and_mcp_tools(
    test_settings: Settings, fake_token_manager: FakeTokenManager, tmp_path: Path
) -> None:
    client = SecureHttpClient(test_settings, fake_token_manager)
    ctx = build_app_context(test_settings, token_manager=fake_token_manager, http_client=client)
    server = create_server(test_settings, app_context=ctx)

    la_url = (
        "https://api.loganalytics.azure.com/v1/workspaces/"
        "44444444-4444-4444-4444-444444444444/metadata"
    )
    ws_arm_url = (
        "https://management.azure.com/subscriptions/33333333-3333-3333-3333-333333333333"
        "/resourceGroups/rg-secops-prod/providers/Microsoft.OperationalInsights"
        "/workspaces/law-sentinel-prod"
    )
    wb_arm_url = (
        "https://management.azure.com/subscriptions/33333333-3333-3333-3333-333333333333"
        "/resourceGroups/rg-secops-prod/providers/Microsoft.Insights/workbooks"
    )

    try:
        with _build_respx_router() as router:
            router.get(la_url).respond(
                200,
                json={
                    "tables": [
                        {
                            "name": "SecurityIncident",
                            "columns": [
                                {"name": "TimeGenerated", "type": "datetime"},
                                {"name": "IncidentNumber", "type": "int"},
                                {"name": "Severity", "type": "string"},
                                {"name": "Status", "type": "string"},
                                {"name": "Title", "type": "string"},
                                {"name": "ProviderName", "type": "string"},
                                {"name": "CreatedTime", "type": "datetime"},
                            ],
                        },
                        {
                            "name": "ThreatIntelIndicators",
                            "columns": [
                                {"name": "TimeGenerated", "type": "datetime"},
                                {"name": "Id", "type": "string"},
                                {"name": "IsActive", "type": "bool"},
                                {"name": "Revoked", "type": "bool"},
                                {"name": "IsDeleted", "type": "bool"},
                                {"name": "ObservableKey", "type": "string"},
                                {"name": "ObservableValue", "type": "string"},
                                {"name": "Confidence", "type": "int"},
                                {"name": "Tags", "type": "dynamic"},
                                {"name": "SourceSystem", "type": "string"},
                            ],
                        },
                    ]
                },
            )
            router.get(ws_arm_url).respond(
                200,
                json={"location": "brazilsouth", "properties": {"sku": {"name": "pergb2018"}}},
            )
            router.get(wb_arm_url).respond(
                403, json={"error": {"code": "AuthorizationFailed", "message": "Forbidden"}}
            )

            val_res = _extract_payload(
                await server.call_tool("validate_soc_dashboard_sources", {})
            )
            assert val_res["read_only"] is True
            assert val_res["data"]["sentinel_checked"] is True
            assert "sentinel_overview_incident_kpis" in val_res["data"]["valid_queries"]

            metrics_res = _extract_payload(
                await server.call_tool(
                    "get_soc_executive_metrics",
                    {
                        "timespan": "P7D",
                        "severity": ["High"],
                        "sections": ["soc_overview", "threat_intelligence"],
                    },
                )
            )
            assert metrics_res["data"]["dashboard_name"] == "SOC Executive Dashboard"
            assert "soc_overview" in metrics_res["data"]["sections"]
            assert "threat_intelligence" in metrics_res["data"]["sections"]

            gen_res = _extract_payload(
                await server.call_tool(
                    "generate_soc_executive_workbook",
                    {"output_directory": str(tmp_path), "include_payloads": False},
                )
            )
            assert gen_res["data"]["workbook_display_name"] == "SOC Executive Dashboard"
            assert (tmp_path / "SOC_Executive_Dashboard.workbook.json").is_file()
            assert (tmp_path / "SOC_Executive_Dashboard.arm.json").is_file()

            ready_res = _extract_payload(
                await server.call_tool("check_workbook_publish_readiness", {})
            )
            assert ready_res["data"]["workspace_location"] == "brazilsouth"
            assert ready_res["data"]["arm_workbooks_read_access"] is False
            assert ready_res["data"]["automatic_publish_supported"] is False
            assert ready_res["data"]["required_rbac_role"] == "Workbook Contributor"
    finally:
        await client.close()
