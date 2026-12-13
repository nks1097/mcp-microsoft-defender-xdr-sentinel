"""End-to-end unit tests for MCP server registration, tools, resources, prompts, and services."""

from __future__ import annotations

import json
from typing import Any

import pytest

from mcp_microsoft_security.config import Settings
from mcp_microsoft_security.security.permissions import TOOL_PERMISSIONS
from mcp_microsoft_security.server import build_app_context, create_server
from mcp_microsoft_security.utils.http_client import SecureHttpClient
from tests.conftest import FakeTokenManager
from tests.unit.test_connectors import _build_respx_router

EXPECTED_TOOLS = {
    "get_alerts",
    "get_alert_details",
    "get_incidents",
    "get_incident_details",
    "get_incident_alerts",
    "get_incident_entities",
    "run_advanced_hunting",
    "get_machines",
    "get_machine_details",
    "get_machine_alerts",
    "get_vulnerabilities",
    "get_security_recommendations",
    "get_machine_exposure",
    "get_sentinel_incidents",
    "get_sentinel_incident_details",
    "run_sentinel_query",
    "get_sentinel_tables",
    "get_sentinel_analytics_rules",
    "get_sentinel_entities",
    "get_threat_indicators",
    "get_indicator_details",
    "search_ip_reputation",
    "search_file_hash",
    "search_domain_indicator",
    "correlate_incidents",
    "correlate_indicators",
    "investigate_ip",
    "investigate_hash",
    "investigate_domain",
    "investigate_machine",
    "build_incident_timeline",
    "generate_investigation_summary",
    "validate_soc_dashboard_sources",
    "get_soc_executive_metrics",
    "generate_soc_executive_workbook",
    "check_workbook_publish_readiness",
}


def _extract_tool_payload(call_result: Any) -> dict[str, Any]:
    """Decode FastMCP call_tool return value across SDK shapes."""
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
    raise AssertionError(
        f"Unexpected call_tool result format: {type(call_result)} -> {call_result}"
    )


@pytest.mark.asyncio
async def test_mcp_server_registers_all_tools_resources_and_prompts(
    test_settings: Settings, fake_token_manager: FakeTokenManager
) -> None:
    client = SecureHttpClient(test_settings, fake_token_manager)
    ctx = build_app_context(test_settings, token_manager=fake_token_manager, http_client=client)
    server = create_server(test_settings, app_context=ctx)
    try:
        tools = await server.list_tools()
        tool_names = {t.name for t in tools}
        assert tool_names == EXPECTED_TOOLS
        assert set(TOOL_PERMISSIONS.keys()) == EXPECTED_TOOLS

        resources = await server.list_resources()
        resource_uris = {str(r.uri) for r in resources}
        assert "security://schemas/kql-tables" in resource_uris
        assert "security://schemas/investigation-report" in resource_uris
        assert "security://context/status" in resource_uris
        assert "security://permissions/matrix" in resource_uris

        prompts = await server.list_prompts()
        prompt_names = {p.name for p in prompts}
        assert {
            "soc_incident_triage",
            "soc_threat_hunt_playbook",
            "soc_executive_briefing",
        } <= prompt_names
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_end_to_end_mcp_tool_calls_correlation_and_investigation_summary(
    test_settings: Settings, fake_token_manager: FakeTokenManager
) -> None:
    client = SecureHttpClient(test_settings, fake_token_manager)
    ctx = build_app_context(test_settings, token_manager=fake_token_manager, http_client=client)
    server = create_server(test_settings, app_context=ctx)
    try:
        with _build_respx_router():
            alerts_res = _extract_tool_payload(
                await server.call_tool("get_alerts", {"severity": "high"})
            )
            assert alerts_res["read_only"] is True
            assert alerts_res["data"]["count"] == 1

            corr_res = _extract_tool_payload(
                await server.call_tool("correlate_incidents", {"lookback_hours": 24})
            )
            groups = corr_res["data"]["correlated_groups"]
            assert len(groups) == 1
            assert groups[0]["matched_sentinel_incidents"][0]["correlation_confidence"] == "high"

            ioc_corr = _extract_tool_payload(
                await server.call_tool("correlate_indicators", {"indicator": "203.0.113.45"})
            )
            assert ioc_corr["data"]["total_correlated"] >= 1

            summary_res = _extract_tool_payload(
                await server.call_tool(
                    "generate_investigation_summary", {"incident_id": "inc-1001"}
                )
            )
            report = summary_res["data"]
            required_keys = {
                "executive_summary",
                "incident_identification",
                "severity",
                "involved_entities",
                "indicators_of_compromise",
                "involved_devices",
                "related_events",
                "timeline",
                "confirmed_evidence",
                "analytical_hypotheses_requiring_verification",
                "sources_consulted",
                "information_gaps",
                "investigation_recommendations",
            }
            assert required_keys <= set(report.keys())
            assert report["severity"] == "high"
            assert "203.0.113.45" in report["indicators_of_compromise"]["ip_addresses"]

            ip_inv = _extract_tool_payload(
                await server.call_tool("investigate_ip", {"ip_address": "203.0.113.45"})
            )
            assert ip_inv["data"]["entity_type"] == "ip_address"

            mach_inv = _extract_tool_payload(
                await server.call_tool("investigate_machine", {"machine_id": "mde-dev-01"})
            )
            assert mach_inv["data"]["exposure_summary"]["exposure_level"] == "High"

            # Verify blocked KQL control command returns structured safe error
            blocked = _extract_tool_payload(
                await server.call_tool(
                    "run_advanced_hunting", {"query": ".drop table DeviceEvents"}
                )
            )
            assert blocked["error"] is True
            assert blocked["code"] == "READ_ONLY_VIOLATION"
    finally:
        await client.close()
