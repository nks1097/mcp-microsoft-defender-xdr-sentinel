"""Unit tests for all six Microsoft Security API connectors using mocked HTTP responses."""

from __future__ import annotations

import pytest
import respx

from mcp_microsoft_security.config import Settings
from mcp_microsoft_security.exceptions import ConfigurationError, ReadOnlyViolationError
from mcp_microsoft_security.server import build_app_context
from mcp_microsoft_security.utils.http_client import SecureHttpClient
from tests.conftest import FakeTokenManager
from tests.fixtures import microsoft_payloads as fx


def _build_respx_router() -> respx.MockRouter:
    router = respx.mock(assert_all_called=False)
    # Graph Defender XDR
    router.get("https://graph.microsoft.com/v1.0/security/alerts_v2").respond(
        200, json=fx.GRAPH_ALERTS_V2
    )
    router.get("https://graph.microsoft.com/v1.0/security/alerts_v2/alert-001").respond(
        200, json=fx.GRAPH_ALERTS_V2["value"][0]
    )
    router.get("https://graph.microsoft.com/v1.0/security/incidents").respond(
        200, json=fx.GRAPH_INCIDENTS
    )
    router.get("https://graph.microsoft.com/v1.0/security/incidents/inc-1001").respond(
        200, json=fx.GRAPH_INCIDENTS["value"][0]
    )
    router.post("https://graph.microsoft.com/v1.0/security/runHuntingQuery").respond(
        200, json=fx.GRAPH_HUNTING_RESULT
    )

    # Defender for Endpoint (default securitycenter audience)
    router.get("https://api.securitycenter.microsoft.com/api/machines").respond(
        200, json=fx.MDE_MACHINES
    )
    router.get("https://api.securitycenter.microsoft.com/api/machines/mde-dev-01").respond(
        200, json=fx.MDE_MACHINES["value"][0]
    )
    router.get("https://api.securitycenter.microsoft.com/api/machines/mde-dev-01/alerts").respond(
        200, json={"value": [{"id": "mde-alert-1", "title": "Suspicious script"}]}
    )
    router.get(
        "https://api.securitycenter.microsoft.com/api/machines/mde-dev-01/vulnerabilities"
    ).respond(200, json=fx.MDE_VULNERABILITIES)
    router.get(
        "https://api.securitycenter.microsoft.com/api/vulnerabilities/machinesVulnerabilities"
    ).respond(200, json=fx.MDE_VULNERABILITIES)
    router.get(
        "https://api.securitycenter.microsoft.com/api/machines/mde-dev-01/recommendations"
    ).respond(200, json=fx.MDE_RECOMMENDATIONS)
    router.get("https://api.securitycenter.microsoft.com/api/recommendations").respond(
        200, json=fx.MDE_RECOMMENDATIONS
    )
    router.get(
        "https://api.securitycenter.microsoft.com/api/exposureScore/ByMachineGroups"
    ).respond(200, json=fx.MDE_EXPOSURE_GROUPS)
    router.get("https://api.securitycenter.microsoft.com/api/indicators").respond(
        200, json=fx.MDE_INDICATORS
    )
    router.get("https://api.securitycenter.microsoft.com/api/indicators/ind-500").respond(
        200, json=fx.MDE_INDICATORS["value"][0]
    )

    # Azure Monitor Log Analytics
    router.post(
        "https://api.loganalytics.azure.com/v1/workspaces/44444444-4444-4444-4444-444444444444/query"
    ).respond(200, json=fx.LOG_ANALYTICS_QUERY_RESPONSE)
    router.get(
        "https://api.loganalytics.azure.com/v1/workspaces/44444444-4444-4444-4444-444444444444/metadata"
    ).respond(200, json=fx.LOG_ANALYTICS_METADATA)

    # Sentinel ARM
    arm_prefix = (
        "https://management.azure.com/subscriptions/33333333-3333-3333-3333-333333333333"
        "/resourceGroups/rg-secops-prod/providers/Microsoft.OperationalInsights"
        "/workspaces/law-sentinel-prod/providers/Microsoft.SecurityInsights"
    )
    router.get(f"{arm_prefix}/incidents").respond(200, json=fx.SENTINEL_ARM_INCIDENTS)
    router.get(f"{arm_prefix}/incidents/sent-1").respond(
        200, json=fx.SENTINEL_ARM_INCIDENTS["value"][0]
    )
    router.get(f"{arm_prefix}/incidents/inc-1001").respond(
        404, json={"error": {"code": "NotFound", "message": "Incident not found in Sentinel"}}
    )
    router.post(f"{arm_prefix}/incidents/sent-1/entities").respond(200, json=fx.SENTINEL_ENTITIES)
    router.get(f"{arm_prefix}/alertRules").respond(200, json=fx.SENTINEL_ALERT_RULES)

    # Graph Threat Intelligence
    router.get("https://graph.microsoft.com/v1.0/security/threatIntelligence/articles").respond(
        200, json=fx.GRAPH_TI_ARTICLES
    )
    router.get(
        "https://graph.microsoft.com/v1.0/security/threatIntelligence/hosts/203.0.113.45"
    ).respond(200, json=fx.GRAPH_TI_HOST)
    router.get(
        "https://graph.microsoft.com/v1.0/security/threatIntelligence/hosts/203.0.113.45/reputation"
    ).respond(200, json=fx.GRAPH_TI_REPUTATION)
    router.get(
        "https://graph.microsoft.com/v1.0/security/threatIntelligence/hosts/203.0.113.45/passiveDnsReverse"
    ).respond(200, json=fx.GRAPH_TI_PASSIVE_DNS)
    router.get(
        "https://graph.microsoft.com/v1.0/security/threatIntelligence/hosts/bad-c2.example.com"
    ).respond(200, json=fx.GRAPH_TI_HOST)
    router.get(
        "https://graph.microsoft.com/v1.0/security/threatIntelligence/hosts/bad-c2.example.com/reputation"
    ).respond(200, json=fx.GRAPH_TI_REPUTATION)
    router.get(
        "https://graph.microsoft.com/v1.0/security/threatIntelligence/hosts/bad-c2.example.com/passiveDns"
    ).respond(200, json=fx.GRAPH_TI_PASSIVE_DNS)
    return router


@pytest.mark.asyncio
async def test_defender_xdr_connector(
    test_settings: Settings, fake_token_manager: FakeTokenManager
) -> None:
    client = SecureHttpClient(test_settings, fake_token_manager)
    ctx = build_app_context(test_settings, token_manager=fake_token_manager, http_client=client)
    try:
        with _build_respx_router():
            alerts = await ctx.defender_xdr.list_alerts(severity="high")
            assert alerts["count"] == 1
            alert = await ctx.defender_xdr.get_alert("alert-001")
            assert alert["id"] == "alert-001"
            entities = await ctx.defender_xdr.get_incident_entities("inc-1001")
            assert entities["entity_count"] == 4
            assert len(entities["entities"]["ips"]) == 1

            hunt = await ctx.defender_xdr.run_advanced_hunting(
                "DeviceNetworkEvents", timespan="P1D"
            )
            assert hunt["row_count"] == 1
            assert "| take " in hunt["query_executed"]

            with pytest.raises(ReadOnlyViolationError):
                await ctx.defender_xdr.run_advanced_hunting(".drop table Foo")
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_defender_endpoint_connector(
    test_settings: Settings, fake_token_manager: FakeTokenManager
) -> None:
    client = SecureHttpClient(test_settings, fake_token_manager)
    ctx = build_app_context(test_settings, token_manager=fake_token_manager, http_client=client)
    try:
        with _build_respx_router():
            machines = await ctx.defender_endpoint.list_machines(risk_score="High")
            assert machines["count"] == 1
            vulns = await ctx.defender_endpoint.list_vulnerabilities(
                machine_id="mde-dev-01", severity="Critical"
            )
            assert vulns["count"] == 1
            recs = await ctx.defender_endpoint.list_recommendations(machine_id="mde-dev-01")
            assert recs["count"] == 1
            exp = await ctx.defender_endpoint.get_machine_exposure(machine_id="mde-dev-01")
            assert exp["machine_exposure"]["exposure_level"] == "High"
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_sentinel_and_log_analytics_connectors(
    test_settings: Settings, fake_token_manager: FakeTokenManager
) -> None:
    client = SecureHttpClient(test_settings, fake_token_manager)
    ctx = build_app_context(test_settings, token_manager=fake_token_manager, http_client=client)
    try:
        with _build_respx_router():
            incidents = await ctx.sentinel.list_incidents(severity="High", status="Active")
            assert incidents["source_plane"] == "azure_resource_manager"
            assert incidents["count"] == 1
            entities = await ctx.sentinel.get_incident_entities("sent-1")
            assert entities["entity_count"] == 1
            rules = await ctx.sentinel.list_analytics_rules()
            assert rules["count"] == 1
            kql = await ctx.sentinel.run_kql("SecurityAlert | summarize count() by $table")
            assert kql["row_count"] == 1
            tables = await ctx.sentinel.get_tables()
            assert tables["table_count"] == 1
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_sentinel_requires_workspace_id_for_kql(
    fake_token_manager: FakeTokenManager,
) -> None:
    cfg = Settings(_env_file=None)
    client = SecureHttpClient(cfg, fake_token_manager)
    ctx = build_app_context(cfg, token_manager=fake_token_manager, http_client=client)
    try:
        with pytest.raises(ConfigurationError, match="SENTINEL_WORKSPACE_ID"):
            await ctx.log_analytics.run_query("SecurityIncident | take 5")
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_threat_intelligence_connector_handles_partial_errors(
    test_settings: Settings, fake_token_manager: FakeTokenManager
) -> None:
    client = SecureHttpClient(test_settings, fake_token_manager)
    ctx = build_app_context(test_settings, token_manager=fake_token_manager, http_client=client)
    try:
        with _build_respx_router() as router:
            # Simulate missing Ti.Read.All on MDE while Graph TI still works
            router.get("https://api.securitycenter.microsoft.com/api/indicators").respond(403)
            ip_rep = await ctx.threat_intelligence.search_ip_reputation("203.0.113.45")
            assert ip_rep["graph_reputation"]["classification"] == "malicious"
            assert len(ip_rep["passive_dns_reverse"]) == 1
            assert any(err["source"] == "defender_indicators" for err in ip_rep["source_errors"])

            domain_rep = await ctx.threat_intelligence.search_domain_indicator("bad-c2.example.com")
            assert domain_rep["graph_host"] is not None

            hash_res = await ctx.threat_intelligence.search_file_hash("a" * 64)
            assert hash_res["hash_algorithm"] == "SHA256"
            assert len(hash_res["graph_related_alerts"]) == 1
    finally:
        await client.close()
