"""SOC Investigation service: entity investigations, incident timelines, and structured reports."""

from __future__ import annotations

from typing import Any

from mcp_microsoft_security.connectors.defender_endpoint import DefenderEndpointConnector
from mcp_microsoft_security.connectors.defender_xdr import DefenderXDRConnector
from mcp_microsoft_security.connectors.sentinel import SentinelConnector
from mcp_microsoft_security.connectors.threat_intelligence import ThreatIntelligenceConnector
from mcp_microsoft_security.exceptions import MCPSecurityError, NotFoundError
from mcp_microsoft_security.security.validation import (
    escape_odata_string,
    validate_domain,
    validate_file_hash,
    validate_identifier,
    validate_ip_address,
    validate_timespan,
)


class InvestigationService:
    """Performs multi-source SOC entity investigations, timelines, and analyst summaries."""

    def __init__(
        self,
        defender_xdr: DefenderXDRConnector,
        defender_endpoint: DefenderEndpointConnector,
        sentinel: SentinelConnector,
        threat_intel: ThreatIntelligenceConnector,
    ) -> None:
        self._xdr = defender_xdr
        self._mde = defender_endpoint
        self._sentinel = sentinel
        self._ti = threat_intel

    async def investigate_ip(
        self,
        ip_address: str,
        *,
        timespan: str = "P7D",
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Investigate an IP address across Threat Intelligence, Defender XDR, and Sentinel."""
        ip = validate_ip_address(ip_address)
        ts = validate_timespan(timespan)
        sources_consulted: list[str] = []
        gaps: list[str] = []

        ti_data = await self._ti.search_ip_reputation(ip, correlation_id=correlation_id)
        sources_consulted.append("Microsoft Threat Intelligence (Graph TI & Defender Indicators)")

        hunting_hits: list[dict[str, Any]] = []
        try:
            kql = (
                f"union DeviceNetworkEvents, EmailUrlInfo, IdentityLogonEvents\n"
                f"| where RemoteIP == '{ip}' or IPAddress == '{ip}'\n"
                f"| project Timestamp, DeviceName, AccountUpn, RemoteIP, RemotePort, ActionType\n"
                f"| order by Timestamp desc\n"
                f"| take 50"
            )
            hunt = await self._xdr.run_advanced_hunting(
                kql, timespan=ts, limit=50, correlation_id=correlation_id
            )
            hunting_hits = hunt["results"]
            sources_consulted.append("Defender XDR Advanced Hunting")
        except MCPSecurityError as exc:
            gaps.append(f"Defender XDR Advanced Hunting unavailable: {exc.message}")

        sentinel_hits: list[dict[str, Any]] = []
        try:
            kql_s = (
                f'search in (SecurityAlert, SigninLogs, CommonSecurityLog, SecurityEvent) "{ip}"\n'
                "| project TimeGenerated, $table\n"
                "| summarize EventCount = count() by $table\n"
                "| take 25"
            )
            s_res = await self._sentinel.run_kql(
                kql_s, timespan=ts, limit=25, correlation_id=correlation_id
            )
            sentinel_hits = s_res["tables"][0]["rows"] if s_res["tables"] else []
            sources_consulted.append("Microsoft Sentinel Log Analytics")
        except MCPSecurityError as exc:
            gaps.append(f"Sentinel Log Analytics unavailable: {exc.message}")

        return {
            "entity_type": "ip_address",
            "indicator": ip,
            "timespan": ts,
            "threat_intelligence": ti_data,
            "defender_xdr_hunting_events": hunting_hits,
            "sentinel_table_hits": sentinel_hits,
            "sources_consulted": sources_consulted,
            "information_gaps": gaps,
        }

    async def investigate_hash(
        self,
        file_hash: str,
        *,
        timespan: str = "P7D",
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Investigate a file hash (MD5/SHA1/SHA256) across TI, Defender XDR, and Sentinel."""
        norm_hash, algorithm = validate_file_hash(file_hash)
        ts = validate_timespan(timespan)
        sources_consulted: list[str] = []
        gaps: list[str] = []

        ti_data = await self._ti.search_file_hash(norm_hash, correlation_id=correlation_id)
        sources_consulted.append("Microsoft Threat Intelligence & Defender Indicators")

        hash_col = algorithm
        hunting_hits: list[dict[str, Any]] = []
        try:
            kql = (
                f"union DeviceProcessEvents, DeviceFileEvents\n"
                f"| where {hash_col} =~ '{norm_hash}'\n"
                f"| project Timestamp, DeviceName, FileName, FolderPath, {hash_col}, AccountName\n"
                f"| order by Timestamp desc\n"
                f"| take 50"
            )
            hunt = await self._xdr.run_advanced_hunting(
                kql, timespan=ts, limit=50, correlation_id=correlation_id
            )
            hunting_hits = hunt["results"]
            sources_consulted.append("Defender XDR Advanced Hunting")
        except MCPSecurityError as exc:
            gaps.append(f"Defender XDR Advanced Hunting unavailable: {exc.message}")

        sentinel_hits: list[dict[str, Any]] = []
        try:
            kql_s = (
                f'search in (SecurityAlert, DeviceFileEvents, DeviceProcessEvents) "{norm_hash}"\n'
                "| take 25"
            )
            s_res = await self._sentinel.run_kql(
                kql_s, timespan=ts, limit=25, correlation_id=correlation_id
            )
            sentinel_hits = s_res["tables"][0]["rows"] if s_res["tables"] else []
            sources_consulted.append("Microsoft Sentinel Log Analytics")
        except MCPSecurityError as exc:
            gaps.append(f"Sentinel Log Analytics unavailable: {exc.message}")

        return {
            "entity_type": "file_hash",
            "indicator": norm_hash,
            "hash_algorithm": algorithm,
            "timespan": ts,
            "threat_intelligence": ti_data,
            "defender_xdr_hunting_events": hunting_hits,
            "sentinel_hits": sentinel_hits,
            "sources_consulted": sources_consulted,
            "information_gaps": gaps,
        }

    async def investigate_domain(
        self,
        domain: str,
        *,
        timespan: str = "P7D",
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Investigate a DNS domain across Graph TI, passive DNS, Defender XDR, and Sentinel."""
        norm_domain = validate_domain(domain)
        ts = validate_timespan(timespan)
        sources_consulted: list[str] = []
        gaps: list[str] = []

        ti_data = await self._ti.search_domain_indicator(norm_domain, correlation_id=correlation_id)
        sources_consulted.append("Microsoft Graph Threat Intelligence & Defender Indicators")

        hunting_hits: list[dict[str, Any]] = []
        try:
            kql = (
                f"union DeviceNetworkEvents, DnsEvents, EmailUrlInfo\n"
                f"| where RemoteUrl has '{norm_domain}' or UrlDomain =~ '{norm_domain}'\n"
                f"| take 50"
            )
            hunt = await self._xdr.run_advanced_hunting(
                kql, timespan=ts, limit=50, correlation_id=correlation_id
            )
            hunting_hits = hunt["results"]
            sources_consulted.append("Defender XDR Advanced Hunting")
        except MCPSecurityError as exc:
            gaps.append(f"Defender XDR Advanced Hunting unavailable: {exc.message}")

        sentinel_hits: list[dict[str, Any]] = []
        try:
            kql_s = (
                f'search in (SecurityAlert, DnsEvents, CommonSecurityLog) "{norm_domain}" | take 25'
            )
            s_res = await self._sentinel.run_kql(
                kql_s, timespan=ts, limit=25, correlation_id=correlation_id
            )
            sentinel_hits = s_res["tables"][0]["rows"] if s_res["tables"] else []
            sources_consulted.append("Microsoft Sentinel Log Analytics")
        except MCPSecurityError as exc:
            gaps.append(f"Sentinel Log Analytics unavailable: {exc.message}")

        return {
            "entity_type": "domain",
            "indicator": norm_domain,
            "timespan": ts,
            "threat_intelligence": ti_data,
            "defender_xdr_hunting_events": hunting_hits,
            "sentinel_hits": sentinel_hits,
            "sources_consulted": sources_consulted,
            "information_gaps": gaps,
        }

    async def investigate_machine(
        self,
        machine_id: str,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Compile an endpoint investigation across MDE profile, alerts, vulns, and exposure."""
        safe_id = validate_identifier(machine_id, field_name="machine_id")
        sources_consulted: list[str] = []
        gaps: list[str] = []

        machine: dict[str, Any] = {}
        alerts: list[dict[str, Any]] = []
        vulns: list[dict[str, Any]] = []
        recs: list[dict[str, Any]] = []
        exposure: dict[str, Any] = {}

        try:
            machine = await self._mde.get_machine(safe_id, correlation_id=correlation_id)
            sources_consulted.append("Defender for Endpoint (/api/machines/{id})")
        except MCPSecurityError as exc:
            gaps.append(f"Machine details unavailable: {exc.message}")

        try:
            a_res = await self._mde.get_machine_alerts(
                safe_id, limit=50, correlation_id=correlation_id
            )
            alerts = a_res["alerts"]
            sources_consulted.append("Defender for Endpoint (/api/machines/{id}/alerts)")
        except MCPSecurityError as exc:
            gaps.append(f"Machine alerts unavailable: {exc.message}")

        try:
            v_res = await self._mde.list_vulnerabilities(
                machine_id=safe_id, limit=50, correlation_id=correlation_id
            )
            vulns = v_res["vulnerabilities"]
            sources_consulted.append("Defender for Endpoint (/api/machines/{id}/vulnerabilities)")
        except MCPSecurityError as exc:
            gaps.append(f"Machine vulnerabilities unavailable: {exc.message}")

        try:
            r_res = await self._mde.list_recommendations(
                machine_id=safe_id, limit=50, correlation_id=correlation_id
            )
            recs = r_res["recommendations"]
            sources_consulted.append("Defender for Endpoint (/api/machines/{id}/recommendations)")
        except MCPSecurityError as exc:
            gaps.append(f"Machine recommendations unavailable: {exc.message}")

        try:
            exposure = await self._mde.get_machine_exposure(
                machine_id=safe_id, correlation_id=correlation_id
            )
        except MCPSecurityError as exc:
            gaps.append(f"Exposure score unavailable: {exc.message}")

        return {
            "entity_type": "machine",
            "machine_id": safe_id,
            "machine_profile": machine,
            "active_alerts": alerts,
            "vulnerabilities": vulns,
            "security_recommendations": recs,
            "exposure_summary": exposure.get("machine_exposure", {}),
            "sources_consulted": sources_consulted,
            "information_gaps": gaps,
        }

    async def build_incident_timeline(
        self,
        incident_id: str,
        *,
        source: str = "auto",
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Build a chronological UTC timeline for an incident from XDR and/or Sentinel."""
        safe_id = validate_identifier(incident_id, field_name="incident_id")
        events: list[dict[str, Any]] = []
        sources_consulted: list[str] = []
        gaps: list[str] = []

        xdr_incident: dict[str, Any] | None = None
        xdr_alerts: list[dict[str, Any]] = []
        sentinel_incident: dict[str, Any] | None = None

        if source in {"auto", "defender_xdr"}:
            try:
                xdr_incident = await self._xdr.get_incident(safe_id, correlation_id=correlation_id)
                sources_consulted.append("Defender XDR (/security/incidents/{id})")
                if ts := xdr_incident.get("createdDateTime"):
                    events.append(
                        {
                            "timestamp_utc": ts,
                            "source": "defender_xdr",
                            "event_type": "incident_created",
                            "title": xdr_incident.get("displayName"),
                            "severity": xdr_incident.get("severity"),
                            "details": {
                                "incident_id": safe_id,
                                "status": xdr_incident.get("status"),
                            },
                        }
                    )
                if ts_upd := xdr_incident.get("lastUpdateDateTime"):
                    events.append(
                        {
                            "timestamp_utc": ts_upd,
                            "source": "defender_xdr",
                            "event_type": "incident_updated",
                            "title": xdr_incident.get("displayName"),
                            "severity": xdr_incident.get("severity"),
                            "details": {"status": xdr_incident.get("status")},
                        }
                    )

                a_res = await self._xdr.get_incident_alerts(
                    safe_id, limit=100, correlation_id=correlation_id
                )
                xdr_alerts = a_res["alerts"]
                sources_consulted.append("Defender XDR (/security/alerts_v2)")
                for alert in xdr_alerts:
                    ts_alert = alert.get("createdDateTime") or alert.get("firstActivityDateTime")
                    if ts_alert:
                        events.append(
                            {
                                "timestamp_utc": ts_alert,
                                "source": "defender_xdr_alert",
                                "event_type": "alert_triggered",
                                "title": alert.get("title"),
                                "severity": alert.get("severity"),
                                "details": {
                                    "alert_id": alert.get("id"),
                                    "category": alert.get("category"),
                                    "service_source": alert.get("serviceSource"),
                                    "mitre_techniques": alert.get("mitreTechniques", []),
                                },
                            }
                        )
            except NotFoundError:
                gaps.append(f"Incident '{safe_id}' not found in Defender XDR.")
            except MCPSecurityError as exc:
                gaps.append(f"Defender XDR timeline lookup failed: {exc.message}")

        if source in {"auto", "sentinel"}:
            try:
                s_res = await self._sentinel.get_incident(safe_id, correlation_id=correlation_id)
                sentinel_incident = s_res["incident"]
                sources_consulted.append(f"Microsoft Sentinel ({s_res['source_plane']})")
                props = (
                    sentinel_incident.get("properties")
                    if isinstance(sentinel_incident, dict)
                    else None
                )
                created = (
                    props.get("createdTimeUtc")
                    if isinstance(props, dict)
                    else sentinel_incident.get("CreatedTime")
                )
                title = (
                    props.get("title")
                    if isinstance(props, dict)
                    else sentinel_incident.get("Title")
                )
                sev = (
                    props.get("severity")
                    if isinstance(props, dict)
                    else sentinel_incident.get("Severity")
                )
                if created:
                    events.append(
                        {
                            "timestamp_utc": created,
                            "source": "microsoft_sentinel",
                            "event_type": "sentinel_incident_created",
                            "title": title,
                            "severity": sev,
                            "details": {"incident_id": safe_id},
                        }
                    )
            except NotFoundError:
                gaps.append(f"Incident '{safe_id}' not found in Microsoft Sentinel.")
            except MCPSecurityError as exc:
                gaps.append(f"Sentinel timeline lookup failed: {exc.message}")

        events.sort(key=lambda item: str(item.get("timestamp_utc") or ""))

        return {
            "incident_id": safe_id,
            "event_count": len(events),
            "timeline": events,
            "sources_consulted": sources_consulted,
            "information_gaps": gaps,
        }

    async def generate_investigation_summary(
        self,
        incident_id: str,
        *,
        source: str = "auto",
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Generate a complete, evidence-grounded SOC technical investigation summary."""
        safe_id = validate_identifier(incident_id, field_name="incident_id")
        sources_consulted: list[str] = []
        information_gaps: list[str] = []

        xdr_inc: dict[str, Any] | None = None
        xdr_entities: dict[str, Any] = {}
        xdr_alerts: list[dict[str, Any]] = []
        sentinel_inc: dict[str, Any] | None = None
        sentinel_entities: list[dict[str, Any]] = []

        if source in {"auto", "defender_xdr"}:
            try:
                xdr_inc = await self._xdr.get_incident(safe_id, correlation_id=correlation_id)
                sources_consulted.append("Defender XDR Incident")
                alerts_res = await self._xdr.get_incident_alerts(
                    safe_id, limit=100, correlation_id=correlation_id
                )
                xdr_alerts = alerts_res["alerts"]
                sources_consulted.append("Defender XDR Alerts")
                xdr_entities = await self._xdr.get_incident_entities(
                    safe_id, correlation_id=correlation_id
                )
            except NotFoundError:
                information_gaps.append(f"Incident '{safe_id}' not present in Defender XDR.")
            except MCPSecurityError as exc:
                information_gaps.append(f"Defender XDR query gap: {exc.message}")

        if source in {"auto", "sentinel"}:
            try:
                s_res = await self._sentinel.get_incident(safe_id, correlation_id=correlation_id)
                sentinel_inc = s_res["incident"]
                sources_consulted.append(f"Microsoft Sentinel ({s_res['source_plane']})")
                if self._sentinel.arm_configured:
                    ent_res = await self._sentinel.get_incident_entities(
                        safe_id, correlation_id=correlation_id
                    )
                    sentinel_entities = ent_res.get("entities", [])
                    sources_consulted.append("Microsoft Sentinel Incident Entities")
            except NotFoundError:
                information_gaps.append(f"Incident '{safe_id}' not present in Microsoft Sentinel.")
            except MCPSecurityError as exc:
                information_gaps.append(f"Sentinel query gap: {exc.message}")

        timeline_res = await self.build_incident_timeline(
            safe_id, source=source, correlation_id=correlation_id
        )

        # Derive verified facts without overstating hypotheses
        title = (
            (xdr_inc or {}).get("displayName")
            or _get_sentinel_prop(sentinel_inc, "title", "Title")
            or f"Incident {safe_id}"
        )
        severity = (
            (xdr_inc or {}).get("severity")
            or _get_sentinel_prop(sentinel_inc, "severity", "Severity")
            or "unknown"
        )
        status = (
            (xdr_inc or {}).get("status")
            or _get_sentinel_prop(sentinel_inc, "status", "Status")
            or "unknown"
        )

        ent_buckets = xdr_entities.get("entities", {}) if isinstance(xdr_entities, dict) else {}
        devices = ent_buckets.get("devices", [])
        ips = [
            item.get("ipAddress") for item in ent_buckets.get("ips", []) if item.get("ipAddress")
        ]
        files = ent_buckets.get("files", [])
        urls = [item.get("url") for item in ent_buckets.get("urls", []) if item.get("url")]

        mitre_techniques = sorted(
            {str(tech) for alert in xdr_alerts for tech in (alert.get("mitreTechniques") or [])}
        )

        confirmed_evidence = [
            {
                "alert_id": a.get("id"),
                "title": a.get("title"),
                "severity": a.get("severity"),
                "service_source": a.get("serviceSource"),
                "created_utc": a.get("createdDateTime"),
                "mitre_techniques": a.get("mitreTechniques", []),
            }
            for a in xdr_alerts
        ]

        # Enrich up to 3 observed IPs via Threat Intelligence
        ti_observations: list[dict[str, Any]] = []
        for ip_val in ips[:3]:
            try:
                ti_res = await self._ti.search_ip_reputation(
                    str(ip_val), correlation_id=correlation_id
                )
                ti_observations.append(ti_res)
            except MCPSecurityError as exc:
                information_gaps.append(f"TI enrichment skipped for {ip_val}: {exc.message}")
        if ti_observations:
            sources_consulted.append("Microsoft Threat Intelligence")

        recommendations = _build_investigation_recommendations(
            ips=ips,
            devices=devices,
            files=files,
            mitre_techniques=mitre_techniques,
            gaps=information_gaps,
        )

        exec_summary = (
            f"Read-only SOC technical summary for incident '{title}' (ID: {safe_id}). "
            f"Observed severity: {severity}; status: {status}. "
            f"Collected {len(xdr_alerts)} Defender XDR alert(s), "
            f"{len(timeline_res['timeline'])} timeline event(s), and "
            f"{len(ips)} IP / {len(devices)} device / {len(files)} file evidence item(s)."
        )

        return {
            "executive_summary": exec_summary,
            "incident_identification": {
                "incident_id": safe_id,
                "title": title,
                "status": status,
                "defender_xdr_url": (xdr_inc or {}).get("incidentWebUrl"),
            },
            "severity": severity,
            "involved_entities": {
                "defender_xdr_entities": ent_buckets,
                "sentinel_entities": sentinel_entities,
            },
            "indicators_of_compromise": {
                "ip_addresses": ips,
                "urls": urls,
                "files": files,
                "threat_intelligence_enrichment": ti_observations,
            },
            "involved_devices": devices,
            "related_events": {
                "defender_xdr_alerts_count": len(xdr_alerts),
                "mitre_techniques_observed": mitre_techniques,
            },
            "timeline": timeline_res["timeline"],
            "confirmed_evidence": confirmed_evidence,
            "analytical_hypotheses_requiring_verification": (
                [
                    f"Alerts reference MITRE ATT&CK technique(s) {', '.join(mitre_techniques)}; "
                    "verify telemetry in raw process/network logs before confirming intent."
                ]
                if mitre_techniques
                else [
                    "No MITRE ATT&CK techniques tagged on retrieved alerts; review raw logs to "
                    "determine root cause and scope."
                ]
            ),
            "sources_consulted": sorted(set(sources_consulted)),
            "information_gaps": information_gaps + timeline_res.get("information_gaps", []),
            "investigation_recommendations": recommendations,
        }


def _get_sentinel_prop(inc: dict[str, Any] | None, arm_key: str, kql_key: str) -> Any:
    if not isinstance(inc, dict):
        return None
    props = inc.get("properties")
    if isinstance(props, dict) and arm_key in props:
        return props[arm_key]
    return inc.get(kql_key)


def _build_investigation_recommendations(
    *,
    ips: list[Any],
    devices: list[Any],
    files: list[Any],
    mitre_techniques: list[str],
    gaps: list[str],
) -> list[str]:
    recs: list[str] = []
    if devices:
        recs.append(
            "Inspect endpoint posture, active alerts, and vulnerabilities using "
            "`investigate_machine` for each involved device."
        )
    if ips:
        recs.append(
            "Run `investigate_ip` and Sentinel network/sign-in KQL queries for observed IP "
            "addresses to identify lateral movement or external C2 communication."
        )
    if files:
        recs.append(
            "Check file hashes with `investigate_hash` across DeviceProcessEvents and "
            "DeviceFileEvents to verify execution scope."
        )
    if mitre_techniques:
        recs.append(
            f"Hunt for related behaviors matching MITRE techniques ({', '.join(mitre_techniques)}) "
            "using `run_advanced_hunting`."
        )
    if gaps:
        recs.append(
            "Resolve reported information gaps (missing permissions or workspace coordinates) "
            "to ensure complete cross-platform visibility."
        )
    if not recs:
        recs.append(
            "Run targeted KQL queries in Sentinel (`run_sentinel_query`) and Defender XDR "
            "(`run_advanced_hunting`) around the incident timestamp."
        )
    return recs


def build_device_hunting_kql(device_name: str) -> str:
    """Helper to generate a safe read-only KQL query for a hostname."""
    escaped = escape_odata_string(device_name)
    return f"DeviceEvents\n| where DeviceName =~ '{escaped}'\n| order by Timestamp desc\n| take 50"
