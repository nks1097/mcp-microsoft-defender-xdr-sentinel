"""Cross-platform SOC correlation across Defender XDR, Defender for Endpoint, Sentinel, and TI."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from mcp_microsoft_security.connectors.defender_endpoint import DefenderEndpointConnector
from mcp_microsoft_security.connectors.defender_xdr import DefenderXDRConnector
from mcp_microsoft_security.connectors.sentinel import SentinelConnector
from mcp_microsoft_security.connectors.threat_intelligence import ThreatIntelligenceConnector
from mcp_microsoft_security.exceptions import MCPSecurityError
from mcp_microsoft_security.security.validation import validate_limit


def _extract_sentinel_fields(raw_inc: dict[str, Any]) -> dict[str, Any]:
    """Normalize ARM and Log Analytics SecurityIncident records."""
    props = raw_inc.get("properties")
    if isinstance(props, dict):
        add_data = props.get("additionalData") or {}
        return {
            "id": raw_inc.get("name") or raw_inc.get("id"),
            "incident_number": props.get("incidentNumber"),
            "title": props.get("title"),
            "severity": props.get("severity"),
            "status": props.get("status"),
            "created_time": props.get("createdTimeUtc"),
            "provider_incident_id": str(
                props.get("providerIncidentId") or add_data.get("providerIncidentId") or ""
            ),
            "alert_product_names": add_data.get("alertProductNames", []),
            "tactics": add_data.get("tactics", []),
        }
    return {
        "id": raw_inc.get("IncidentName") or str(raw_inc.get("IncidentNumber", "")),
        "incident_number": raw_inc.get("IncidentNumber"),
        "title": raw_inc.get("Title"),
        "severity": raw_inc.get("Severity"),
        "status": raw_inc.get("Status"),
        "created_time": raw_inc.get("CreatedTime"),
        "provider_incident_id": str(raw_inc.get("ProviderIncidentId") or ""),
        "alert_product_names": [],
        "tactics": [],
    }


def _collect_text_tokens(obj: Any) -> set[str]:
    """Extract normalized lowercase token fragments from alert/incident payloads for matching."""
    tokens: set[str] = set()
    if isinstance(obj, str):
        for part in obj.replace(",", " ").split():
            cleaned = part.strip("[](){}'\".").lower()
            if len(cleaned) >= 4:
                tokens.add(cleaned)
    elif isinstance(obj, dict):
        for val in obj.values():
            tokens.update(_collect_text_tokens(val))
    elif isinstance(obj, list):
        for item in obj:
            tokens.update(_collect_text_tokens(item))
    return tokens


class CorrelationService:
    """Correlates incidents and IOCs across Microsoft Defender XDR, MDE, Sentinel, and TI."""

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

    async def correlate_incidents(
        self,
        *,
        incident_id: str | None = None,
        lookback_hours: int = 72,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Correlate Defender XDR incidents with Microsoft Sentinel incidents."""
        cap = validate_limit(limit, default=30, maximum=100)
        since_iso = (
            datetime.now(UTC) - timedelta(hours=max(1, min(lookback_hours, 2160)))
        ).strftime("%Y-%m-%dT%H:%M:%SZ")

        xdr_incidents: list[dict[str, Any]] = []
        sentinel_incidents: list[dict[str, Any]] = []
        sources_consulted: list[str] = []
        information_gaps: list[str] = []

        try:
            if incident_id:
                inc = await self._xdr.get_incident(incident_id, correlation_id=correlation_id)
                xdr_incidents = [inc]
            else:
                res = await self._xdr.list_incidents(
                    start_date=since_iso,
                    limit=cap,
                    correlation_id=correlation_id,
                )
                xdr_incidents = res["incidents"]
            sources_consulted.append("Microsoft Defender XDR (/security/incidents)")
        except MCPSecurityError as exc:
            information_gaps.append(f"Defender XDR unavailable: {exc.message}")

        try:
            s_res = await self._sentinel.list_incidents(
                start_date=since_iso,
                limit=cap,
                correlation_id=correlation_id,
            )
            sentinel_incidents = [_extract_sentinel_fields(item) for item in s_res["incidents"]]
            sources_consulted.append(f"Microsoft Sentinel ({s_res.get('source_plane', 'unknown')})")
        except MCPSecurityError as exc:
            information_gaps.append(f"Microsoft Sentinel unavailable: {exc.message}")

        correlations: list[dict[str, Any]] = []
        for xdr in xdr_incidents:
            xdr_id = str(xdr.get("id", ""))
            xdr_title = str(xdr.get("displayName", "")).strip().lower()
            xdr_tokens = _collect_text_tokens(xdr.get("displayName", ""))
            matched_sentinel: list[dict[str, Any]] = []

            for s_inc in sentinel_incidents:
                reasons: list[str] = []
                confidence = "low"

                if s_inc["provider_incident_id"] and s_inc["provider_incident_id"] == xdr_id:
                    reasons.append("exact_provider_incident_id_match")
                    confidence = "high"

                s_title = str(s_inc.get("title") or "").strip().lower()
                if (
                    xdr_title
                    and s_title
                    and (xdr_title == s_title or xdr_title in s_title or s_title in xdr_title)
                ):
                    reasons.append("title_similarity")
                    if confidence != "high":
                        confidence = "medium"

                s_tokens = _collect_text_tokens(s_inc.get("title", ""))
                shared_tokens = sorted(xdr_tokens & s_tokens)
                if len(shared_tokens) >= 2:
                    reasons.append(f"shared_title_keywords:{','.join(shared_tokens[:5])}")

                if reasons:
                    matched_sentinel.append(
                        {
                            "sentinel_incident": s_inc,
                            "correlation_confidence": confidence,
                            "matching_signals": reasons,
                        }
                    )

            if matched_sentinel or incident_id:
                correlations.append(
                    {
                        "defender_xdr_incident": {
                            "id": xdr_id,
                            "displayName": xdr.get("displayName"),
                            "severity": xdr.get("severity"),
                            "status": xdr.get("status"),
                            "createdDateTime": xdr.get("createdDateTime"),
                        },
                        "matched_sentinel_incidents": matched_sentinel,
                        "match_count": len(matched_sentinel),
                    }
                )

        return {
            "lookback_hours": lookback_hours,
            "xdr_incidents_evaluated": len(xdr_incidents),
            "sentinel_incidents_evaluated": len(sentinel_incidents),
            "correlated_groups": correlations,
            "sources_consulted": sources_consulted,
            "information_gaps": information_gaps,
            "analytical_note": (
                "Correlations based on title or keyword overlap without an exact "
                "providerIncidentId match represent potential links requiring verification."
            ),
        }

    async def correlate_indicators(
        self,
        *,
        indicator: str | None = None,
        lookback_hours: int = 72,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Cross-reference IOCs across alerts, incidents, Defender indicators, and endpoints."""
        cap = validate_limit(limit, default=30, maximum=100)
        since_iso = (
            datetime.now(UTC) - timedelta(hours=max(1, min(lookback_hours, 2160)))
        ).strftime("%Y-%m-%dT%H:%M:%SZ")

        sources_consulted: list[str] = []
        information_gaps: list[str] = []
        indicator_hits: dict[str, dict[str, Any]] = {}

        def _register_hit(ioc_val: str, ioc_type: str, source_name: str, ref: Any) -> None:
            key = f"{ioc_type}:{ioc_val.lower()}"
            entry = indicator_hits.setdefault(
                key,
                {
                    "indicator": ioc_val,
                    "type": ioc_type,
                    "occurrences": [],
                    "distinct_sources": set(),
                },
            )
            entry["occurrences"].append({"source": source_name, "reference": ref})
            entry["distinct_sources"].add(source_name)

        # 1. Defender XDR Alerts & Evidence
        try:
            alerts_res = await self._xdr.list_alerts(
                start_date=since_iso,
                limit=cap,
                correlation_id=correlation_id,
            )
            sources_consulted.append("Microsoft Defender XDR (/security/alerts_v2)")
            for alert in alerts_res["alerts"]:
                alert_ref = {
                    "alert_id": alert.get("id"),
                    "incident_id": alert.get("incidentId"),
                    "title": alert.get("title"),
                    "severity": alert.get("severity"),
                }
                for ev in alert.get("evidence", []) or []:
                    if not isinstance(ev, dict):
                        continue
                    for val, kind in _extract_iocs_from_evidence(ev):
                        if indicator and indicator.lower() not in val.lower():
                            continue
                        _register_hit(val, kind, "defender_xdr_alert", alert_ref)
        except MCPSecurityError as exc:
            information_gaps.append(f"Defender XDR alerts unavailable: {exc.message}")

        # 2. Defender for Endpoint Custom TI Indicators
        try:
            ti_res = await self._mde.list_indicators(limit=cap, correlation_id=correlation_id)
            sources_consulted.append("Defender for Endpoint (/api/indicators)")
            for ind in ti_res["indicators"]:
                val = str(ind.get("indicatorValue", ""))
                kind = str(ind.get("indicatorType", "unknown"))
                if not val or (indicator and indicator.lower() not in val.lower()):
                    continue
                _register_hit(
                    val,
                    kind,
                    "defender_ti_indicator",
                    {
                        "id": ind.get("id"),
                        "action": ind.get("action"),
                        "severity": ind.get("severity"),
                        "title": ind.get("title"),
                    },
                )
        except MCPSecurityError as exc:
            information_gaps.append(f"Defender custom indicators unavailable: {exc.message}")

        # 3. Sentinel Log Analytics indicator search if specific indicator provided
        if indicator:
            try:
                esc = indicator.replace("'", "''")
                kql = (
                    "search in (SecurityAlert, SecurityIncident, ThreatIntelligenceIndicator) "
                    f'"{esc}" | take {cap}'
                )
                s_res = await self._sentinel.run_kql(
                    kql,
                    timespan=f"PT{max(1, min(lookback_hours, 2160))}H",
                    limit=cap,
                    correlation_id=correlation_id,
                )
                sources_consulted.append("Microsoft Sentinel Log Analytics (search)")
                rows = s_res["tables"][0]["rows"] if s_res["tables"] else []
                for row in rows[:20]:
                    _register_hit(
                        indicator,
                        "searched_ioc",
                        "sentinel_log_analytics",
                        {
                            "table": row.get("$table"),
                            "time_generated": row.get("TimeGenerated"),
                        },
                    )
            except MCPSecurityError as exc:
                information_gaps.append(f"Sentinel Log Analytics search unavailable: {exc.message}")

        correlated_list = []
        for entry in indicator_hits.values():
            sources_set = sorted(entry["distinct_sources"])
            if indicator or len(entry["occurrences"]) > 1 or len(sources_set) > 1:
                correlated_list.append(
                    {
                        "indicator": entry["indicator"],
                        "type": entry["type"],
                        "occurrence_count": len(entry["occurrences"]),
                        "sources": sources_set,
                        "occurrences": entry["occurrences"][:25],
                    }
                )

        correlated_list.sort(key=lambda x: x["occurrence_count"], reverse=True)
        return {
            "filter_indicator": indicator,
            "lookback_hours": lookback_hours,
            "shared_indicators": correlated_list[:cap],
            "total_correlated": len(correlated_list),
            "sources_consulted": sources_consulted,
            "information_gaps": information_gaps,
        }


def _extract_iocs_from_evidence(ev: dict[str, Any]) -> list[tuple[str, str]]:
    """Pull IP, file hash, domain/URL, and device names from Graph alerts_v2 evidence."""
    found: list[tuple[str, str]] = []
    if ip := ev.get("ipAddress"):
        found.append((str(ip), "ip_address"))
    if url := ev.get("url"):
        found.append((str(url), "url"))
    if dns := ev.get("deviceDnsName"):
        found.append((str(dns), "hostname"))
    if host := ev.get("hostName"):
        found.append((str(host), "domain"))
    file_details = ev.get("fileDetails")
    if isinstance(file_details, dict):
        for hash_key in ("sha256", "sha1", "md5"):
            if hval := file_details.get(hash_key):
                found.append((str(hval), f"file_{hash_key}"))
    return found
