# MCP Tools Catalog (32 Tools)

All tools return a standardized JSON envelope containing:
- `tool`, `correlation_id`, `retrieved_at_utc`, `read_only: true`
- `data_trust: "untrusted_external_data"` and `security_notice`
- `sources`: Microsoft endpoints queried
- `data`: sanitized response payload

---

## Microsoft Defender XDR (`tools/alerts.py`, `tools/incidents.py`, `tools/hunting.py`)
1. **`get_alerts(severity?, status?, start_date?, end_date?, limit=50)`** — `GET /security/alerts_v2`
2. **`get_alert_details(alert_id)`** — `GET /security/alerts_v2/{alertId}`
3. **`get_incidents(status?, severity?, start_date?, end_date?, limit=50)`** — `GET /security/incidents`
4. **`get_incident_details(incident_id)`** — `GET /security/incidents/{incidentId}`
5. **`get_incident_alerts(incident_id, limit=50)`** — `GET /security/alerts_v2` filtered by `incidentId`
6. **`get_incident_entities(incident_id)`** — Aggregates categorized `evidence` (IPs, devices, users, files, URLs, processes)
7. **`run_advanced_hunting(query, timespan?, limit?)`** — `POST /security/runHuntingQuery` (strictly read-only KQL)

## Microsoft Defender for Endpoint (`tools/machines.py`, `tools/vulnerabilities.py`, `tools/recommendations.py`)
8. **`get_machines(machine_id?, health_status?, risk_score?, limit=50)`** — `GET /api/machines`
9. **`get_machine_details(machine_id)`** — `GET /api/machines/{id}`
10. **`get_machine_alerts(machine_id, limit=50)`** — `GET /api/machines/{id}/alerts`
11. **`get_vulnerabilities(machine_id?, severity?, limit=50)`** — `GET /api/machines/{id}/vulnerabilities` or `/api/vulnerabilities/machinesVulnerabilities`
12. **`get_security_recommendations(machine_id?, severity?, limit=50)`** — `GET /api/machines/{id}/recommendations` or `/api/recommendations`
13. **`get_machine_exposure(machine_id?)`** — `GET /api/exposureScore/ByMachineGroups` + machine `exposureLevel`/`riskScore`

## Microsoft Sentinel & Log Analytics (`tools/sentinel_incidents.py`, `tools/sentinel_kql.py`)
14. **`get_sentinel_incidents(severity?, status?, start_date?, end_date?, limit=50)`** — ARM `Microsoft.SecurityInsights/incidents` (or `SecurityIncident` KQL fallback when ARM RG/Name are unset)
15. **`get_sentinel_incident_details(incident_id)`** — ARM incident details or KQL fallback
16. **`run_sentinel_query(query, timespan="P1D", limit?)`** — `POST https://api.loganalytics.azure.com/v1/workspaces/{id}/query`
17. **`get_sentinel_tables()`** — `GET https://api.loganalytics.azure.com/v1/workspaces/{id}/metadata`
18. **`get_sentinel_analytics_rules(limit=50)`** — ARM `GET .../alertRules` (requires ARM config & `Microsoft Sentinel Reader`)
19. **`get_sentinel_entities(incident_id)`** — ARM `POST .../incidents/{id}/entities` (requires ARM config & `Microsoft Sentinel Reader`)

## Threat Intelligence (`tools/threat_intelligence.py`)
20. **`get_threat_indicators(indicator_type?, limit=50)`** — MDE `/api/indicators` + Graph `/security/threatIntelligence/articles`
21. **`get_indicator_details(indicator_id)`** — MDE indicator or Graph `articleIndicators`
22. **`search_ip_reputation(ip_address)`** — Graph TI `hosts/{ip}`, `reputation`, `passiveDnsReverse` + MDE indicators
23. **`search_file_hash(file_hash)`** — MDE custom indicators + Graph `alerts_v2` evidence match (see limitation below)
24. **`search_domain_indicator(domain)`** — Graph TI `hosts/{domain}`, `reputation`, `passiveDns` + MDE indicators

> **API & Licensing Limitations:**
> - Graph `/security/threatIntelligence` requires an active Microsoft Defender XDR or Sentinel license and `ThreatIntelligence.Read.All`.
> - Microsoft Graph TI does not expose a standalone public file-hash reputation endpoint equivalent to VirusTotal; `search_file_hash` checks tenant MDE indicators and XDR alert evidence and never fabricates verdicts.

## Correlation & SOC Investigation (`tools/correlation.py`, `tools/investigation.py`)
25. **`correlate_incidents(incident_id?, lookback_hours=72, limit=30)`** — Links Defender XDR and Sentinel incidents by `providerIncidentId` and title similarity
26. **`correlate_indicators(indicator?, lookback_hours=72, limit=30)`** — Cross-references IOCs across XDR alerts, MDE indicators, and Sentinel logs
27. **`investigate_ip(ip_address, timespan="P7D")`** — Multi-source IP investigation (TI + Advanced Hunting + Sentinel)
28. **`investigate_hash(file_hash, timespan="P7D")`** — Multi-source hash investigation
29. **`investigate_domain(domain, timespan="P7D")`** — Multi-source domain & passive DNS investigation
30. **`investigate_machine(machine_id)`** — Full endpoint posture, alerts, vulnerabilities, recommendations, exposure
31. **`build_incident_timeline(incident_id, source="auto")`** — Chronological UTC timeline across XDR and Sentinel
32. **`generate_investigation_summary(incident_id, source="auto")`** — Full 12-section SOC technical report distinguishing confirmed evidence from analytical hypotheses
