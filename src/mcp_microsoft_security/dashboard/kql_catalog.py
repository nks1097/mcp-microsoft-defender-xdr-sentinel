"""Validated, source-separated read-only KQL catalog for SOC Executive Dashboard."""

from __future__ import annotations

from mcp_microsoft_security.dashboard.models import DashboardSectionId, KQLQuerySpec
from mcp_microsoft_security.exceptions import ValidationError
from mcp_microsoft_security.security.validation import validate_kql_query

_ALLOWED_SEVERITIES = {"Critical", "High", "Medium", "Low", "Informational"}

# ==============================================================================
# 1. MICROSOFT SENTINEL / LOG ANALYTICS WORKBOOK & MCP QUERIES (queryType: 0)
#    Strictly validated against Microsoft Sentinel Log Analytics schema.
# ==============================================================================

SENTINEL_DASHBOARD_QUERIES: tuple[KQLQuerySpec, ...] = (
    # --- Section 1: SOC Overview ------------------------------------------------
    KQLQuerySpec(
        id="sentinel_overview_incident_kpis",
        title="SOC Incident KPIs",
        section="soc_overview",
        source="sentinel_log_analytics",
        visualization="tiles",
        description="Total de incidentes, incidentes ativos/novos e incidentes High/Critical.",
        required_tables=("SecurityIncident",),
        required_columns={
            "SecurityIncident": ("TimeGenerated", "IncidentNumber", "Severity", "Status"),
        },
        supports_severity_filter=True,
        severity_column="Severity",
        kql_template=(
            "SecurityIncident\n"
            "| summarize arg_max(TimeGenerated, *) by IncidentNumber\n"
            "{severity_filter}"
            "| summarize\n"
            "    TotalIncidents = count(),\n"
            "    ActiveIncidents = countif(Status in ('New', 'Active')),\n"
            "    ClosedIncidents = countif(Status == 'Closed'),\n"
            "    HighSeverityIncidents = countif(Severity in ('High', 'Critical'))\n"
            "| take 10"
        ),
        workbook_kql=(
            "SecurityIncident\n"
            "| where TimeGenerated {TimeRange}\n"
            "| summarize arg_max(TimeGenerated, *) by IncidentNumber\n"
            "| where Severity in ({Severity})\n"
            "| summarize\n"
            "    TotalIncidents = count(),\n"
            "    ActiveIncidents = countif(Status in ('New', 'Active')),\n"
            "    ClosedIncidents = countif(Status == 'Closed'),\n"
            "    HighSeverityIncidents = countif(Severity in ('High', 'Critical'))"
        ),
    ),
    KQLQuerySpec(
        id="sentinel_overview_alerts_by_severity",
        title="Alertas por Severidade",
        section="soc_overview",
        source="sentinel_log_analytics",
        visualization="piechart",
        description="Distribuição de alertas de segurança deduplicados por severidade.",
        required_tables=("SecurityAlert",),
        required_columns={
            "SecurityAlert": ("TimeGenerated", "SystemAlertId", "AlertSeverity"),
        },
        supports_severity_filter=True,
        severity_column="AlertSeverity",
        kql_template=(
            "SecurityAlert\n"
            "| summarize arg_max(TimeGenerated, *) by SystemAlertId\n"
            "{severity_filter}"
            "| summarize AlertCount = count() by Severity = AlertSeverity\n"
            "| order by AlertCount desc\n"
            "| take 20"
        ),
        workbook_kql=(
            "SecurityAlert\n"
            "| where TimeGenerated {TimeRange}\n"
            "| summarize arg_max(TimeGenerated, *) by SystemAlertId\n"
            "| where AlertSeverity in ({Severity})\n"
            "| summarize AlertCount = count() by Severity = AlertSeverity\n"
            "| order by AlertCount desc"
        ),
    ),
    KQLQuerySpec(
        id="sentinel_overview_incident_trend",
        title="Tendência de Incidentes",
        section="soc_overview",
        source="sentinel_log_analytics",
        visualization="timechart",
        description="Evolução temporal diária dos incidentes por severidade.",
        required_tables=("SecurityIncident",),
        required_columns={
            "SecurityIncident": ("TimeGenerated", "IncidentNumber", "CreatedTime", "Severity"),
        },
        supports_severity_filter=True,
        severity_column="Severity",
        kql_template=(
            "SecurityIncident\n"
            "| summarize arg_max(TimeGenerated, *) by IncidentNumber\n"
            "{severity_filter}"
            "| summarize IncidentCount = count() by bin(CreatedTime, 1d), Severity\n"
            "| order by CreatedTime asc\n"
            "| take 100"
        ),
        workbook_kql=(
            "SecurityIncident\n"
            "| where TimeGenerated {TimeRange}\n"
            "| summarize arg_max(TimeGenerated, *) by IncidentNumber\n"
            "| where Severity in ({Severity})\n"
            "| summarize IncidentCount = count() by bin(CreatedTime, 1d), Severity\n"
            "| order by CreatedTime asc"
        ),
    ),
    # --- Section 2: Microsoft Defender XDR ------------------------------------
    KQLQuerySpec(
        id="sentinel_xdr_detections_by_source",
        title="Detecções Defender XDR por Serviço e Severidade",
        section="defender_xdr",
        source="sentinel_log_analytics",
        visualization="barchart",
        description="Detecções em AlertInfo agrupadas por ServiceSource e Severity.",
        required_tables=("AlertInfo",),
        required_columns={
            "AlertInfo": ("TimeGenerated", "AlertId", "ServiceSource", "Severity"),
        },
        supports_severity_filter=True,
        severity_column="Severity",
        kql_template=(
            "AlertInfo\n"
            "| summarize arg_max(TimeGenerated, *) by AlertId\n"
            "{severity_filter}"
            "| summarize Detections = count() by ServiceSource, Severity\n"
            "| order by Detections desc\n"
            "| take 50"
        ),
        workbook_kql=(
            "AlertInfo\n"
            "| where TimeGenerated {TimeRange}\n"
            "| summarize arg_max(TimeGenerated, *) by AlertId\n"
            "| where Severity in ({Severity})\n"
            "| summarize Detections = count() by ServiceSource, Severity\n"
            "| order by Detections desc"
        ),
    ),
    KQLQuerySpec(
        id="sentinel_xdr_recent_incidents",
        title="Incidentes Recentes Defender XDR / Sentinel",
        section="defender_xdr",
        source="sentinel_log_analytics",
        visualization="table",
        description="Lista dos incidentes mais recentes ordenados por criação.",
        required_tables=("SecurityIncident",),
        required_columns={
            "SecurityIncident": (
                "TimeGenerated",
                "IncidentNumber",
                "Title",
                "Severity",
                "Status",
                "ProviderName",
                "CreatedTime",
            ),
        },
        supports_severity_filter=True,
        severity_column="Severity",
        kql_template=(
            "SecurityIncident\n"
            "| summarize arg_max(TimeGenerated, *) by IncidentNumber\n"
            "{severity_filter}"
            "| project IncidentNumber, Title, Severity, Status, ProviderName, CreatedTime\n"
            "| order by CreatedTime desc\n"
            "| take 25"
        ),
        workbook_kql=(
            "SecurityIncident\n"
            "| where TimeGenerated {TimeRange}\n"
            "| summarize arg_max(TimeGenerated, *) by IncidentNumber\n"
            "| where Severity in ({Severity})\n"
            "| project IncidentNumber, Title, Severity, Status, ProviderName, CreatedTime\n"
            "| order by CreatedTime desc\n"
            "| take 50"
        ),
    ),
    KQLQuerySpec(
        id="sentinel_xdr_top_detections_table",
        title="Principais Detecções (AlertInfo)",
        section="defender_xdr",
        source="sentinel_log_analytics",
        visualization="table",
        description="Detecções recentes agrupadas por título, categoria e fonte de detecção.",
        required_tables=("AlertInfo",),
        required_columns={
            "AlertInfo": (
                "TimeGenerated",
                "AlertId",
                "Title",
                "Category",
                "Severity",
                "ServiceSource",
                "DetectionSource",
            ),
        },
        supports_severity_filter=True,
        severity_column="Severity",
        kql_template=(
            "AlertInfo\n"
            "| summarize arg_max(TimeGenerated, *) by AlertId\n"
            "{severity_filter}"
            "| summarize\n"
            "    AlertCount = count(),\n"
            "    LastSeen = max(TimeGenerated)\n"
            "    by Title, Category, Severity, ServiceSource, DetectionSource\n"
            "| order by AlertCount desc\n"
            "| take 25"
        ),
        workbook_kql=(
            "AlertInfo\n"
            "| where TimeGenerated {TimeRange}\n"
            "| summarize arg_max(TimeGenerated, *) by AlertId\n"
            "| where Severity in ({Severity})\n"
            "| summarize\n"
            "    AlertCount = count(),\n"
            "    LastSeen = max(TimeGenerated)\n"
            "    by Title, Category, Severity, ServiceSource, DetectionSource\n"
            "| order by AlertCount desc\n"
            "| take 50"
        ),
    ),
    # --- Section 3: Endpoint Security -----------------------------------------
    KQLQuerySpec(
        id="sentinel_endpoint_posture_kpis",
        title="Postura e Exposição de Endpoints",
        section="endpoint_security",
        source="sentinel_log_analytics",
        visualization="tiles",
        description="Dispositivos ativos, expostos e com exposição à internet (DeviceInfo).",
        required_tables=("DeviceInfo",),
        required_columns={
            "DeviceInfo": (
                "TimeGenerated",
                "DeviceId",
                "SensorHealthState",
                "ExposureLevel",
                "IsInternetFacing",
            ),
        },
        kql_template=(
            "DeviceInfo\n"
            "| summarize arg_max(TimeGenerated, *) by DeviceId\n"
            "| summarize\n"
            "    TotalDevices = count(),\n"
            "    ActiveDevices = countif(SensorHealthState == 'Active'),\n"
            "    HighExposureDevices = countif(ExposureLevel == 'High'),\n"
            "    MediumExposureDevices = countif(ExposureLevel == 'Medium'),\n"
            "    InternetFacingDevices = countif(IsInternetFacing == true)\n"
            "| take 10"
        ),
        workbook_kql=(
            "DeviceInfo\n"
            "| where TimeGenerated {TimeRange}\n"
            "| summarize arg_max(TimeGenerated, *) by DeviceId\n"
            "| summarize\n"
            "    TotalDevices = count(),\n"
            "    ActiveDevices = countif(SensorHealthState == 'Active'),\n"
            "    HighExposureDevices = countif(ExposureLevel == 'High'),\n"
            "    MediumExposureDevices = countif(ExposureLevel == 'Medium'),\n"
            "    InternetFacingDevices = countif(IsInternetFacing == true)"
        ),
    ),
    KQLQuerySpec(
        id="sentinel_endpoint_exposure_breakdown",
        title="Dispositivos por Nível de Exposição",
        section="endpoint_security",
        source="sentinel_log_analytics",
        visualization="barchart",
        description="Distribuição de endpoints por ExposureLevel e OSPlatform.",
        required_tables=("DeviceInfo",),
        required_columns={
            "DeviceInfo": ("TimeGenerated", "DeviceId", "ExposureLevel", "OSPlatform"),
        },
        kql_template=(
            "DeviceInfo\n"
            "| summarize arg_max(TimeGenerated, *) by DeviceId\n"
            "| summarize DeviceCount = count() by ExposureLevel, OSPlatform\n"
            "| order by DeviceCount desc\n"
            "| take 25"
        ),
        workbook_kql=(
            "DeviceInfo\n"
            "| where TimeGenerated {TimeRange}\n"
            "| summarize arg_max(TimeGenerated, *) by DeviceId\n"
            "| summarize DeviceCount = count() by ExposureLevel, OSPlatform\n"
            "| order by DeviceCount desc"
        ),
    ),
    KQLQuerySpec(
        id="sentinel_endpoint_alerted_devices",
        title="Dispositivos com Alertas e Risco Elevado",
        section="endpoint_security",
        source="sentinel_log_analytics",
        visualization="table",
        description="Endpoints relacionados a evidências de alerta em AlertEvidence e DeviceInfo.",
        required_tables=("DeviceInfo", "AlertEvidence"),
        required_columns={
            "DeviceInfo": (
                "TimeGenerated",
                "DeviceId",
                "DeviceName",
                "OSPlatform",
                "SensorHealthState",
                "ExposureLevel",
            ),
            "AlertEvidence": ("TimeGenerated", "DeviceId", "AlertId"),
        },
        kql_template=(
            "let Devices = DeviceInfo | summarize arg_max(TimeGenerated, *) by DeviceId;\n"
            "let DeviceAlerts = AlertEvidence\n"
            "| where isnotempty(DeviceId)\n"
            "| summarize AlertCount = dcount(AlertId) by DeviceId;\n"
            "Devices\n"
            "| join kind=leftouter DeviceAlerts on DeviceId\n"
            "| extend AlertCount = coalesce(AlertCount, 0)\n"
            "| project DeviceName, DeviceId, OSPlatform, SensorHealthState, "
            "ExposureLevel, AlertCount\n"
            "| order by AlertCount desc, ExposureLevel desc\n"
            "| take 50"
        ),
        workbook_kql=(
            "let Devices = DeviceInfo | where TimeGenerated {TimeRange} "
            "| summarize arg_max(TimeGenerated, *) by DeviceId;\n"
            "let DeviceAlerts = AlertEvidence\n"
            "| where TimeGenerated {TimeRange} and isnotempty(DeviceId)\n"
            "| summarize AlertCount = dcount(AlertId) by DeviceId;\n"
            "Devices\n"
            "| join kind=leftouter DeviceAlerts on DeviceId\n"
            "| extend AlertCount = coalesce(AlertCount, 0)\n"
            "| project DeviceName, DeviceId, OSPlatform, SensorHealthState, "
            "ExposureLevel, AlertCount\n"
            "| order by AlertCount desc"
        ),
    ),
    # --- Section 4: Identity Security -----------------------------------------
    KQLQuerySpec(
        id="sentinel_identity_alert_entities",
        title="Detecções Relacionadas a Identidades (AlertEvidence)",
        section="identity_security",
        source="sentinel_log_analytics",
        visualization="table",
        description="Contas envolvidas em alertas via AlertEvidence.",
        required_tables=("AlertEvidence",),
        required_columns={
            "AlertEvidence": (
                "TimeGenerated",
                "AlertId",
                "EntityType",
                "AccountUpn",
                "AccountName",
            ),
        },
        kql_template=(
            "AlertEvidence\n"
            "| where EntityType == 'User' or isnotempty(AccountUpn) or isnotempty(AccountName)\n"
            "| extend Identity = coalesce(AccountUpn, AccountName)\n"
            "| summarize\n"
            "    AlertCount = dcount(AlertId),\n"
            "    LastSeen = max(TimeGenerated),\n"
            "    Sources = make_set(ServiceSource, 5)\n"
            "    by Identity\n"
            "| order by AlertCount desc\n"
            "| take 25"
        ),
        workbook_kql=(
            "AlertEvidence\n"
            "| where TimeGenerated {TimeRange}\n"
            "| where EntityType == 'User' or isnotempty(AccountUpn) or isnotempty(AccountName)\n"
            "| extend Identity = coalesce(AccountUpn, AccountName)\n"
            "| summarize\n"
            "    AlertCount = dcount(AlertId),\n"
            "    LastSeen = max(TimeGenerated),\n"
            "    Sources = make_set(ServiceSource, 5)\n"
            "    by Identity\n"
            "| order by AlertCount desc\n"
            "| take 50"
        ),
    ),
    KQLQuerySpec(
        id="sentinel_identity_risky_users",
        title="Usuários sob Risco (AADRiskyUsers)",
        section="identity_security",
        source="sentinel_log_analytics",
        visualization="table",
        description="Usuários marcados com risco no Microsoft Entra ID Protection.",
        required_tables=("AADRiskyUsers",),
        required_columns={
            "AADRiskyUsers": (
                "TimeGenerated",
                "UserPrincipalName",
                "RiskLevel",
                "RiskState",
                "RiskLastUpdatedDateTime",
            ),
        },
        kql_template=(
            "AADRiskyUsers\n"
            "| summarize arg_max(TimeGenerated, *) by UserPrincipalName\n"
            "| where RiskState in ('atRisk', 'confirmedCompromised')\n"
            "| project UserPrincipalName, RiskLevel, RiskState, RiskLastUpdatedDateTime\n"
            "| order by RiskLastUpdatedDateTime desc\n"
            "| take 25"
        ),
        workbook_kql=(
            "AADRiskyUsers\n"
            "| where TimeGenerated {TimeRange}\n"
            "| summarize arg_max(TimeGenerated, *) by UserPrincipalName\n"
            "| where RiskState in ('atRisk', 'confirmedCompromised')\n"
            "| project UserPrincipalName, RiskLevel, RiskState, RiskLastUpdatedDateTime\n"
            "| order by RiskLastUpdatedDateTime desc"
        ),
    ),
    KQLQuerySpec(
        id="sentinel_identity_suspicious_signins",
        title="Atividades Suspeitas e Falhas de Sign-In (SigninLogs)",
        section="identity_security",
        source="sentinel_log_analytics",
        visualization="table",
        description="Falhas repetidas ou eventos arriscados de autenticação Entra ID.",
        required_tables=("SigninLogs",),
        required_columns={
            "SigninLogs": (
                "TimeGenerated",
                "Identity",
                "IPAddress",
                "ResultType",
                "ResultDescription",
            ),
        },
        kql_template=(
            "SigninLogs\n"
            "| where ResultType != '0'\n"
            "| summarize\n"
            "    FailedSignIns = count(),\n"
            "    DistinctIPs = dcount(IPAddress),\n"
            "    Reasons = make_set(ResultDescription, 5)\n"
            "    by UserPrincipalName\n"
            "| where FailedSignIns >= 5\n"
            "| order by FailedSignIns desc\n"
            "| take 25"
        ),
        workbook_kql=(
            "SigninLogs\n"
            "| where TimeGenerated {TimeRange}\n"
            "| where ResultType != '0'\n"
            "| summarize\n"
            "    FailedSignIns = count(),\n"
            "    DistinctIPs = dcount(IPAddress),\n"
            "    Reasons = make_set(ResultDescription, 5)\n"
            "    by UserPrincipalName\n"
            "| where FailedSignIns >= 5\n"
            "| order by FailedSignIns desc"
        ),
    ),
    # --- Section 5: Vulnerability Management ----------------------------------
    KQLQuerySpec(
        id="sentinel_tvm_exposure_by_severity",
        title="Exposição TVM por Severidade (Sentinel)",
        section="vulnerability_management",
        source="sentinel_log_analytics",
        visualization="barchart",
        description="Vulnerabilidades por severidade quando DeviceTvmSoftwareVulnerabilities "
        "está ingerida no Log Analytics.",
        required_tables=("DeviceTvmSoftwareVulnerabilities",),
        required_columns={
            "DeviceTvmSoftwareVulnerabilities": (
                "TimeGenerated",
                "CveId",
                "DeviceId",
                "VulnerabilitySeverityLevel",
            ),
        },
        kql_template=(
            "DeviceTvmSoftwareVulnerabilities\n"
            "| summarize arg_max(TimeGenerated, *) by DeviceId, CveId\n"
            "| summarize\n"
            "    DistinctCVEs = dcount(CveId),\n"
            "    AffectedDevices = dcount(DeviceId),\n"
            "    Findings = count()\n"
            "    by VulnerabilitySeverityLevel\n"
            "| order by Findings desc\n"
            "| take 20"
        ),
        workbook_kql=(
            "DeviceTvmSoftwareVulnerabilities\n"
            "| where TimeGenerated {TimeRange}\n"
            "| summarize arg_max(TimeGenerated, *) by DeviceId, CveId\n"
            "| summarize\n"
            "    DistinctCVEs = dcount(CveId),\n"
            "    AffectedDevices = dcount(DeviceId),\n"
            "    Findings = count()\n"
            "    by VulnerabilitySeverityLevel\n"
            "| order by Findings desc"
        ),
    ),
    KQLQuerySpec(
        id="sentinel_tvm_critical_cves",
        title="CVEs Críticos e Dispositivos Afetados (Sentinel)",
        section="vulnerability_management",
        source="sentinel_log_analytics",
        visualization="table",
        description="Lista dos CVEs críticos mais prevalentes nos endpoints.",
        required_tables=("DeviceTvmSoftwareVulnerabilities",),
        required_columns={
            "DeviceTvmSoftwareVulnerabilities": (
                "TimeGenerated",
                "CveId",
                "DeviceId",
                "SoftwareName",
                "VulnerabilitySeverityLevel",
            ),
        },
        kql_template=(
            "DeviceTvmSoftwareVulnerabilities\n"
            "| summarize arg_max(TimeGenerated, *) by DeviceId, CveId\n"
            "| where VulnerabilitySeverityLevel == 'Critical'\n"
            "| summarize\n"
            "    AffectedDevices = dcount(DeviceId),\n"
            "    Products = make_set(SoftwareName, 5)\n"
            "    by CveId, VulnerabilitySeverityLevel\n"
            "| order by AffectedDevices desc\n"
            "| take 25"
        ),
        workbook_kql=(
            "DeviceTvmSoftwareVulnerabilities\n"
            "| where TimeGenerated {TimeRange}\n"
            "| summarize arg_max(TimeGenerated, *) by DeviceId, CveId\n"
            "| where VulnerabilitySeverityLevel == 'Critical'\n"
            "| summarize\n"
            "    AffectedDevices = dcount(DeviceId),\n"
            "    Products = make_set(SoftwareName, 5)\n"
            "    by CveId, VulnerabilitySeverityLevel\n"
            "| order by AffectedDevices desc\n"
            "| take 50"
        ),
    ),
    # --- Section 6: Threat Intelligence (ThreatIntelIndicators) ---------------
    KQLQuerySpec(
        id="sentinel_ti_kpis",
        title="KPIs de Threat Intelligence (ThreatIntelIndicators)",
        section="threat_intelligence",
        source="sentinel_log_analytics",
        visualization="tiles",
        description="Contagem de IOCs ativos por tipo (IPs, Domínios e Hashes) em "
        "ThreatIntelIndicators.",
        required_tables=("ThreatIntelIndicators",),
        required_columns={
            "ThreatIntelIndicators": (
                "TimeGenerated",
                "Id",
                "IsActive",
                "Revoked",
                "IsDeleted",
                "ObservableKey",
            ),
        },
        kql_template=(
            "ThreatIntelIndicators\n"
            "| summarize arg_max(TimeGenerated, *) by Id\n"
            "| where IsActive == true and Revoked == false and IsDeleted == false\n"
            "| summarize\n"
            "    TotalActiveIOCs = count(),\n"
            "    MaliciousIPs = countif(ObservableKey in ('ipv4-addr:value', 'ipv6-addr:value')),\n"
            "    SuspiciousDomains = countif(ObservableKey == 'domain-name:value'),\n"
            "    FileHashes = countif(ObservableKey startswith 'file:hashes')\n"
            "| take 10"
        ),
        workbook_kql=(
            "ThreatIntelIndicators\n"
            "| where TimeGenerated {TimeRange}\n"
            "| summarize arg_max(TimeGenerated, *) by Id\n"
            "| where IsActive == true and Revoked == false and IsDeleted == false\n"
            "| summarize\n"
            "    TotalActiveIOCs = count(),\n"
            "    MaliciousIPs = countif(ObservableKey in ('ipv4-addr:value', 'ipv6-addr:value')),\n"
            "    SuspiciousDomains = countif(ObservableKey == 'domain-name:value'),\n"
            "    FileHashes = countif(ObservableKey startswith 'file:hashes')"
        ),
    ),
    KQLQuerySpec(
        id="sentinel_ti_by_observable_type",
        title="Distribuição de IOCs por Tipo (ObservableKey)",
        section="threat_intelligence",
        source="sentinel_log_analytics",
        visualization="barchart",
        description="Volume de indicadores ativos agrupados por ObservableKey.",
        required_tables=("ThreatIntelIndicators",),
        required_columns={
            "ThreatIntelIndicators": (
                "TimeGenerated",
                "Id",
                "IsActive",
                "Revoked",
                "IsDeleted",
                "ObservableKey",
                "Confidence",
            ),
        },
        kql_template=(
            "ThreatIntelIndicators\n"
            "| summarize arg_max(TimeGenerated, *) by Id\n"
            "| where IsActive == true and Revoked == false and IsDeleted == false\n"
            "| summarize IOCCount = count(), AvgConfidence = round(avg(Confidence), 1) "
            "by ObservableKey\n"
            "| order by IOCCount desc\n"
            "| take 20"
        ),
        workbook_kql=(
            "ThreatIntelIndicators\n"
            "| where TimeGenerated {TimeRange}\n"
            "| summarize arg_max(TimeGenerated, *) by Id\n"
            "| where IsActive == true and Revoked == false and IsDeleted == false\n"
            "| summarize IOCCount = count(), AvgConfidence = round(avg(Confidence), 1) "
            "by ObservableKey\n"
            "| order by IOCCount desc"
        ),
    ),
    KQLQuerySpec(
        id="sentinel_ti_top_iocs",
        title="Top Indicadores de Alta Confiança (IPs, Domínios, Hashes)",
        section="threat_intelligence",
        source="sentinel_log_analytics",
        visualization="table",
        description="Indicadores ativos recentes com maior confiança em ThreatIntelIndicators.",
        required_tables=("ThreatIntelIndicators",),
        required_columns={
            "ThreatIntelIndicators": (
                "TimeGenerated",
                "Id",
                "IsActive",
                "Revoked",
                "IsDeleted",
                "ObservableKey",
                "ObservableValue",
                "Confidence",
                "Tags",
                "SourceSystem",
            ),
        },
        kql_template=(
            "ThreatIntelIndicators\n"
            "| summarize arg_max(TimeGenerated, *) by Id\n"
            "| where IsActive == true and Revoked == false and IsDeleted == false\n"
            "| where Confidence >= 70\n"
            "| project TimeGenerated, ObservableKey, ObservableValue, Confidence, Tags, "
            "SourceSystem\n"
            "| order by Confidence desc, TimeGenerated desc\n"
            "| take 25"
        ),
        workbook_kql=(
            "ThreatIntelIndicators\n"
            "| where TimeGenerated {TimeRange}\n"
            "| summarize arg_max(TimeGenerated, *) by Id\n"
            "| where IsActive == true and Revoked == false and IsDeleted == false\n"
            "| where Confidence >= 70\n"
            "| project TimeGenerated, ObservableKey, ObservableValue, Confidence, Tags, "
            "SourceSystem\n"
            "| order by Confidence desc, TimeGenerated desc\n"
            "| take 50"
        ),
    ),
    # --- Section 7: MITRE ATT&CK ----------------------------------------------
    KQLQuerySpec(
        id="sentinel_mitre_tactics_distribution",
        title="Táticas MITRE ATT&CK Identificadas",
        section="mitre_attack",
        source="sentinel_log_analytics",
        visualization="barchart",
        description="Distribuição de táticas MITRE ATT&CK a partir de SecurityAlert.",
        required_tables=("SecurityAlert",),
        required_columns={
            "SecurityAlert": ("TimeGenerated", "SystemAlertId", "Tactics", "AlertSeverity"),
        },
        supports_severity_filter=True,
        severity_column="AlertSeverity",
        kql_template=(
            "SecurityAlert\n"
            "| summarize arg_max(TimeGenerated, *) by SystemAlertId\n"
            "{severity_filter}"
            "| where isnotempty(Tactics)\n"
            "| mv-expand Tactic = split(Tactics, ',')\n"
            "| extend Tactic = trim(' ', tostring(Tactic))\n"
            "| where isnotempty(Tactic)\n"
            "| summarize AlertCount = count() by Tactic\n"
            "| order by AlertCount desc\n"
            "| take 25"
        ),
        workbook_kql=(
            "SecurityAlert\n"
            "| where TimeGenerated {TimeRange}\n"
            "| summarize arg_max(TimeGenerated, *) by SystemAlertId\n"
            "| where AlertSeverity in ({Severity}) and isnotempty(Tactics)\n"
            "| mv-expand Tactic = split(Tactics, ',')\n"
            "| extend Tactic = trim(' ', tostring(Tactic))\n"
            "| where isnotempty(Tactic)\n"
            "| summarize AlertCount = count() by Tactic\n"
            "| order by AlertCount desc"
        ),
    ),
    KQLQuerySpec(
        id="sentinel_mitre_techniques_detected",
        title="Técnicas MITRE ATT&CK Detectadas",
        section="mitre_attack",
        source="sentinel_log_analytics",
        visualization="table",
        description="Técnicas detectadas e distribuição por severidade em AlertInfo/SecurityAlert.",
        required_tables=("AlertInfo",),
        required_columns={
            "AlertInfo": ("TimeGenerated", "AlertId", "AttackTechniques", "Severity", "Title"),
        },
        supports_severity_filter=True,
        severity_column="Severity",
        kql_template=(
            "AlertInfo\n"
            "| summarize arg_max(TimeGenerated, *) by AlertId\n"
            "{severity_filter}"
            "| where isnotempty(AttackTechniques)\n"
            "| mv-expand Technique = parse_json(AttackTechniques)\n"
            "| extend Technique = tostring(Technique)\n"
            "| where isnotempty(Technique)\n"
            "| summarize\n"
            "    DetectionCount = count(),\n"
            "    SampleAlerts = make_set(Title, 3)\n"
            "    by Technique, Severity\n"
            "| order by DetectionCount desc\n"
            "| take 25"
        ),
        workbook_kql=(
            "AlertInfo\n"
            "| where TimeGenerated {TimeRange}\n"
            "| summarize arg_max(TimeGenerated, *) by AlertId\n"
            "| where Severity in ({Severity}) and isnotempty(AttackTechniques)\n"
            "| mv-expand Technique = parse_json(AttackTechniques)\n"
            "| extend Technique = tostring(Technique)\n"
            "| where isnotempty(Technique)\n"
            "| summarize\n"
            "    DetectionCount = count(),\n"
            "    SampleAlerts = make_set(Title, 3)\n"
            "    by Technique, Severity\n"
            "| order by DetectionCount desc\n"
            "| take 50"
        ),
    ),
)

# ==============================================================================
# 2. MICROSOFT DEFENDER XDR ADVANCED HUNTING QUERIES (/security/runHuntingQuery)
#    Strictly separated from Sentinel queries.
#    Note: DeviceTvmSoftwareVulnerabilities is a snapshot table (NO Timestamp).
# ==============================================================================

DEFENDER_XDR_HUNTING_QUERIES: tuple[KQLQuerySpec, ...] = (
    KQLQuerySpec(
        id="xdr_alert_detections_summary",
        title="Defender XDR — Detecções por Fonte (Advanced Hunting)",
        section="defender_xdr",
        source="defender_xdr_hunting",
        visualization="table",
        description="Resumo de alertas por ServiceSource e Severity via Advanced Hunting.",
        required_tables=("AlertInfo",),
        required_columns={"AlertInfo": ("Timestamp", "AlertId", "ServiceSource", "Severity")},
        supports_severity_filter=True,
        severity_column="Severity",
        kql_template=(
            "AlertInfo\n"
            "{severity_filter}"
            "| summarize AlertCount = dcount(AlertId) by ServiceSource, Severity\n"
            "| order by AlertCount desc\n"
            "| take 25"
        ),
    ),
    KQLQuerySpec(
        id="xdr_endpoint_posture_summary",
        title="Defender XDR — Postura de Endpoints (DeviceInfo)",
        section="endpoint_security",
        source="defender_xdr_hunting",
        visualization="tiles",
        description="Snapshot de dispositivos ativos, expostos e voltados à internet.",
        required_tables=("DeviceInfo",),
        required_columns={
            "DeviceInfo": (
                "Timestamp",
                "DeviceId",
                "SensorHealthState",
                "ExposureLevel",
                "IsInternetFacing",
            ),
        },
        kql_template=(
            "DeviceInfo\n"
            "| summarize arg_max(Timestamp, *) by DeviceId\n"
            "| summarize\n"
            "    TotalDevices = count(),\n"
            "    ActiveDevices = countif(SensorHealthState == 'Active'),\n"
            "    HighExposureDevices = countif(ExposureLevel == 'High'),\n"
            "    InternetFacingDevices = countif(IsInternetFacing == true)\n"
            "| take 10"
        ),
    ),
    KQLQuerySpec(
        id="xdr_identity_risk_profile",
        title="Defender XDR — Identidades com Risco Elevado (IdentityInfo)",
        section="identity_security",
        source="defender_xdr_hunting",
        visualization="table",
        description="Perfis de identidade avaliados por RiskLevel e BlastRadius.",
        required_tables=("IdentityInfo",),
        required_columns={
            "IdentityInfo": ("Timestamp", "AccountUpn", "RiskLevel", "CriticalityLevel"),
        },
        kql_template=(
            "IdentityInfo\n"
            "| summarize arg_max(Timestamp, *) by AccountUpn\n"
            "| where isnotempty(AccountUpn)\n"
            "| summarize IdentityCount = count() by RiskLevel\n"
            "| order by IdentityCount desc\n"
            "| take 20"
        ),
    ),
    KQLQuerySpec(
        id="xdr_tvm_exposure_by_severity",
        title="Defender XDR TVM — Exposição por Severidade (Snapshot)",
        section="vulnerability_management",
        source="defender_xdr_hunting",
        visualization="barchart",
        description="Distribuição de vulnerabilidades em DeviceTvmSoftwareVulnerabilities "
        "(tabela snapshot sem coluna Timestamp).",
        required_tables=("DeviceTvmSoftwareVulnerabilities",),
        required_columns={
            "DeviceTvmSoftwareVulnerabilities": (
                "DeviceId",
                "CveId",
                "VulnerabilitySeverityLevel",
            ),
        },
        has_timestamp_column=False,
        kql_template=(
            "DeviceTvmSoftwareVulnerabilities\n"
            "| summarize\n"
            "    DistinctCVEs = dcount(CveId),\n"
            "    AffectedDevices = dcount(DeviceId),\n"
            "    Findings = count()\n"
            "    by VulnerabilitySeverityLevel\n"
            "| order by Findings desc\n"
            "| take 20"
        ),
    ),
    KQLQuerySpec(
        id="xdr_tvm_critical_cves",
        title="Defender XDR TVM — Top CVEs Críticos e Dispositivos",
        section="vulnerability_management",
        source="defender_xdr_hunting",
        visualization="table",
        description="CVEs críticos com maior número de dispositivos vulneráveis no TVM.",
        required_tables=("DeviceTvmSoftwareVulnerabilities",),
        required_columns={
            "DeviceTvmSoftwareVulnerabilities": (
                "DeviceId",
                "DeviceName",
                "CveId",
                "SoftwareName",
                "VulnerabilitySeverityLevel",
                "RecommendedSecurityUpdate",
            ),
        },
        has_timestamp_column=False,
        kql_template=(
            "DeviceTvmSoftwareVulnerabilities\n"
            "| where VulnerabilitySeverityLevel == 'Critical'\n"
            "| summarize\n"
            "    AffectedDevices = dcount(DeviceId),\n"
            "    Devices = make_set(DeviceName, 5),\n"
            "    Software = make_set(SoftwareName, 3)\n"
            "    by CveId, VulnerabilitySeverityLevel\n"
            "| order by AffectedDevices desc\n"
            "| take 25"
        ),
    ),
    KQLQuerySpec(
        id="xdr_tvm_vulnerabilities_by_device",
        title="Defender XDR TVM — Vulnerabilidades por Dispositivo",
        section="vulnerability_management",
        source="defender_xdr_hunting",
        visualization="table",
        description="Ranking de dispositivos por volume de CVEs críticos e altos no TVM.",
        required_tables=("DeviceTvmSoftwareVulnerabilities",),
        required_columns={
            "DeviceTvmSoftwareVulnerabilities": (
                "DeviceId",
                "DeviceName",
                "OSPlatform",
                "CveId",
                "VulnerabilitySeverityLevel",
            ),
        },
        has_timestamp_column=False,
        kql_template=(
            "DeviceTvmSoftwareVulnerabilities\n"
            "| summarize\n"
            "    TotalCVEs = dcount(CveId),\n"
            "    CriticalCVEs = dcountif(CveId, VulnerabilitySeverityLevel == 'Critical'),\n"
            "    HighCVEs = dcountif(CveId, VulnerabilitySeverityLevel == 'High')\n"
            "    by DeviceName, DeviceId, OSPlatform\n"
            "| order by CriticalCVEs desc, HighCVEs desc, TotalCVEs desc\n"
            "| take 25"
        ),
    ),
    KQLQuerySpec(
        id="xdr_mitre_techniques",
        title="Defender XDR — Técnicas MITRE ATT&CK (AlertInfo)",
        section="mitre_attack",
        source="defender_xdr_hunting",
        visualization="table",
        description="Técnicas MITRE ATT&CK detectadas nas últimas alertas do Defender XDR.",
        required_tables=("AlertInfo",),
        required_columns={"AlertInfo": ("AlertId", "AttackTechniques", "Severity")},
        supports_severity_filter=True,
        severity_column="Severity",
        kql_template=(
            "AlertInfo\n"
            "{severity_filter}"
            "| where isnotempty(AttackTechniques)\n"
            "| mv-expand Technique = parse_json(AttackTechniques)\n"
            "| extend Technique = tostring(Technique)\n"
            "| summarize AlertCount = dcount(AlertId) by Technique, Severity\n"
            "| order by AlertCount desc\n"
            "| take 25"
        ),
    ),
)

ALL_DASHBOARD_QUERIES: tuple[KQLQuerySpec, ...] = (
    SENTINEL_DASHBOARD_QUERIES + DEFENDER_XDR_HUNTING_QUERIES
)


def get_queries_for_section(
    section: DashboardSectionId | None = None,
    *,
    source: str | None = None,
) -> list[KQLQuerySpec]:
    """Filter catalog queries by dashboard section and/or source."""
    items = list(ALL_DASHBOARD_QUERIES)
    if section is not None:
        items = [q for q in items if q.section == section]
    if source is not None:
        items = [q for q in items if q.source == source]
    return items


def render_live_kql(
    spec: KQLQuerySpec,
    *,
    severities: list[str] | None = None,
    limit: int | None = None,
) -> str:
    """Render a catalog KQL template with validated severity filters and read-only checks."""
    severity_filter = ""
    if spec.supports_severity_filter and spec.severity_column and severities:
        normalized: list[str] = []
        for sev in severities:
            clean = sev.strip().capitalize()
            if clean not in _ALLOWED_SEVERITIES:
                raise ValidationError(
                    f"Invalid severity filter '{sev}'. Allowed: "
                    + ", ".join(sorted(_ALLOWED_SEVERITIES))
                )
            normalized.append(f"'{clean}'")
        severity_filter = f"| where {spec.severity_column} in ({', '.join(normalized)})\n"

    rendered = spec.kql_template.format(severity_filter=severity_filter)
    if limit is not None and limit > 0 and "| take " not in rendered.lower():
        rendered = f"{rendered}\n| take {limit}"

    return validate_kql_query(rendered)
