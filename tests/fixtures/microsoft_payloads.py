"""Realistic anonymized Microsoft Security API response fixtures for offline unit tests."""

from __future__ import annotations

GRAPH_ALERTS_V2 = {
    "value": [
        {
            "id": "alert-001",
            "incidentId": "inc-1001",
            "title": "Suspicious PowerShell encoded command executed",
            "severity": "high",
            "status": "new",
            "serviceSource": "microsoftDefenderForEndpoint",
            "category": "Execution",
            "createdDateTime": "2026-12-12T10:15:00Z",
            "mitreTechniques": ["T1059.001"],
            "evidence": [
                {
                    "@odata.type": "#microsoft.graph.security.ipEvidence",
                    "ipAddress": "203.0.113.45",
                },
                {
                    "@odata.type": "#microsoft.graph.security.deviceEvidence",
                    "mdeDeviceId": "mde-dev-01",
                    "deviceDnsName": "ws-fin-01.corp.local",
                },
                {
                    "@odata.type": "#microsoft.graph.security.fileEvidence",
                    "fileDetails": {
                        "fileName": "payload.exe",
                        "sha256": "a" * 64,
                    },
                },
                {
                    "@odata.type": "#microsoft.graph.security.urlEvidence",
                    "url": "https://bad-c2.example.com/stage2",
                },
            ],
        }
    ]
}

GRAPH_INCIDENTS = {
    "value": [
        {
            "id": "inc-1001",
            "displayName": "Multi-stage PowerShell intrusion on ws-fin-01",
            "severity": "high",
            "status": "active",
            "createdDateTime": "2026-12-12T10:14:00Z",
            "lastUpdateDateTime": "2026-12-12T10:30:00Z",
            "incidentWebUrl": "https://security.microsoft.com/incidents/1001",
        }
    ]
}

GRAPH_HUNTING_RESULT = {
    "schema": [
        {"name": "Timestamp", "type": "DateTime"},
        {"name": "DeviceName", "type": "String"},
        {"name": "RemoteIP", "type": "String"},
    ],
    "results": [
        {
            "Timestamp": "2026-12-12T10:14:30Z",
            "DeviceName": "ws-fin-01.corp.local",
            "RemoteIP": "203.0.113.45",
        }
    ],
}

MDE_MACHINES = {
    "value": [
        {
            "id": "mde-dev-01",
            "computerDnsName": "ws-fin-01.corp.local",
            "osPlatform": "Windows11",
            "healthStatus": "Active",
            "riskScore": "High",
            "exposureLevel": "High",
            "rbacGroupName": "Finance-Workstations",
        }
    ]
}

MDE_VULNERABILITIES = {
    "value": [
        {
            "id": "CVE-2026-1234",
            "cveId": "CVE-2026-1234",
            "severity": "Critical",
            "cvssV3": 9.8,
            "productName": "openssl",
            "machineId": "mde-dev-01",
        }
    ]
}

MDE_RECOMMENDATIONS = {
    "value": [
        {
            "id": "rec-001",
            "recommendationName": "Update OpenSSL to patched release",
            "severity": "Critical",
            "status": "Active",
            "exposedMachinesCount": 3,
        }
    ]
}

MDE_EXPOSURE_GROUPS = {
    "value": [
        {"rbacGroupName": "Finance-Workstations", "score": 68.5},
    ]
}

MDE_INDICATORS = {
    "value": [
        {
            "id": "ind-500",
            "indicatorValue": "203.0.113.45",
            "indicatorType": "IpAddress",
            "action": "Alert",
            "severity": "High",
            "title": "Known C2 IP",
        }
    ]
}

SENTINEL_ARM_INCIDENTS = {
    "value": [
        {
            "id": (
                "/subscriptions/sub/resourceGroups/rg/providers/"
                "Microsoft.SecurityInsights/incidents/sent-1"
            ),
            "name": "sent-1",
            "properties": {
                "incidentNumber": 42,
                "title": "Multi-stage PowerShell intrusion on ws-fin-01",
                "severity": "High",
                "status": "Active",
                "createdTimeUtc": "2026-12-12T10:16:00Z",
                "providerIncidentId": "inc-1001",
                "additionalData": {
                    "alertProductNames": ["Microsoft Defender for Endpoint"],
                    "tactics": ["Execution"],
                },
            },
        }
    ]
}

SENTINEL_ENTITIES = {
    "entities": [
        {
            "id": "ent-ip-1",
            "kind": "Ip",
            "properties": {"address": "203.0.113.45"},
        }
    ],
    "metaData": [{"count": 1, "entityKind": "Ip"}],
}

SENTINEL_ALERT_RULES = {
    "value": [
        {
            "id": "rule-1",
            "name": "rule-1",
            "kind": "Scheduled",
            "properties": {
                "displayName": "Suspicious Encoded PowerShell",
                "severity": "High",
                "enabled": True,
            },
        }
    ]
}

LOG_ANALYTICS_QUERY_RESPONSE = {
    "tables": [
        {
            "name": "PrimaryResult",
            "columns": [
                {"name": "TimeGenerated", "type": "datetime"},
                {"name": "$table", "type": "string"},
                {"name": "EventCount", "type": "int"},
            ],
            "rows": [
                ["2026-12-12T10:16:00Z", "SecurityAlert", 3],
            ],
        }
    ]
}

LOG_ANALYTICS_METADATA = {
    "tables": [
        {
            "name": "SecurityIncident",
            "category": "Security",
            "description": "Microsoft Sentinel incidents",
            "columns": [
                {"name": "TimeGenerated", "type": "datetime"},
                {"name": "IncidentNumber", "type": "int"},
                {"name": "Severity", "type": "string"},
            ],
        }
    ]
}

GRAPH_TI_HOST = {
    "id": "203.0.113.45",
    "@odata.type": "#microsoft.graph.security.ipAddress",
    "firstSeenDateTime": "2026-12-01T00:00:00Z",
    "lastSeenDateTime": "2026-12-12T10:00:00Z",
}

GRAPH_TI_REPUTATION = {
    "classification": "malicious",
    "score": 90,
    "rules": [{"name": "Suspicious C2 Infrastructure", "severity": "high"}],
}

GRAPH_TI_PASSIVE_DNS = {
    "value": [
        {
            "id": "pdns-1",
            "recordType": "A",
            "hostname": {"id": "bad-c2.example.com"},
            "ipAddress": {"id": "203.0.113.45"},
        }
    ]
}

GRAPH_TI_ARTICLES = {
    "value": [
        {
            "id": "art-1",
            "title": "Threat Actor Campaign Summary",
            "createdDateTime": "2026-12-10T00:00:00Z",
        }
    ]
}
