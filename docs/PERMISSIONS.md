# Permissions Matrix — Least Privilege

Every tool in `MCP-Microsoft-Security` requires only **read-only** permissions. Do **not** grant `ReadWrite` permissions.

---

## 1. Microsoft Graph Application Permissions

Assign under **Microsoft Entra ID → App registrations → API permissions → Add a permission → Microsoft Graph → Application permissions**, then click **Grant admin consent**:

| Permission | Required By Tools | Purpose |
|---|---|---|
| `SecurityAlert.Read.All` | `get_alerts`, `get_alert_details`, `get_incident_alerts`, `get_incident_entities`, `search_file_hash`, `correlate_incidents`, `correlate_indicators`, `investigate_*`, `build_incident_timeline`, `generate_investigation_summary` | Read Defender XDR `alerts_v2` and evidence |
| `SecurityIncident.Read.All` | `get_incidents`, `get_incident_details`, `get_incident_alerts`, `get_incident_entities`, `correlate_incidents`, `correlate_indicators`, `build_incident_timeline`, `generate_investigation_summary` | Read Defender XDR incidents |
| `ThreatHunting.Read.All` | `run_advanced_hunting`, `investigate_ip`, `investigate_hash`, `investigate_domain`, `investigate_machine` | Execute read-only KQL via `/security/runHuntingQuery` |
| `ThreatIntelligence.Read.All` | `get_threat_indicators`, `get_indicator_details`, `search_ip_reputation`, `search_file_hash`, `search_domain_indicator`, `correlate_indicators`, `investigate_*`, `generate_investigation_summary` | Read Graph Threat Intelligence hosts, reputation, passive DNS, and articles |

---

## 2. Microsoft Defender for Endpoint Application Permissions

Assign under **API permissions → Add a permission → APIs my organization uses → `WindowsDefenderATP` (Microsoft Defender for Endpoint) → Application permissions**, then click **Grant admin consent**:

| Permission | Required By Tools | Purpose |
|---|---|---|
| `Machine.Read.All` | `get_machines`, `get_machine_details`, `get_machine_alerts`, `get_machine_exposure`, `correlate_indicators`, `investigate_ip`, `investigate_machine`, `generate_investigation_summary` | Read endpoint inventory and exposure metadata |
| `Alert.Read.All` | `get_machine_alerts`, `correlate_indicators`, `investigate_hash`, `investigate_machine` | Read MDE machine alerts |
| `Vulnerability.Read.All` | `get_vulnerabilities`, `get_machine_exposure`, `investigate_machine` | Read TVM vulnerability data |
| `SecurityRecommendation.Read.All` | `get_security_recommendations`, `get_machine_exposure`, `investigate_machine` | Read TVM security recommendations |
| `Score.Read.All` | `get_machine_exposure`, `investigate_machine` | Read exposure score by machine groups |
| `Ti.Read.All` | `get_threat_indicators`, `get_indicator_details`, `search_ip_reputation`, `search_file_hash`, `search_domain_indicator`, `correlate_indicators`, `investigate_*`, `generate_investigation_summary` | Read tenant custom TI indicators (`/api/indicators`) |

---

## 3. Azure RBAC Roles (Microsoft Sentinel & Log Analytics)

Azure RBAC roles are **separate from Microsoft Graph permissions**. Assign them on the **Log Analytics Workspace** (or Resource Group) under **Access control (IAM) → Add role assignment** to your Entra ID Enterprise Application / Service Principal:

| Azure RBAC Role | Scope | Required By Tools |
|---|---|---|
| `Log Analytics Reader` | Log Analytics Workspace | `run_sentinel_query`, `get_sentinel_tables`, `get_sentinel_incidents` (KQL fallback), `correlate_*`, `investigate_*` |
| `Microsoft Sentinel Reader` | Sentinel Workspace / Resource Group | `get_sentinel_incidents`, `get_sentinel_incident_details`, `get_sentinel_analytics_rules`, `get_sentinel_entities`, `correlate_incidents`, `build_incident_timeline`, `generate_investigation_summary` |

---

## 4. Delegated Permissions Note

`MCP-Microsoft-Security` runs as a headless local or internal server using **Application Permissions** (OAuth 2.0 Client Credentials). If an organization adapts it to Delegated user flows in the future, Microsoft Graph requires `SecurityAlert.Read.All`, `SecurityIncident.Read.All`, `ThreatHunting.Read.All`, `ThreatIntelligence.Read` plus Entra directory role **Security Reader** (personal Microsoft accounts are not supported).
