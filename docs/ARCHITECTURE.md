# Architecture — MCP-Microsoft-Security

## Layered Clean Architecture

1. **Transport & Protocol Layer (`server.py`, `tools/`, `resources/`)**
   - Uses the official Python `mcp` SDK (`FastMCP`).
   - Default transport is `stdio` for local desktop/IDE execution; `streamable-http` is supported for controlled internal deployments.
   - Operational logs go strictly to `sys.stderr` (or configured rotating log files) so `sys.stdout` remains reserved for MCP JSON-RPC frames.

2. **Security & Cross-Cutting Controls (`security/`, `utils/`)**
   - `enforce_read_only`: rejects non-read-only configuration or mutations.
   - `validate_kql_query`: strips KQL comments and string literals, then rejects any dot-command (`.drop`, `.set`, `.alter`, etc.).
   - `AuditLogger`: emits secret-redacted JSON events containing `correlation_id`, `tool`, `service`, redacted `params`, `duration_ms`, `http_status`, and `outcome`.
   - `SecureHttpClient`: enforces timeouts, per-service `AsyncRateLimiter`, `Retry-After` aware retries, single-retry 401 refresh, and centralized HTTP error mapping (`400`, `401`, `403`, `404`, `429`, `5xx`).
   - `paginate_odata`: validates `@odata.nextLink` hostnames against an allowlist to prevent SSRF / bearer token exfiltration.

3. **Authentication Layer (`auth/`)**
   - `CredentialProvider`: prioritizes `CertificateCredentialProvider` over `ClientSecretCredentialProvider`, with a documented `KeyVaultCredentialProvider` extension point.
   - `TokenManager` + `EntraIDAuthProvider`: maintains **four completely isolated** `msal.ConfidentialClientApplication` instances and token caches:
     - `microsoft_graph` -> `https://graph.microsoft.com/.default`
     - `defender_for_endpoint` -> `https://api.securitycenter.microsoft.com/.default` (or `https://api.security.microsoft.com/.default`)
     - `azure_log_analytics` -> `https://api.loganalytics.io/.default`
     - `azure_management` -> `https://management.azure.com/.default`

4. **Connector Layer (`connectors/`)**
   - `GraphSecurityConnector` (shared Graph v1.0 transport)
   - `DefenderXDRConnector` (`/security/alerts_v2`, `/security/incidents`, `/security/runHuntingQuery`)
   - `DefenderEndpointConnector` (`/api/machines`, `/api/vulnerabilities/...`, `/api/recommendations`, `/api/exposureScore/ByMachineGroups`, `/api/indicators`)
   - `LogAnalyticsConnector` (`https://api.loganalytics.azure.com/v1/workspaces/{id}/query` & `/metadata`)
   - `SentinelConnector` (ARM `Microsoft.SecurityInsights` `api-version=2025-09-01` + `SecurityIncident` KQL fallback)
   - `ThreatIntelligenceConnector` (Graph `/security/threatIntelligence/...` + Defender `/api/indicators`)

5. **SOC Domain Services (`services/`)**
   - `IncidentService`: unified access to XDR and Sentinel incidents/alerts.
   - `HuntingService`: read-only KQL execution across Defender XDR and Sentinel.
   - `CorrelationService`: cross-platform incident matching and shared IOC detection.
   - `InvestigationService`: multi-source IP/hash/domain/machine investigations, chronological UTC timelines, and 12-section SOC technical summaries separating confirmed evidence from analytical hypotheses.
