# Configuration Reference

Configuration is loaded via `pydantic-settings` from environment variables or `.env` (or the file pointed to by `MCP_ENV_FILE`).

## Quick Onboarding Checklist (Where to Find Each Value)

### 1. Required Microsoft Entra ID Authentication
- `AZURE_TENANT_ID`: Microsoft Entra ID → **Overview** (Tenant ID).
- `AZURE_CLIENT_ID`: Entra ID → **App registrations** → your app (Application/Client ID).
- `AZURE_CLIENT_SECRET`: Entra ID → **Certificates & secrets** → **Client secrets** (**Value**, *not* Secret ID).
- **Production alternative (recommended)**: `AZURE_CLIENT_CERT_PATH` (PEM private key) + `AZURE_CLIENT_CERT_THUMBPRINT` (+ optional `AZURE_CLIENT_CERT_PASSWORD`).

### 2. Required Microsoft Sentinel & Log Analytics Coordinates
- `AZURE_SUBSCRIPTION_ID`: Azure Portal → **Subscriptions**.
- `AZURE_RESOURCE_GROUP`: Resource Group hosting the Sentinel workspace.
- `SENTINEL_WORKSPACE_ID`: Log Analytics Workspace → **Overview** (Workspace ID / GUID; required for Sentinel KQL).
- `SENTINEL_WORKSPACE_NAME`: Log Analytics Workspace name (required for ARM REST endpoints).
- `SENTINEL_API_VERSION`: Keep default (`2025-09-01`).

### 3. MCP Operational & Security Controls
- Keep `ENABLE_READ_ONLY=true` and `ENABLE_AUDIT_LOG=true`.
- Default transport is `MCP_TRANSPORT=stdio`; tune `REQUEST_TIMEOUT`, `MAX_RETRIES`, `MAX_RESULTS`, and `LOG_LEVEL` as needed.

### 4. Required Enterprise Permissions (Grant Admin Consent + Azure RBAC)
- **Microsoft Graph / Defender XDR (Application)**: `SecurityAlert.Read.All`, `SecurityIncident.Read.All`, `ThreatHunting.Read.All`, `ThreatIntelligence.Read.All`.
- **Defender for Endpoint (Application)**: `Machine.Read.All`, `Alert.Read.All`, `Vulnerability.Read.All`, `SecurityRecommendation.Read.All`, `Score.Read.All`, `Ti.Read.All`.
- **Sentinel / Log Analytics (Azure RBAC)**: `Log Analytics Reader` and `Microsoft Sentinel Reader` scoped to the Workspace or Resource Group (plus `Workbook Contributor` only if deploying Workbooks via ARM CLI).

---

## Environment Variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `AZURE_TENANT_ID` | For live APIs | `None` | Microsoft Entra ID Tenant GUID. |
| `AZURE_CLIENT_ID` | For live APIs | `None` | Entra ID App Registration Client ID (GUID). |
| `AZURE_CLIENT_SECRET` | Dev / Secret auth | `None` | Client Secret (stored in `SecretStr`, never logged). |
| `AZURE_CLIENT_CERT_PATH` | Prod (Recommended) | `None` | Path to PEM private key file for certificate auth. |
| `AZURE_CLIENT_CERT_THUMBPRINT` | Prod (Recommended) | `None` | SHA-1/hex certificate thumbprint registered in Entra ID. |
| `AZURE_CLIENT_CERT_PASSWORD` | Optional | `None` | Passphrase if PEM private key is encrypted. |
| `AZURE_KEY_VAULT_URL` | Future | `None` | HTTPS URL for future Azure Key Vault integration. |
| `AZURE_SUBSCRIPTION_ID` | For Sentinel ARM | `None` | Azure Subscription GUID hosting Sentinel. |
| `AZURE_RESOURCE_GROUP` | For Sentinel ARM | `None` | Azure Resource Group name hosting Sentinel workspace. |
| `SENTINEL_WORKSPACE_ID` | For Sentinel KQL | `None` | Log Analytics Workspace GUID (Customer ID). |
| `SENTINEL_WORKSPACE_NAME` | For Sentinel ARM | `None` | Log Analytics / Sentinel workspace resource name. |
| `SENTINEL_API_VERSION` | No | `2025-09-01` | `Microsoft.SecurityInsights` ARM REST API version. |
| `DEFENDER_API_AUDIENCE` | No | `https://api.securitycenter.microsoft.com/.default` | MDE OAuth2 audience (`api.securitycenter.microsoft.com` for `WindowsDefenderATP`, or `api.security.microsoft.com`). |
| `MCP_SERVER_NAME` | No | `MCP-Microsoft-Security` | Server name advertised in MCP handshake. |
| `MCP_TRANSPORT` | No | `stdio` | Transport: `stdio` or `streamable-http`. |
| `MCP_HOST` | HTTP only | `127.0.0.1` | Bind host for `streamable-http`. |
| `MCP_PORT` | HTTP only | `8000` | Port for `streamable-http`. |
| `LOG_LEVEL` | No | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL`. |
| `REQUEST_TIMEOUT` | No | `30` | HTTP request timeout in seconds (`1`–`300`). |
| `MAX_RETRIES` | No | `3` | Retry attempts on 429 / 5xx / transient errors (`0`–`10`). |
| `MAX_RESULTS` | No | `100` | Global upper cap on records returned per tool (`1`–`1000`). |
| `RATE_LIMIT_REQUESTS_PER_MINUTE` | No | `60` | Per-service client-side sliding-window cap (`1`–`1000`). |
| `ENABLE_AUDIT_LOG` | No | `true` | Emit structured JSON audit logs. |
| `ENABLE_READ_ONLY` | Must be `true` | `true` | Enforces strict read-only policy. |
| `LOG_FILE_PATH` | No | `None` | Optional rotating operational log file path. |
| `AUDIT_LOG_FILE_PATH` | No | `None` | Optional rotating JSONL audit log file path. |
