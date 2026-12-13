# Configuration Reference

Configuration is loaded via `pydantic-settings` from environment variables or `.env` (or the file pointed to by `MCP_ENV_FILE`).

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
| `DEFENDER_API_AUDIENCE` | No | `https://api.security.microsoft.com/.default` | MDE OAuth2 audience (`api.security.microsoft.com` or legacy `api.securitycenter.microsoft.com`). |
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
