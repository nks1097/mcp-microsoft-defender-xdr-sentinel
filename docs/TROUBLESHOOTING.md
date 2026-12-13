# Troubleshooting Guide

## 1. HTTP 401 / `AUTHENTICATION_ERROR`
- **Cause:** Invalid `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, expired `AZURE_CLIENT_SECRET`, or mismatched certificate thumbprint.
- **Fix:** Run `uv run python scripts/validate_config.py` and verify credentials in Microsoft Entra ID. Ensure the certificate thumbprint matches the uploaded certificate without spaces or colons.

## 2. HTTP 403 / `AUTHORIZATION_ERROR`
- **Cause:** Missing API permission, missing **Admin Consent**, or missing Azure RBAC role.
- **Fix:** Check the `remediation` field returned by the tool or consult [PERMISSIONS.md](PERMISSIONS.md).
  - For Graph / Defender for Endpoint: Verify **Application permissions** (not Delegated) and confirm **Admin consent** is granted.
  - For Sentinel / Log Analytics: Assign **Log Analytics Reader** and/or **Microsoft Sentinel Reader** via Azure IAM on the workspace scope.

## 3. HTTP 404 / `NOT_FOUND` on Sentinel or Threat Intelligence
- **Sentinel:** Verify `SENTINEL_WORKSPACE_ID` (GUID), `AZURE_SUBSCRIPTION_ID`, `AZURE_RESOURCE_GROUP`, and `SENTINEL_WORKSPACE_NAME`.
- **Threat Intelligence:** Graph TI returns 404 when no intelligence record exists for an IP/domain, or when the tenant lacks Defender XDR / Sentinel licensing.

## 4. HTTP 429 / `RATE_LIMIT_EXCEEDED`
- **Cause:** Microsoft API throttling.
- **Fix:** The server automatically honors `Retry-After` up to `MAX_RETRIES`. Lower `RATE_LIMIT_REQUESTS_PER_MINUTE` or narrow KQL `timespan` / `limit`.

## 5. STDIO MCP Client Disconnects or JSON Parse Errors
- **Cause:** Another process or misconfigured wrapper writing non-JSON text to `stdout`.
- **Fix:** Never print to `stdout` when running in `stdio` mode. `MCP-Microsoft-Security` writes all logs exclusively to `stderr`. Run `uv run python scripts/validate_config.py` separately from the MCP launch command.
