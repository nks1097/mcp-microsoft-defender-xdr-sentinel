# Authentication Architecture — Microsoft Entra ID

## Overview

`MCP-Microsoft-Security` uses **OAuth 2.0 Client Credentials Flow** via the official **Microsoft Authentication Library (MSAL)** (`msal.ConfidentialClientApplication`).

## Strict Per-API Audience Isolation

Each Microsoft security API requires its own OAuth 2.0 resource/audience. `TokenManager` maintains **four independent `EntraIDAuthProvider` instances**, each with its own `msal.TokenCache` and `asyncio.Lock`:

| Service Enum | Target API | OAuth2 Scope |
|---|---|---|
| `MicrosoftService.GRAPH` | Microsoft Graph Security (`graph.microsoft.com`) | `https://graph.microsoft.com/.default` |
| `MicrosoftService.DEFENDER_ENDPOINT` | Defender for Endpoint (`api.security.microsoft.com`) | `https://api.security.microsoft.com/.default` (or legacy `api.securitycenter.microsoft.com/.default`) |
| `MicrosoftService.LOG_ANALYTICS` | Azure Monitor Logs (`api.loganalytics.azure.com`) | `https://api.loganalytics.io/.default` |
| `MicrosoftService.AZURE_MANAGEMENT` | Azure Resource Manager / Sentinel (`management.azure.com`) | `https://management.azure.com/.default` |

Tokens from one service are **never** reused for another service.

## Credential Priority

1. **X.509 Certificate (Recommended for Production)**
   - Configure `AZURE_CLIENT_CERT_PATH` (PEM private key) and `AZURE_CLIENT_CERT_THUMBPRINT` (hex thumbprint), plus optional `AZURE_CLIENT_CERT_PASSWORD`.
   - Upload the public `.cer`/`.crt` certificate to your Entra ID App Registration under **Certificates & secrets**.
2. **Client Secret (Development / Controlled Environments)**
   - Configure `AZURE_CLIENT_SECRET` in `.env` (held in memory as `pydantic.SecretStr`).
3. **Azure Key Vault (Extension Point)**
   - `KeyVaultCredentialProvider` is stubbed in `auth/credential_provider.py` for future Managed Identity + Key Vault integration.

## Token Lifecycle & Caching

- Tokens are cached in memory per service and checked against a 300-second expiry buffer.
- On an unexpected `HTTP 401`, `SecureHttpClient` triggers a single `force_refresh=True` token acquisition and retries the request once before raising `AuthenticationError`.
- Tokens and secrets are never written to `stdout`, `stderr`, or audit JSONL logs.
