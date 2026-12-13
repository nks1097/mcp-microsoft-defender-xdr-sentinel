# Installation Guide

## Prerequisites

- Python **3.11** or **3.12+**
- [uv](https://docs.astral.sh/uv/) (`>= 0.5`)
- Outbound HTTPS (443) connectivity to:
  - `login.microsoftonline.com`
  - `graph.microsoft.com`
  - `api.security.microsoft.com` (or `api.securitycenter.microsoft.com`)
  - `api.loganalytics.azure.com`
  - `management.azure.com`

## Local Installation (Windows PowerShell)

```powershell
cd "C:\path\to\mcp-microsoft-defender-xdr-sentinel"
uv sync --python 3.12
Copy-Item .env.example .env
```

Edit `.env` with your Entra ID and Azure Sentinel values, then verify:

```powershell
uv run python scripts/validate_config.py
uv run pytest -v
```

## Local Installation (Linux / macOS)

```bash
cd /opt/mcp-microsoft-security
uv sync --python 3.12
cp .env.example .env
chmod 600 .env
uv run python scripts/validate_config.py
```

## Optional: Docker Installation

```bash
docker compose build
docker compose run --rm -i mcp-microsoft-security
```

See [../deploy/docker/README.md](../deploy/docker/README.md) and [../deploy/systemd/mcp-microsoft-security.service](../deploy/systemd/mcp-microsoft-security.service) for container and Linux service deployment.
