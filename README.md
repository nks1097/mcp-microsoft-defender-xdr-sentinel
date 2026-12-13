# MCP Microsoft Defender XDR & Sentinel (`mcp-microsoft-defender-xdr-sentinel`)

Servidor **Model Context Protocol (MCP)** corporativo (`MCP-Microsoft-Security`), modular e **estritamente somente leitura (read-only)** desenvolvido em Python para operações de **Security Operations Center (SOC)** sobre as plataformas de segurança Microsoft.

---

## 1. Apresentação e Objetivos

O **MCP-Microsoft-Security** permite que assistentes de inteligência artificial (como Antigravity IDE, Claude Desktop e clientes compatíveis com MCP) consultem, investiguem, correlacionem e analisem dados de segurança em tempo real utilizando linguagem natural — com isolamento de credenciais, validação rigorosa de consultas KQL, logs de auditoria estruturados e princípio do menor privilégio.

### Plataformas Integradas

1. **Microsoft Defender XDR** (via Microsoft Graph Security API: `alerts_v2`, `incidents`, `runHuntingQuery`).
2. **Microsoft Defender for Endpoint (MDE)** (`machines`, `alerts`, `vulnerabilities`, `recommendations`, `exposureScore`, `indicators`).
3. **Microsoft Sentinel** (Azure Resource Manager REST API `Microsoft.SecurityInsights` + Azure Monitor Logs KQL).
4. **Microsoft Graph Security & Threat Intelligence** (`threatIntelligence/hosts`, `reputation`, `passiveDns`, `passiveDnsReverse`, `articles`).
5. **Azure Monitor / Log Analytics** (`api.loganalytics.azure.com` para consultas KQL e metadados de tabelas).

---

## 2. Arquitetura

```
Cliente MCP (Antigravity IDE / Claude Desktop)
        │  JSON-RPC via STDIO (padrão) ou Streamable HTTP
        ▼
┌────────────────────────────────────────────────────────┐
│ FastMCP Server (server.py)                             │
│  ├─ 32 Tools (tools/*.py) + 4 Resources + 3 Prompts    │
│  ├─ Security Layer: Read-Only, KQL Guard, Redaction,   │
│  │  Rate Limiting, Audit JSONL (stderr / arquivo)      │
│  └─ Services: Incident, Hunting, Correlation,          │
│     Investigation (Timeline & Technical Summary)       │
└───────────────┬────────────────────────┬───────────────┘
                │                        │
     Connectors Layer          TokenManager (MSAL)
  ┌─────────────┴───────────┐   (Tokens e caches isolados
  │ Graph / Defender XDR    │◄── https://graph.microsoft.com/.default
  │ Defender for Endpoint   │◄── https://api.security.microsoft.com/.default
  │ Azure Log Analytics     │◄── https://api.loganalytics.io/.default
  │ Sentinel ARM (Azure RM) │◄── https://management.azure.com/.default
  └─────────────────────────┘
```

Documentação técnica detalhada: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## 3. Funcionalidades (32 Ferramentas MCP)

| Categoria | Ferramentas |
|---|---|
| **Defender XDR — Alertas** | `get_alerts`, `get_alert_details` |
| **Defender XDR — Incidentes** | `get_incidents`, `get_incident_details`, `get_incident_alerts`, `get_incident_entities` |
| **Defender XDR — Advanced Hunting** | `run_advanced_hunting` |
| **Defender for Endpoint** | `get_machines`, `get_machine_details`, `get_machine_alerts`, `get_vulnerabilities`, `get_security_recommendations`, `get_machine_exposure` |
| **Microsoft Sentinel & KQL** | `get_sentinel_incidents`, `get_sentinel_incident_details`, `run_sentinel_query`, `get_sentinel_tables`, `get_sentinel_analytics_rules`, `get_sentinel_entities` |
| **Threat Intelligence** | `get_threat_indicators`, `get_indicator_details`, `search_ip_reputation`, `search_file_hash`, `search_domain_indicator` |
| **Correlação & Investigação SOC** | `correlate_incidents`, `correlate_indicators`, `investigate_ip`, `investigate_hash`, `investigate_domain`, `investigate_machine`, `build_incident_timeline`, `generate_investigation_summary` |
| **SOC Executive Dashboard** | `validate_soc_dashboard_sources`, `get_soc_executive_metrics`, `generate_soc_executive_workbook`, `check_workbook_publish_readiness` |

Além das ferramentas, o servidor disponibiliza **Resources** (`security://schemas/kql-tables`, `security://schemas/investigation-report`, `security://context/status`, `security://permissions/matrix`) e **Prompts SOC** (`soc_incident_triage`, `soc_threat_hunt_playbook`, `soc_executive_briefing`).

Catálogo completo de parâmetros e limitações de API: [docs/TOOLS.md](docs/TOOLS.md). Documentação do Workbook executivo: [docs/SOC_EXECUTIVE_DASHBOARD.md](docs/SOC_EXECUTIVE_DASHBOARD.md).

---

## 4. Requisitos

- **Python** `>= 3.11` (testado em 3.11 e 3.12).
- **uv** (gerenciador de pacotes recomendado).
- Registro de Aplicativo no **Microsoft Entra ID** (App Registration) com **Admin Consent** concedido para as permissões de leitura necessárias.
- Permissões **Azure RBAC** no escopo do Workspace do Sentinel (para ferramentas do Sentinel / Log Analytics).
- Licenciamento corporativo ativo (Microsoft Defender XDR / Defender for Endpoint / Microsoft Sentinel conforme os módulos utilizados).

---

## 5. Instalação

```powershell
cd "C:\path\to\mcp-microsoft-defender-xdr-sentinel"

# Cria o ambiente virtual (.venv) e instala dependências fixadas no uv.lock
uv sync --python 3.12

# Cria o arquivo de configuração local (nunca versionado no Git)
Copy-Item .env.example .env
```

Guia completo de instalação (Windows, Linux e Docker): [docs/INSTALLATION.md](docs/INSTALLATION.md).

---

## 6. Configuração (.env)

Edite o arquivo `.env` com os identificadores do seu tenant Microsoft. **Nunca insira segredos em código ou arquivos de configuração do cliente MCP.**

Variáveis principais:

- `AZURE_TENANT_ID`: ID do Tenant no Microsoft Entra ID (UUID).
- `AZURE_CLIENT_ID`: Application (client) ID do App Registration (UUID).
- `AZURE_CLIENT_SECRET`: Client Secret (ambientes controlados/desenvolvimento) **ou** configure autenticação por certificado (`AZURE_CLIENT_CERT_PATH` + `AZURE_CLIENT_CERT_THUMBPRINT`, recomendada para produção).
- `AZURE_SUBSCRIPTION_ID`, `AZURE_RESOURCE_GROUP`, `SENTINEL_WORKSPACE_ID`, `SENTINEL_WORKSPACE_NAME`: Coordenadas do Microsoft Sentinel e Log Analytics.
- `ENABLE_READ_ONLY=true`: Obrigatório na versão 1.0.0.
- `ENABLE_AUDIT_LOG=true`: Ativa registro estruturado de auditoria.

Valide a configuração antes de iniciar:

```powershell
uv run python scripts/validate_config.py
```

Detalhes completos em [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

---

## 7. Autenticação e Permissões Necessárias

O projeto implementa provedores MSAL **independentes por API** (nunca reutilizando token do Graph no Defender for Endpoint, Log Analytics ou Azure Resource Manager):

| Serviço | Audience / Scope OAuth 2.0 | Permissões / Papéis (Menor Privilégio) |
|---|---|---|
| **Microsoft Graph (Defender XDR & TI)** | `https://graph.microsoft.com/.default` | App: `SecurityAlert.Read.All`, `SecurityIncident.Read.All`, `ThreatHunting.Read.All`, `ThreatIntelligence.Read.All` |
| **Defender for Endpoint** | `https://api.security.microsoft.com/.default` | App (`WindowsDefenderATP`): `Machine.Read.All`, `Alert.Read.All`, `Vulnerability.Read.All`, `SecurityRecommendation.Read.All`, `Score.Read.All`, `Ti.Read.All` |
| **Azure Monitor Logs (Sentinel KQL)** | `https://api.loganalytics.io/.default` | Azure RBAC: `Log Analytics Reader` no Workspace |
| **Azure Resource Manager (Sentinel)** | `https://management.azure.com/.default` | Azure RBAC: `Microsoft Sentinel Reader` no Workspace / Resource Group |

Consulte [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md) e [docs/PERMISSIONS.md](docs/PERMISSIONS.md) para o mapeamento exato ferramenta por ferramenta.

---

## 8. Como Executar

### Execução Local via STDIO (Padrão)

```powershell
uv run mcp-microsoft-security
```

> Todos os logs operacionais são enviados exclusivamente para `stderr` (ou arquivo configurado em `LOG_FILE_PATH`), preservando `stdout` limpo para o protocolo JSON-RPC do MCP.

### Teste de Conectividade Real (Opcional)

```powershell
uv run python scripts/test_connections.py
```

### Execução Opcional via Docker

Consulte [deploy/docker/README.md](deploy/docker/README.md), [Dockerfile](Dockerfile) e [docker-compose.yml](docker-compose.yml).

---

## 9. Conectar a Clientes MCP (STDIO)

Utilize **caminhos absolutos** e carregue credenciais via `.env` (sem incluir `AZURE_CLIENT_SECRET` diretamente no JSON do cliente MCP).

### Antigravity IDE (`mcp_config.json`)

```json
{
  "mcpServers": {
    "microsoft-security": {
      "command": "C:\\path\\to\\mcp-microsoft-defender-xdr-sentinel\\.venv\\Scripts\\python.exe",
      "args": ["-m", "mcp_microsoft_security.server"],
      "cwd": "C:\\path\\to\\mcp-microsoft-defender-xdr-sentinel",
      "env": {
        "MCP_ENV_FILE": "C:\\path\\to\\mcp-microsoft-defender-xdr-sentinel\\.env",
        "MCP_TRANSPORT": "stdio"
      }
    }
  }
}
```

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "microsoft-security": {
      "command": "C:\\path\\to\\mcp-microsoft-defender-xdr-sentinel\\.venv\\Scripts\\python.exe",
      "args": ["-m", "mcp_microsoft_security.server"],
      "env": {
        "MCP_ENV_FILE": "C:\\path\\to\\mcp-microsoft-defender-xdr-sentinel\\.env",
        "MCP_TRANSPORT": "stdio",
        "LOG_LEVEL": "INFO"
      }
    }
  }
}
```

### Linux / macOS (Exemplo Genérico STDIO)

```json
{
  "mcpServers": {
    "microsoft-security": {
      "command": "/opt/mcp-microsoft-security/.venv/bin/python",
      "args": ["-m", "mcp_microsoft_security.server"],
      "env": {
        "MCP_ENV_FILE": "/etc/mcp-microsoft-security/.env",
        "MCP_TRANSPORT": "stdio"
      }
    }
  }
}
```

---

## 10. Exemplos de Perguntas de SOC

- *"Quais são os incidentes críticos/high ativos no Defender XDR e no Sentinel?"* → `get_incidents`, `get_sentinel_incidents`, `correlate_incidents`
- *"Quais alertas foram gerados nas últimas 24 horas?"* → `get_alerts(start_date=...)`
- *"Quais endpoints possuem vulnerabilidades críticas e alta exposição?"* → `get_vulnerabilities(severity="Critical")`, `get_machine_exposure`
- *"Execute uma consulta Advanced Hunting para PowerShell ofuscado."* → `run_advanced_hunting`
- *"Investigue o IP 203.0.113.45 e construa uma linha do tempo para o incidente 1001."* → `investigate_ip`, `build_incident_timeline`, `generate_investigation_summary`

---

## 11. Testes e Qualidade

```powershell
# Linter
uv run ruff check src tests scripts

# Tipagem estática
uv run mypy src

# Testes unitários offline (sem necessidade de credenciais Microsoft)
uv run pytest -v
```

---

## 12. Segurança e Solução de Problemas

- **Política de Segurança e Modo Read-Only**: [SECURITY.md](SECURITY.md) e [docs/SECURITY.md](docs/SECURITY.md).
- **Solução de Problemas (401, 403, 429, KQL, Workspace)**: [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).
