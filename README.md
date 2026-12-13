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

## 3. Funcionalidades (36 Ferramentas MCP)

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

## 6. Configuração (`.env`) e Onboarding Corporativo

Edite o arquivo `.env` com os identificadores do seu tenant Microsoft. **Nunca insira segredos em código ou arquivos de configuração do cliente MCP.**

### 6.1. Dados obrigatórios para autenticação Microsoft

| Variável | O que preencher | Onde obter |
|---|---|---|
| `AZURE_TENANT_ID` | ID do locatário (Tenant ID) | Microsoft Entra ID → Visão geral |
| `AZURE_CLIENT_ID` | ID do aplicativo (Application / Client ID) | Entra ID → Registros de aplicativo → seu aplicativo |
| `AZURE_CLIENT_SECRET` | Valor do segredo do aplicativo | Entra ID → Certificados e segredos → Segredos do cliente |

> **Atenção:** o `AZURE_CLIENT_SECRET` é o **valor** do segredo (*Value*), não o identificador (*Secret ID*).

É possível utilizar certificado em vez de Client Secret:

| Variável | O que preencher |
|---|---|
| `AZURE_CLIENT_CERT_PATH` | Caminho local da chave privada PEM do certificado utilizado pela aplicação |
| `AZURE_CLIENT_CERT_THUMBPRINT` | Impressão digital (Thumbprint) do certificado |
| `AZURE_CLIENT_CERT_PASSWORD` | Senha do certificado, caso a chave privada seja protegida |

Use Client Secret ou certificado. **Para produção, prefira certificado.**

### 6.2. Dados necessários para Microsoft Sentinel

Para habilitar a integração completa com Sentinel e Log Analytics:

| Variável | O que preencher | Onde obter |
|---|---|---|
| `AZURE_SUBSCRIPTION_ID` | ID da assinatura Azure | Portal Azure → Assinaturas |
| `AZURE_RESOURCE_GROUP` | Nome do Resource Group | Workspace do Sentinel |
| `SENTINEL_WORKSPACE_ID` | ID do Workspace (GUID) | Log Analytics Workspace → Visão geral |
| `SENTINEL_WORKSPACE_NAME` | Nome do Workspace | Log Analytics Workspace |
| `SENTINEL_API_VERSION` | Versão da API Sentinel | Manter padrão do projeto (`2025-09-01`) |

> Sem `SENTINEL_WORKSPACE_ID`, as consultas KQL do Sentinel e Log Analytics não estarão disponíveis. Sem os dados de assinatura, Resource Group e nome do Workspace, operações da API ARM do Sentinel (como regras analíticas e entidades via ARM) ficam indisponíveis.

### 6.3. Configurações operacionais e de segurança do MCP

| Variável | Padrão | Descrição |
|---|---|---|
| `MCP_SERVER_NAME` | `MCP-Microsoft-Security` | Nome do servidor exibido no handshake MCP |
| `MCP_TRANSPORT` | `stdio` | Transporte (`stdio` local ou `streamable-http` interno) |
| `ENABLE_READ_ONLY` | `true` | Obrigatório na v1; bloqueia operações de escrita/alteração |
| `ENABLE_AUDIT_LOG` | `true` | Ativa registro estruturado de auditoria (com redação de segredos) |
| `LOG_LEVEL` | `INFO` | Nível de log operacional (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |
| `REQUEST_TIMEOUT` | `30` | Timeout HTTP em segundos (`1`–`300`) |
| `MAX_RETRIES` | `3` | Tentativas em caso de HTTP 429 / 5xx (`0`–`10`) |
| `MAX_RESULTS` | `100` | Limite máximo de registros por consulta (`1`–`1000`) |
| `DEFENDER_API_AUDIENCE` | `https://api.security.microsoft.com/.default` | Audience do Defender for Endpoint (ou legado `api.securitycenter.microsoft.com`) |

### 6.4. Permissões que a empresa precisa conceder

Preencher o `.env` não é suficiente. O aplicativo precisa receber permissões no ambiente Microsoft do cliente:

| Plataforma | Permissões / funções necessárias |
|---|---|
| **Microsoft Graph / Defender XDR** | `SecurityAlert.Read.All`, `SecurityIncident.Read.All`, `ThreatHunting.Read.All`, `ThreatIntelligence.Read.All` |
| **Defender for Endpoint** | `Machine.Read.All`, `Alert.Read.All`, `Vulnerability.Read.All`, `SecurityRecommendation.Read.All`, `Score.Read.All`, `Ti.Read.All` |
| **Sentinel / Log Analytics** | Azure RBAC `Log Analytics Reader` |
| **Sentinel / Azure Resource Manager** | Azure RBAC `Microsoft Sentinel Reader` *(e `Workbook Contributor` caso publique Workbooks via ARM CLI)* |

> As permissões de aplicação devem receber **consentimento administrativo (Admin Consent)** quando aplicável. O Azure RBAC deve ser concedido no escopo adequado, preferencialmente no Workspace ou Resource Group necessário.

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
