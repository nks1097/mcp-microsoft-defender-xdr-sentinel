# Guia Completo de Instalação e Configuração de Clientes MCP

Este guia descreve o processo completo de instalação do **MCP-Microsoft-Security** do zero em **Windows**, **Linux** e **macOS** (utilizando `uv` ou `venv + pip`), validação das conexões com a nuvem Microsoft e integração passo a passo com **Antigravity IDE**, **LM Studio**, **Claude Desktop**, **Cursor** e **VS Code (GitHub Copilot)**.

---

## 1. Pré-requisitos

### 1.1 Software Local
- **Python**: `3.11` ou `3.12+`
- **Git**: para clonar o repositório oficial
- **Gerenciador de pacotes**: [uv](https://docs.astral.sh/uv/) (`>= 0.5`, recomendado) **ou** `python -m venv` + `pip` padrão

### 1.2 Licenciamento Microsoft (Suporte a Uso Completo ou Parcial)
O servidor suporta operação modular. Você **não** precisa ter todos os produtos licenciados simultaneamente:

| Módulo / Plataforma | Licença Necessária | Operação Parcial Suportada? |
|---|---|---|
| **Microsoft Defender XDR** (Alertas, Incidentes, Advanced Hunting) | Microsoft 365 E5 Security / Defender XDR | Sim — funciona mesmo sem Microsoft Sentinel |
| **Microsoft Defender for Endpoint (MDE)** (Máquinas, TVM, Exposure, IOCs) | Defender for Endpoint P1 / P2 | Sim — funciona de forma independente do Sentinel |
| **Microsoft Sentinel & Log Analytics** (KQL, Tabelas, Incidentes SIEM, Regras) | Azure Subscription + Workspace Log Analytics / Sentinel | Sim — funciona mesmo sem MDE (e possui fallback KQL caso variáveis ARM não sejam definidas) |
| **Microsoft Graph Threat Intelligence** (Reputação IP/Domínio, Passive DNS) | Defender XDR ou Microsoft Sentinel ativo (ou Defender TI) | Sim — degradação graciosa quando não licenciado |

### 1.3 Conectividade de Rede (Saída HTTPS / TCP 443)
A estação do analista ou servidor onde o MCP executa deve alcançar via HTTPS (`443`):
- `https://login.microsoftonline.com` (Autenticação OAuth 2.0 Microsoft Entra ID)
- `https://graph.microsoft.com` (Microsoft Graph Security & Defender XDR)
- `https://api.security.microsoft.com` (ou legado `https://api.securitycenter.microsoft.com` — Defender for Endpoint)
- `https://api.loganalytics.azure.com` (Azure Monitor Logs / Consultas KQL do Sentinel)
- `https://management.azure.com` (Azure Resource Manager — Sentinel REST API & Workbooks)

---

## 2. Clonando o Repositório

```bash
git clone https://github.com/nks1097/mcp-microsoft-defender-xdr-sentinel.git
cd mcp-microsoft-defender-xdr-sentinel
```

---

## 3. Instalação das Dependências

Escolha **uma** das duas abordagens abaixo (`uv` é a recomendada pela velocidade e reprodutibilidade via `uv.lock`).

### Opção A — Instalação com `uv` (Recomendado)

#### 1. Instalar o `uv` (caso ainda não possua)

**Windows (PowerShell):**
```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
# Alternativa via Winget:
# winget install --id=Astral-sh.uv -e
```

**Linux / macOS:**
```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

*(Feche e reabra o terminal caso o comando `uv` ainda não esteja no `PATH`.)*

#### 2. Sincronizar ambiente virtual e dependências

**Windows (PowerShell):**
```powershell
cd "C:\caminho\para\mcp-microsoft-defender-xdr-sentinel"
uv sync --python 3.12
Copy-Item .env.example .env
```

**Linux / macOS:**
```bash
cd /opt/mcp-microsoft-defender-xdr-sentinel
uv sync --python 3.12
cp .env.example .env
chmod 600 .env
```

---

### Opção B — Instalação Padrão com `python -m venv` + `pip` (Sem `uv`)

Caso prefira utilizar exclusivamente o Python padrão do sistema:

**Windows (PowerShell):**
```powershell
cd "C:\caminho\para\mcp-microsoft-defender-xdr-sentinel"

# Necessário apenas na primeira vez para permitir ativar ambientes virtuais no PowerShell:
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser

python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e .

# Opcional (para rodar testes/linters de desenvolvimento; requer pip >= 25.1 devido ao PEP 735 [dependency-groups]):
pip install --group dev -e .

Copy-Item .env.example .env
```

**Linux / macOS:**
```bash
cd /opt/mcp-microsoft-defender-xdr-sentinel
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e .

# Opcional (desenvolvimento/testes com pip >= 25.1):
pip install --group dev -e .

cp .env.example .env
chmod 600 .env
```

> **Nota sobre `pyproject.toml`:** As dependências de desenvolvimento (`pytest`, `ruff`, `mypy`, `respx`) utilizam o padrão moderno PEP 735 (`[dependency-groups]`). Para uso normal do servidor MCP, `pip install -e .` instala 100% das dependências de execução em qualquer versão do `pip`.

---

## 4. Configuração do Arquivo `.env`

Abra o arquivo `.env` criado na raiz do projeto e preencha suas credenciais conforme os guias dedicados:
1. **[AUTHENTICATION.md](AUTHENTICATION.md)** — Criação do App Registration no Microsoft Entra ID, Client Secret (*Value* vs *Secret ID*) ou Certificado X.509.
2. **[PERMISSIONS.md](PERMISSIONS.md)** — Concessão das permissões `Application` no Microsoft Graph e `WindowsDefenderATP` (com *Grant admin consent*) + papéis Azure RBAC no Workspace do Sentinel.
3. **[CONFIGURATION.md](CONFIGURATION.md)** — Referência completa de todas as variáveis de ambiente.

> **Atenção ao formato de UUIDs:** Os campos `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_SUBSCRIPTION_ID` e `SENTINEL_WORKSPACE_ID` são validados estritamente como UUIDs (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
> - **Nunca** preencha textos genéricos como `"meu-workspace"` ou `"coloque-aqui"` nesses 4 campos — isso gerará `CONFIGURATION_ERROR`.
> - Se você não utiliza Microsoft Sentinel, deixe `AZURE_SUBSCRIPTION_ID=`, `AZURE_RESOURCE_GROUP=`, `SENTINEL_WORKSPACE_ID=` e `SENTINEL_WORKSPACE_NAME=` **em branco** (vazios).

---

## 5. Validação da Instalação e Conectividade

Antes de conectar o servidor a um cliente MCP (IDE ou Desktop LLM), execute os scripts de diagnóstico no terminal:

### 5.1 Validar sintaxe do `.env` e prontidão dos módulos (Offline)

Com `uv`:
```powershell
uv run python scripts/validate_config.py
```

Com `venv + pip` ativado:
```powershell
python scripts/validate_config.py
```

Saída esperada (JSON sem expor segredos, código de saída `0`):
```json
{
  "configuration_valid": true,
  "summary": {
    "mcp_server_name": "MCP-Microsoft-Security",
    "mcp_transport": "stdio",
    "auth_method": "client_secret",
    "auth_configured": true,
    "sentinel_workspace_configured": true,
    "sentinel_arm_configured": true,
    "enable_read_only": true
  },
  "services_ready": {
    "entra_id_auth": true,
    "graph_defender_xdr": true,
    "defender_for_endpoint": true,
    "threat_intelligence": true,
    "sentinel_log_analytics": true,
    "sentinel_arm": true
  },
  "errors": [],
  "warnings": []
}
```

### 5.2 Testar aquisição de tokens MSAL e probes reais nas APIs Microsoft (Online)

```powershell
uv run python scripts/test_connections.py
# Ou com venv ativado: python scripts/test_connections.py
```

O script `test_connections.py` valida de forma somente leitura:
- Emissão independente de tokens OAuth 2.0 nas 4 audiências (`token_microsoft_graph`, `token_defender_for_endpoint`, `token_azure_log_analytics`, `token_azure_management`).
- Chamadas reais leves (`limit=1` / metadados) em `graph_defender_xdr`, `defender_for_endpoint`, `log_analytics_metadata` e `sentinel_arm_incidents`.
- Caso o Sentinel não esteja configurado no `.env`, os checks do Sentinel aparecem automaticamente como `SKIPPED`.

### 5.3 Executar a suíte de testes unitários (Opcional / Offline)

```powershell
uv run pytest -q
```

---

## 6. Integração com Clientes MCP (STDIO)

### Boas Práticas Críticas para Configuração JSON
1. **Zero segredos no JSON do cliente:** Aponte a variável `MCP_ENV_FILE` para o caminho absoluto do seu arquivo `.env` protegido no disco, em vez de colar `AZURE_CLIENT_SECRET` no arquivo de configuração da IDE.
2. **Sem flags de linha de comando inválidas:** O entrypoint `mcp_microsoft_security.server` (`mcp-microsoft-security`) **não recebe argumentos CLI** (como `--transport stdio`). Todo controle é feito via variáveis de ambiente (`MCP_TRANSPORT=stdio`, `MCP_ENV_FILE=...`).
3. **Barras no Windows:** Em arquivos JSON no Windows, utilize barras normais (`C:/caminho/para/...`) ou barras invertidas duplicadas (`C:\\caminho\\para\\...`). Barras simples (`\c`) quebram o parser JSON.

> Substitua `C:/caminho/para/mcp-microsoft-defender-xdr-sentinel` (Windows) ou `/opt/mcp-microsoft-defender-xdr-sentinel` (Linux/macOS) pelo diretório real onde você clonou o projeto.

---

### 6.1 Antigravity IDE

- **Windows:** `%USERPROFILE%\.gemini\antigravity\mcp_config.json`
- **Linux / macOS:** `~/.gemini/antigravity/mcp_config.json`

**Windows:**
```json
{
  "mcpServers": {
    "microsoft-security": {
      "command": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.venv/Scripts/python.exe",
      "args": ["-m", "mcp_microsoft_security.server"],
      "env": {
        "MCP_TRANSPORT": "stdio",
        "MCP_ENV_FILE": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.env"
      }
    }
  }
}
```

**Linux / macOS:**
```json
{
  "mcpServers": {
    "microsoft-security": {
      "command": "/opt/mcp-microsoft-defender-xdr-sentinel/.venv/bin/python",
      "args": ["-m", "mcp_microsoft_security.server"],
      "env": {
        "MCP_TRANSPORT": "stdio",
        "MCP_ENV_FILE": "/opt/mcp-microsoft-defender-xdr-sentinel/.env"
      }
    }
  }
}
```

---

### 6.2 LM Studio

- **Caminho do arquivo:**
  - **Windows:** `%USERPROFILE%\.lmstudio\mcp.json`
  - **Linux / macOS:** `~/.lmstudio/mcp.json`
- **Pela interface gráfica:** Abra o LM Studio → aba **Program** (ícone de terminal/plug à direita) → **Install** → **Edit mcp.json**.

```json
{
  "mcpServers": {
    "microsoft-security": {
      "command": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.venv/Scripts/python.exe",
      "args": ["-m", "mcp_microsoft_security.server"],
      "env": {
        "MCP_TRANSPORT": "stdio",
        "MCP_ENV_FILE": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.env"
      }
    }
  }
}
```

---

### 6.3 Claude Desktop

- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`
- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`

**Windows:**
```json
{
  "mcpServers": {
    "microsoft-security": {
      "command": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.venv/Scripts/python.exe",
      "args": ["-m", "mcp_microsoft_security.server"],
      "env": {
        "MCP_TRANSPORT": "stdio",
        "MCP_ENV_FILE": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.env"
      }
    }
  }
}
```

**macOS:**
```json
{
  "mcpServers": {
    "microsoft-security": {
      "command": "/opt/mcp-microsoft-defender-xdr-sentinel/.venv/bin/python",
      "args": ["-m", "mcp_microsoft_security.server"],
      "env": {
        "MCP_TRANSPORT": "stdio",
        "MCP_ENV_FILE": "/opt/mcp-microsoft-defender-xdr-sentinel/.env"
      }
    }
  }
}
```

*(Reinicie completamente o Claude Desktop pela bandeja do sistema após salvar o arquivo.)*

---

### 6.4 Cursor IDE

- **Por projeto:** `<raiz-do-workspace>/.cursor/mcp.json`
- **Global:** `%USERPROFILE%\.cursor\mcp.json` (Windows) ou `~/.cursor/mcp.json` (Linux/macOS)

```json
{
  "mcpServers": {
    "microsoft-security": {
      "command": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.venv/Scripts/python.exe",
      "args": ["-m", "mcp_microsoft_security.server"],
      "env": {
        "MCP_TRANSPORT": "stdio",
        "MCP_ENV_FILE": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.env"
      }
    }
  }
}
```

---

### 6.5 VS Code (GitHub Copilot Agent Mode)

- **Por workspace:** `.vscode/mcp.json`

> **Diferença importante no VS Code:** O esquema nativo do `.vscode/mcp.json` utiliza a chave raiz **`"servers"`** (e não `"mcpServers"`) juntamente com `"type": "stdio"`.

```json
{
  "servers": {
    "microsoft-security": {
      "type": "stdio",
      "command": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.venv/Scripts/python.exe",
      "args": ["-m", "mcp_microsoft_security.server"],
      "env": {
        "MCP_TRANSPORT": "stdio",
        "MCP_ENV_FILE": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.env"
      }
    }
  }
}
```

---

### 6.6 Alternativa Universal Invocando via `uv --directory`

Caso prefira invocar o binário `mcp-microsoft-security` via `uv` em qualquer um dos clientes acima:

```json
{
  "mcpServers": {
    "microsoft-security": {
      "command": "uv",
      "args": [
        "--directory",
        "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel",
        "run",
        "mcp-microsoft-security"
      ],
      "env": {
        "MCP_TRANSPORT": "stdio",
        "MCP_ENV_FILE": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.env"
      }
    }
  }
}
```

---

## 7. Execução Opcional via Docker, Streamable HTTP ou Systemd

### 7.1 Container Docker
```bash
docker compose build
docker compose run --rm -i mcp-microsoft-security
```

### 7.2 Modo `streamable-http` (Rede Interna Controlada)
Por padrão, `MCP_TRANSPORT=stdio` é o modo mais seguro para estações de analistas SOC (sem abrir portas TCP). Para operação centralizada em rede interna protegida por proxy TLS:
1. Configure no `.env`:
   ```dotenv
   MCP_TRANSPORT=streamable-http
   MCP_HOST=127.0.0.1
   MCP_PORT=8000
   ```
2. Inicie o servidor com `.venv/bin/mcp-microsoft-security` (ou `uv run mcp-microsoft-security`).

Consulte os artefatos de implantação em:
- [../deploy/docker/README.md](../deploy/docker/README.md) ([../Dockerfile](../Dockerfile) e [../docker-compose.yml](../docker-compose.yml))
- [../deploy/systemd/mcp-microsoft-security.service](../deploy/systemd/mcp-microsoft-security.service)

---

## Próximos Passos

- Configurar credenciais no Microsoft Entra ID: **[AUTHENTICATION.md](AUTHENTICATION.md)**
- Conceder permissões Graph, Defender for Endpoint e Azure RBAC: **[PERMISSIONS.md](PERMISSIONS.md)**
- Consultar todas as 36 ferramentas, 4 resources e 3 prompts: **[TOOLS.md](TOOLS.md)**
- Implantar o Workbook executivo no portal Defender: **[SOC_EXECUTIVE_DASHBOARD.md](SOC_EXECUTIVE_DASHBOARD.md)**
- Resolver erros comuns (`401`, `403`, `404`, `STDIO`): **[TROUBLESHOOTING.md](TROUBLESHOOTING.md)**
