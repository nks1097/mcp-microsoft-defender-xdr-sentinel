# MCP Microsoft Defender XDR & Sentinel

[![CI](https://github.com/nks1097/mcp-microsoft-defender-xdr-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/nks1097/mcp-microsoft-defender-xdr-sentinel/actions/workflows/ci.yml)
[![Security Checks](https://github.com/nks1097/mcp-microsoft-defender-xdr-sentinel/actions/workflows/security.yml/badge.svg)](https://github.com/nks1097/mcp-microsoft-defender-xdr-sentinel/actions/workflows/security.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%20%7C%203.12%2B-blue.svg)](https://www.python.org/)
[![MCP SDK](https://img.shields.io/badge/MCP%20SDK-1.6%2B-green.svg)](https://modelcontextprotocol.io/)
[![Modo Operacional](https://img.shields.io/badge/SOC-Read--Only%20Strict-critical.svg)](SECURITY.md)
[![Capacidades](https://img.shields.io/badge/capacidades-36%20Tools%20%7C%204%20Resources%20%7C%203%20Prompts-informational.svg)](docs/TOOLS.md)
[![Licença MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-blue.svg)](LICENSE)

Servidor **Model Context Protocol (MCP)** corporativo (`MCP-Microsoft-Security`), modular e **estritamente somente leitura (*read-only*)**, desenvolvido em Python para operações de **Security Operations Center (SOC)** sobre o ecossistema de segurança Microsoft.

Permite que analistas de segurança e assistentes de IA (**Antigravity IDE**, **LM Studio**, **Claude Desktop**, **Cursor**, **VS Code / GitHub Copilot** e agentes compatíveis com MCP) consultem, investiguem, correlacionem e gerem painéis executivos sobre incidentes, alertas, endpoints, vulnerabilidades, indicadores de ameaça (IOCs) e telemetria KQL em tempo real — com isolamento estrito de tokens OAuth 2.0, blindagem contra injeção de prompt e trilha de auditoria estruturada.

---

## Sumário

1. [Destaques e Plataformas Integradas](#1-destaques-e-plataformas-integradas)
2. [Arquitetura do Sistema](#2-arquitetura-do-sistema)
3. [Pré-requisitos (Software, Licenças e Rede)](#3-pré-requisitos-software-licenças-e-rede)
4. [Instalação Completa do Zero](#4-instalação-completa-do-zero)
5. [Passo a Passo Detalhado no Portal Microsoft (Entra ID, Defender & Sentinel)](#5-passo-a-passo-detalhado-no-portal-microsoft-entra-id-defender--sentinel)
6. [Configuração do `.env`, Uso Parcial e Validação](#6-configuração-do-env-uso-parcial-e-validação)
7. [Integração Passo a Passo com Clientes MCP](#7-integração-passo-a-passo-com-clientes-mcp)
8. [Catálogo Completo: 36 Ferramentas, 4 Resources e 3 Prompts SOC](#8-catálogo-completo-36-ferramentas-4-resources-e-3-prompts-soc)
9. [SOC Executive Dashboard Workbook](#9-soc-executive-dashboard-workbook)
10. [Estrutura de Pastas do Projeto](#10-estrutura-de-pastas-do-projeto)
11. [Solução Rápida de Problemas Comuns (Troubleshooting)](#11-solução-rápida-de-problemas-comuns-troubleshooting)
12. [Testes, Qualidade e Segurança (Modo Read-Only)](#12-testes-qualidade-e-segurança-modo-read-only)

---

## 1. Destaques e Plataformas Integradas

### Diferenciais Arquiteturais para SOC

- **36 Ferramentas Tipadas + 4 Resources + 3 Prompts SOC**: Cobertura ponta a ponta para triagem L1/L2, Threat Hunting KQL, gestão de vulnerabilidades (TVM), enriquecimento de Threat Intelligence, linha do tempo forense e métricas executivas.
- **Garantia Estrita de Somente Leitura (`ENABLE_READ_ONLY=true`)**: Nenhuma ferramenta isola máquinas, encerra incidentes, altera regras ou executa comandos de controle KQL (`.drop`, `.set`, `.alter`, `.ingest`, `.show`).
- **4 Audiências OAuth 2.0 Isoladas no MSAL (`TokenManager`)**: Tokens e caches em memória completamente independentes por API Microsoft — nunca reutiliza um token do Graph no Defender for Endpoint, Log Analytics ou Azure Resource Manager.
- **Defesa contra Prompt Injection e Vazamento de Segredos**: Toda telemetria externa é encapsulada como `"data_trust": "untrusted_external_data"`, e qualquer segredo, JWT, chave PEM ou cabeçalho `Bearer` é mascarado automaticamente em logs e erros.
- **Gerador Nativo do `SOC Executive Dashboard`**: Constrói artefatos prontos (`Notebook/1.0` e ARM Template) com métricas reais em 7 domínios de SOC para o portal **Microsoft Defender → Workbooks**.
- **Suporte a Ambientes Parciais**: Opera perfeitamente mesmo que sua organização utilize **apenas Defender XDR / MDE** (sem Sentinel) ou **apenas Microsoft Sentinel** (sem MDE).

### Plataformas Microsoft Integradas

| Plataforma | APIs / Planos Consultados | Principais Casos de Uso |
|---|---|---|
| **Microsoft Defender XDR** | Microsoft Graph Security v1.0 (`/security/alerts_v2`, `/security/incidents`, `/security/runHuntingQuery`) | Triagem de incidentes/alertas unificados, extração de evidências e *Advanced Hunting* KQL |
| **Microsoft Defender for Endpoint (MDE)** | MDE REST API (`/api/machines`, `/api/vulnerabilities`, `/api/recommendations`, `/api/exposureScore`, `/api/indicators`) | Inventário de dispositivos, alertas por host, CVEs (TVM), recomendações e *Exposure Score* |
| **Microsoft Sentinel (Control Plane)** | Azure Resource Manager REST API (`Microsoft.SecurityInsights` — versão padrão `2025-09-01`) | Incidentes do Sentinel, entidades correlacionadas e regras analíticas (*Analytics Rules*) |
| **Azure Monitor / Log Analytics** | Data Plane REST API (`https://api.loganalytics.azure.com/v1/workspaces/{id}/query` e `/metadata`) | Execução de consultas KQL validadas e descoberta dinâmica de tabelas e colunas do SIEM |
| **Microsoft Threat Intelligence** | Graph TI (`/security/threatIntelligence/hosts`, `reputation`, `passiveDns`, `articles`) + MDE Custom Indicators | Reputação de IPs e domínios, DNS passivo/reverso, artigos de TI e varredura de hashes/IOCs |

---

## 2. Arquitetura do Sistema

```text
Clientes MCP (Antigravity IDE / LM Studio / Claude Desktop / Cursor / VS Code)
        │  JSON-RPC 2.0 via STDIO (padrão local) ou Streamable HTTP (rede interna)
        ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│ FastMCP Server (src/mcp_microsoft_security/server.py)                        │
│  ├─ 36 Tools (12 módulos em tools/*.py) + 4 Resources + 3 Prompts SOC        │
│  ├─ Security Layer: Read-Only Guard, KQL Validator (bloqueio dot-commands),  │
│  │  OData Escaping, Secret Redaction, Rate Limiter, Prompt-Injection Shield, │
│  │  Audit Logger JSONL (exclusivamente em stderr / arquivo dedicado)         │
│  └─ Services & Engines:                                                      │
│     • IncidentService, HuntingService, CorrelationService                    │
│     • InvestigationService (Investigação 360°, Timeline UTC & Relatório SOC) │
│     • SOCDashboardEngine (7 Domínios KPI + Workbook Builder Notebook/1.0)    │
└───────────────────┬────────────────────────────────────┬─────────────────────┘
                    │                                    │
         Connectors Layer                      TokenManager (MSAL)
  ┌─────────────────┴─────────────────┐   (4 caches OAuth 2.0 independentes)
  │ Graph / Defender XDR & Graph TI   │◄── https://graph.microsoft.com/.default
  │ Microsoft Defender for Endpoint   │◄── https://api.securitycenter.microsoft.com/.default
  │ Azure Monitor / Log Analytics KQL │◄── https://api.loganalytics.io/.default
  │ Sentinel ARM & Workbooks Readiness│◄── https://management.azure.com/.default
  └───────────────────────────────────┘
```

Documentação arquitetural detalhada: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## 3. Pré-requisitos (Software, Licenças e Rede)

### 3.1. Software na Estação ou Servidor

- **Python** `>= 3.11` (homologado em Python `3.11` e `3.12`).
- **Git** para clonar o repositório.
- **uv** (gerenciador de pacotes Python recomendado pela velocidade e reprodutibilidade do `uv.lock`) **ou** `venv + pip` padrão do Python.
- *(Opcional)* **OpenSSL** ou **PowerShell** caso deseje gerar certificados X.509 para autenticação em produção.
- *(Opcional)* **Docker** / **Docker Compose** para execução containerizada.

### 3.2. Licenciamento e Permissões Microsoft (Por Módulo)

> [!TIP]
> **Você não precisa ter todos os produtos Microsoft para usar este MCP.** Configure apenas as credenciais e variáveis dos módulos licenciados no seu tenant; os demais módulos são ignorados de forma segura ou reportados em `information_gaps`.

| Módulo / Ferramentas | Licenciamento Microsoft Típico | Acesso Necessário no Tenant |
|---|---|---|
| **Defender XDR (Alertas, Incidentes, Advanced Hunting)** | Microsoft Defender XDR / Microsoft 365 E5 Security | App Registration + Graph Application Permissions com *Admin Consent* |
| **Defender for Endpoint (Máquinas, TVM, Exposição)** | Microsoft Defender for Endpoint Plan 1 / Plan 2 (ou M365 E5) | App Registration + `WindowsDefenderATP` Application Permissions com *Admin Consent* |
| **Microsoft Sentinel & Log Analytics KQL** | Assinatura Azure com Log Analytics Workspace / Microsoft Sentinel ativo | Azure RBAC (`Log Analytics Reader` e `Microsoft Sentinel Reader`) no Workspace |
| **Threat Intelligence (Graph TI & Indicadores)** | Microsoft Defender XDR / MDE *(enriquecimento avançado de host/DNS passivo pode requerer licença MDTI conforme o endpoint)* | Graph `ThreatIntelligence.Read.All` e MDE `Ti.Read.All` |

### 3.3. Conectividade de Rede (Saída HTTPS — Porta TCP `443`)

Caso sua estação ou servidor opere atrás de proxy ou firewall corporativo, libere saída HTTPS (`443`) para os seguintes destinos oficiais Microsoft:

- `https://login.microsoftonline.com` — Emissão de tokens OAuth 2.0 (Microsoft Entra ID)
- `https://graph.microsoft.com` — Microsoft Graph Security API v1.0 (Defender XDR & Graph TI)
- `https://api.securitycenter.microsoft.com` *(ou `https://api.security.microsoft.com` conforme `DEFENDER_API_AUDIENCE`)* — Defender for Endpoint API
- `https://api.loganalytics.azure.com` — Execução de consultas KQL e metadados do Log Analytics
- `https://management.azure.com` — API Azure Resource Manager (Microsoft Sentinel e verificação de Workbooks)

---

## 4. Instalação Completa do Zero

### 4.1. Clonar o Repositório

```bash
git clone https://github.com/nks1097/mcp-microsoft-defender-xdr-sentinel.git
cd mcp-microsoft-defender-xdr-sentinel
```

---

### 4.2. Opção A (Recomendada): Instalação com `uv`

Caso ainda não possua o `uv` instalado na máquina:

**Instalar o `uv` no Windows (PowerShell):**
```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
# Alternativa via Winget:
# winget install --id=Astral-sh.uv -e
```

**Instalar o `uv` no Linux / macOS:**
```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

*(Feche e reabra o terminal caso o comando `uv` ainda não esteja no `PATH`).*

**Criar o ambiente virtual `.venv` e instalar todas as dependências travadas (`uv.lock`):**
```bash
uv sync --python 3.12
```

---

### 4.3. Opção B (Alternativa sem `uv`): Python `venv` + `pip`

Se preferir utilizar exclusivamente ferramentas nativas do Python (`>= 3.11`):

**No Windows (PowerShell):**

> [!TIP]
> Caso o PowerShell exiba o erro `running scripts is disabled on this system` ao ativar o ambiente virtual, libere a execução de scripts assinados/locais para o seu usuário atual:
> ```powershell
> Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
> ```

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e .
```

**No Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e .
```

*(Nota: caso deseje instalar também as ferramentas de desenvolvimento como `pytest`, `ruff` e `mypy` via `pip >= 25.1`, execute `pip install --group dev -e .`).*

---

### 4.4. Criar o Arquivo Local `.env`

Copie o modelo `.env.example` para `.env` na raiz do projeto (o `.gitignore` já garante que o `.env` nunca seja enviado ao Git):

**Windows (PowerShell):**
```powershell
Copy-Item .env.example .env
```

**Windows (CMD):**
```cmd
copy .env.example .env
```

**Linux / macOS (restringindo leitura apenas ao dono do arquivo):**
```bash
cp .env.example .env
chmod 600 .env
```

Guia complementar de instalação: [docs/INSTALLATION.md](docs/INSTALLATION.md).

---

## 5. Passo a Passo Detalhado no Portal Microsoft (Entra ID, Defender & Sentinel)

Siga os **5 passos** abaixo exatamente na ordem apresentada para registrar o aplicativo somente leitura no seu tenant Microsoft.

### Passo 1: Criar o App Registration no Microsoft Entra ID

1. Acesse o centro de administração do **Microsoft Entra** em `https://entra.microsoft.com` (ou acesse `https://portal.azure.com` e busque por **Microsoft Entra ID**).
2. No menu lateral esquerdo, expanda **Applications** ou **Registrar um aplicativo** (*Aplicativos* / *Identidade → Aplicativos*) e clique em **App registrations** (*Registros de aplicativo*).
3. Clique em **+ New registration** (*Novo registro*) no topo.
4. Preencha os campos:
   - **Name**: `mcp-microsoft-security-readonly` (ou nome conforme padrão da sua empresa).
   - **Supported account types**: marque **Accounts in this organizational directory only (Single tenant)** ou em **Portugues**: **Somente locatário único** .
   - **Redirect URI**: **deixe em branco** (o servidor autentica como serviço/daemon via *OAuth 2.0 Client Credentials*).
5. Clique em **Register** (*Registrar*).

![Microsoft Entra ID App Registration](docs/images/1.png)

6. Você será direcionado para a tela **Overview** (*Visão geral*) do aplicativo. Copie os dois códigos UUID exibidos no topo para o seu `.env`:
   - **Directory (tenant) ID** / **ID do diretório (locatário)** → cole em `AZURE_TENANT_ID`
   - **Application (client) ID** / **ID do aplicativo (cliente)** → cole em `AZURE_CLIENT_ID`

> [!NOTE]
> O **Object ID** (*ID do Objeto*) exibido nessa página identifica o objeto de registro do aplicativo no diretório e **não** deve ser utilizado como `AZURE_CLIENT_ID`.

![Microsoft Entra ID App Registration](docs/images/1.1.png)

---

### Passo 2: Criar a Credencial (Client Secret OU Certificado X.509)

Escolha **uma** das duas opções abaixo (em produção, o código prioriza automaticamente o Certificado X.509 caso ambos estejam preenchidos):

#### Opção 2A — Client Secret (Mais Rápido para Laboratório / Ambientes Controlados)

1. Dentro do seu App Registration, clique em **Certificates & secrets** (*Certificados e segredos*) no menu lateral.
2. Abra a aba **Client secrets** (*Segredos do cliente*) e clique em **+ New client secret** (*Novo segredo do cliente*).
3. Informe uma descrição (ex.: `MCP SOC Read-Only`) e o prazo de expiração desejado, depois clique em **Add** (*Adicionar*).

![Microsoft Entra ID App Registration](docs/images/2.png)

> [!WARNING]
> **ERRO MAIS COMUM (`AADSTS7000215`):** Após clicar em *Add*, o portal exibirá duas colunas: **Value** (*Valor*) e **Secret ID** (*ID do segredo*).
> - Copie imediatamente a coluna **Value** e cole em `AZURE_CLIENT_SECRET` no `.env` (o *Value* nunca mais será exibido após sair da tela!).
> - **NUNCA copie a coluna `Secret ID`** (que possui formato UUID `xxxxxxxx-xxxx-...`). Colar o *Secret ID* no `.env` resultará em falha de autenticação HTTP 401.

![Microsoft Entra ID Client Secret](docs/images/2.1.png)

#### Opção 2B — Certificado X.509 (Recomendado para Produção)

Para máxima segurança em produção, gere um par de chaves RSA 4096 bits. O arquivo público (`.crt` / `.cer`) é enviado ao Entra ID, enquanto a chave privada PEM (`.pem`) permanece protegida localmente na estação/servidor.

**Gerando no Linux / macOS (ou Git Bash / WSL no Windows) com `openssl`:**
```bash
# 1. Gera a chave privada PEM (mcp-client-key.pem) e o certificado público (mcp-client-cert.crt)
openssl req -x509 -newkey rsa:4096 -sha256 -days 365 -nodes \
  -keyout mcp-client-key.pem \
  -out mcp-client-cert.crt \
  -subj "/CN=mcp-microsoft-security-readonly"

# 2. Restringe permissões da chave privada
chmod 600 mcp-client-key.pem

# 3. Exibe o Thumbprint SHA-1 (40 caracteres hexadecimais — o MCP aceita com ou sem ':')
openssl x509 -in mcp-client-cert.crt -noout -fingerprint -sha1
```

**Gerando no Windows com PowerShell + OpenSSL (incluso no Git for Windows):**
```powershell
# 1. Cria o certificado autoassinado RSA 4096 no repositório do usuário atual
$cert = New-SelfSignedCertificate `
  -Subject "CN=mcp-microsoft-security-readonly" `
  -CertStoreLocation "Cert:\CurrentUser\My" `
  -KeyExportPolicy Exportable `
  -KeySpec Signature `
  -KeyLength 4096 `
  -HashAlgorithm SHA256 `
  -NotAfter (Get-Date).AddYears(1)

# 2. Exibe o Thumbprint SHA-1 pronto para colar em AZURE_CLIENT_CERT_THUMBPRINT
Write-Host "AZURE_CLIENT_CERT_THUMBPRINT=$($cert.Thumbprint)"

# 3. Exporta o certificado público (.cer) para fazer upload no Microsoft Entra ID
Export-Certificate -Cert $cert -FilePath ".\mcp-client-cert.cer"

# 4. Exporta temporariamente o PFX e extrai a chave privada PEM para AZURE_CLIENT_CERT_PATH
$tempPwd = ConvertTo-SecureString -String "TempExportPass!2026" -Force -AsPlainText
Export-PfxCertificate -Cert $cert -FilePath ".\mcp-client-temp.pfx" -Password $tempPwd
openssl pkcs12 -in ".\mcp-client-temp.pfx" -nocerts -nodes -out ".\mcp-client-key.pem" -passin pass:TempExportPass!2026
Remove-Item ".\mcp-client-temp.pfx" -Force
```

**Enviar o certificado público ao Microsoft Entra ID:**
1. No App Registration → **Certificates & secrets** → aba **Certificates** (*Certificados*) → **Upload certificate** (*Carregar certificado*).
2. Selecione o arquivo público **`mcp-client-cert.crt`** (ou **`mcp-client-cert.cer`**) e clique em **Add**.
3. No `.env`, preencha `AZURE_CLIENT_CERT_PATH` (caminho absoluto para `mcp-client-key.pem`) e `AZURE_CLIENT_CERT_THUMBPRINT` (os 40 caracteres hexadecimais do SHA-1), deixando `AZURE_CLIENT_SECRET=` vazio. *(Se a chave PEM tiver senha, informe-a em `AZURE_CLIENT_CERT_PASSWORD`).*

---

### Passo 3: Conceder API Permissions (Graph & Defender for Endpoint) + Admin Consent

> [!IMPORTANT]
> Selecione sempre **Application permissions** (*Permissões de aplicativo*). **NUNCA selecione *Delegated permissions***, pois o servidor MCP executa sem login interativo de usuário.


#### Acesse: Registros de aplicativo → MCP-Microsoft-Security → Permissões de API → Adicionar uma permissão → Microsoft Graph → Permissões de aplicativo.

![Microsoft Entra ID App Registration](docs/images/3.png)

![Microsoft Entra ID App Registration](docs/images/4.png)

![Microsoft Entra ID App Registration](docs/images/5.png)

#### Pesquise e adicione as 5 permissões.

![Microsoft Entra ID App Registration](docs/images/6.png)

#### Depois clique em Conceder consentimento do administrador


#### 3.1. Permissões do Microsoft Graph (Defender XDR & Threat Intelligence)

1. No menu lateral do App Registration, clique em **API permissions** (*Permissões de API*) → **+ Add a permission** (*Adicionar uma permissão*).
2. Clique no card **Microsoft Graph** → clique em **Application permissions** (*Permissões de aplicativo*).
3. Pesquise e marque exatamente estas **4 permissões somente leitura**:

   - `SecurityAlert.Read.All`
   - `SecurityIncident.Read.All`
   - `ThreatHunting.Read.All`
   - `ThreatIntelligence.Read.All`
   - `ThreatIndicators.Read.All`
     
4. Clique em **Add permissions** (*Adicionar permissões*).

#### 3.2. Permissões do Microsoft Defender for Endpoint (`WindowsDefenderATP`)

*(Pule este subpasso apenas se sua empresa não utiliza Microsoft Defender for Endpoint).*

1. Ainda em **API permissions**, clique novamente em **+ Add a permission**.
2. No topo da janela lateral, mude para a aba **APIs my organization uses** (*APIs que minha organização usa*).
3. Na caixa de pesquisa, digite **`WindowsDefenderATP`** (ou **`Microsoft Defender for Endpoint`**) e clique no resultado exibido.
4. Clique em **Application permissions** (*Permissões de aplicativo*).
5. Expanda as categorias e marque exatamente estas **6 permissões somente leitura**:

   - `Alert.Read.All`
   - `Machine.Read.All`
   - `Score.Read.All`
   - `SecurityRecommendation.Read.All`
   - `Ti.Read.All`
   - `Vulnerability.Read.All`

![Microsoft Entra ID App Registration](docs/images/7.png)

![Microsoft Entra ID App Registration](docs/images/8.png)
     
6. Clique em **Add permissions**.

#### 3.3. Conceder Consentimento do Administrador (Obrigatório!)

1. De volta à lista de **API permissions**, clique no botão **`✔ Grant admin consent for <Nome do Seu Tenant>`** (*Conceder consentimento do administrador para...*) *(requer perfil Global Administrator, Privileged Role Administrator ou Application Administrator com privilégio de consentimento)*.
2. Confirme clicando em **Yes** (*Sim*).
3. Confira se **todas** as permissões configuradas exibem o selo verde **`Granted for <Seu Tenant>`** (*Concedido para...*) na coluna **Status**. *(Caso apareça `User.Read` como permissão delegada criada automaticamente pelo portal, ela não substitui as permissões de aplicação utilizadas pelo MCP e não é necessária para o servidor).*

![Microsoft Entra API Permissions](docs/images/05-api-permissions.jpg)

![Microsoft Entra ID App Registration](docs/images/9.png)

---

### Passo 4: Conceder Azure RBAC (IAM) para o Microsoft Sentinel e Log Analytics

*(Pule os Passos 4 e 5 caso sua organização utilize apenas Defender XDR / MDE sem Microsoft Sentinel).*

> [!IMPORTANT]
> **Onde configurar permissões do Sentinel?** O acesso ao Microsoft Sentinel e ao Log Analytics **NÃO é configurado em `API permissions` no Entra ID**! Ele funciona por meio de papéis **Azure RBAC (IAM)** atribuídos diretamente no Log Analytics Workspace (ou no seu Resource Group) dentro do Portal Azure.

1. Acesse o **Portal Azure** em `https://portal.azure.com`.
2. Na barra de busca superior, pesquise por **Log Analytics workspaces** ou **Grupos de recursos** e Localize o grupo de recursos do Sentinel.
3. No menu lateral esquerdo do Workspace, clique em **Access control (IAM)** (*Controle de acesso (IAM)*).
4. Clique em **+ Add** → **Add role assignment** (*Adicionar atribuição de função*).

![Microsoft Entra ID App Registration](docs/images/10.png)

5. Na aba **Role** (*Função* → *Job function roles*), atribua os seguintes papéis de leitura ao seu aplicativo:
   - **`Log Analytics Reader`** *(Leitor do Log Analytics)* — **Obrigatório** para consultas KQL (`run_sentinel_query`), metadados (`get_sentinel_tables`) e métricas do Dashboard.
   - **`Microsoft Sentinel Reader`** *(Leitor do Microsoft Sentinel)* — **Obrigatório** para listar incidentes, entidades e regras analíticas via API ARM.
   - **`Workbook Reader`** *(Opcional)* — Recomendado caso utilize `check_workbook_publish_readiness` para inspecionar Workbooks compartilhados no Resource Group *(atribua no escopo do **Resource Group** do Workspace)*.
6. Para atribuir cada papel:
   - Na aba **Função**, pesquise por `Leitor do Microsoft Sentinel` e selecione **`Leitor do Microsoft Sentinel`** (*Microsoft Sentinel Reader*). Clique em **Next** (*Seguinte*).

![Microsoft Entra ID App Registration](docs/images/11.png)
   

![Azure RBAC - Sentinel Reader Role](docs/images/08-azure-rbac-sentinel-role.png)

   - Em **Assign access to** (*Atribuir acesso a*), mantenha **User, group, or service principal** (*Utilizador, grupo ou principal de serviço*).
   - Clique em **+ Select members** (*Selecionar membros*), **digite o nome exato do seu App Registration** (ex.: `MCP-Microsoft-Security`), selecione o Service Principal correspondente e clique em **Review + assign** (*Rever + atribuir*).

![Microsoft Entra ID App Registration](docs/images/12.png)


![Azure RBAC - Select Service Principal](docs/images/07-azure-rbac-select-member.png)

7. Confirme na lista **Atribuições de funções** (*Role assignments*) do Workspace que o aplicativo aparece como **Principal de serviço** com a função atribuída:

![Azure RBAC - Workspace IAM](docs/images/12.1.png)

*(Nota: o Azure RBAC pode levar de **2 a 5 minutos** para propagar após a atribuição. O papel **`Workbook Contributor`** NÃO é necessário para o servidor MCP, sendo exigido apenas para o administrador ou pipeline que optar por publicar o Workbook via Azure CLI `az deployment group create`).*

---

### Passo 5: Copiar os Identificadores do Azure e do Sentinel Workspace

Ainda no **Portal Azure** (`https://portal.azure.com`), dentro do seu **Log Analytics Workspace**, clique em **Overview** (*Visão geral* / *Descrição geral*) no menu lateral esquerdo e copie os 4 valores abaixo para o `.env`:

![Microsoft Sentinel Log Analytics Workspace](docs/images/13.png)

| Variável no `.env` | Campo na tela *Overview* do Log Analytics Workspace | Formato Esperado |
|---|---|---|
| `AZURE_SUBSCRIPTION_ID` | **Subscription ID** (*ID da Subscrição*) | UUID / GUID (ex.: `22222222-2222-2222-2222-222222222222`) |
| `AZURE_RESOURCE_GROUP` | **Resource group** (*Grupo de recursos*) | Texto (ex.: `rg-soc-producao`) |
| `SENTINEL_WORKSPACE_ID` | **Workspace ID** (*ID da área de trabalho*) | **UUID / GUID** (ex.: `33333333-3333-3333-3333-333333333333`) |
| `SENTINEL_WORKSPACE_NAME` | **Nome do Workspace** (Nome da Área de Trabalho) | Texto (ex.: `law-soc-producao`) |

> [!WARNING]
> **Não confunda `SENTINEL_WORKSPACE_ID` com `SENTINEL_WORKSPACE_NAME`!**
> - `SENTINEL_WORKSPACE_ID` exige obrigatoriamente o **GUID** (usado pela API `api.loganalytics.azure.com`).
> - `SENTINEL_WORKSPACE_NAME` exige o **nome textual** do recurso (usado na URL ARM `management.azure.com`).

Guias aprofundados: [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md) e [docs/PERMISSIONS.md](docs/PERMISSIONS.md).

---

## 6. Configuração do `.env`, Uso Parcial e Validação

### 6.1. Referência Completa de Variáveis de Ambiente

#### A. Autenticação Microsoft Entra ID

| Variável | Obrigatória? | Padrão | Descrição |
|---|:---:|---|---|
| `AZURE_TENANT_ID` | **Sim** | *(vazio)* | UUID do locatário (*Directory / Tenant ID*) no Microsoft Entra ID. |
| `AZURE_CLIENT_ID` | **Sim** | *(vazio)* | UUID do aplicativo (*Application / Client ID*) do App Registration. |
| `AZURE_CLIENT_SECRET` | Condicional | *(vazio)* | **Value** (*Valor*) do Client Secret. Obrigatório se não usar certificado X.509. |
| `AZURE_CLIENT_CERT_PATH` | Condicional | *(vazio)* | Caminho local do arquivo PEM contendo a chave privada do certificado X.509 (recomendado em produção). |
| `AZURE_CLIENT_CERT_THUMBPRINT` | Condicional | *(vazio)* | Impressão digital SHA-1 (40 caracteres hexadecimais) do certificado enviado ao Entra ID. |
| `AZURE_CLIENT_CERT_PASSWORD` | Não | *(vazio)* | Senha da chave privada PEM, caso o arquivo `.pem` seja criptografado. |
| `AZURE_KEY_VAULT_URL` | Não | *(vazio)* | URL `https://...` reservada como ponto de extensão para integração futura com Azure Key Vault. |

#### B. Microsoft Sentinel, Log Analytics & Defender for Endpoint

| Variável | Obrigatória? | Padrão | Descrição |
|---|:---:|---|---|
| `SENTINEL_WORKSPACE_ID` | Para KQL Sentinel | *(vazio)* | **UUID (GUID)** do Log Analytics Workspace. Habilita `run_sentinel_query` e `get_sentinel_tables`. |
| `AZURE_SUBSCRIPTION_ID` | Para ARM Sentinel | *(vazio)* | UUID da Assinatura Azure onde reside o Workspace do Sentinel. |
| `AZURE_RESOURCE_GROUP` | Para ARM Sentinel | *(vazio)* | Nome do Resource Group do Workspace do Sentinel. |
| `SENTINEL_WORKSPACE_NAME` | Para ARM Sentinel | *(vazio)* | Nome textual do Log Analytics Workspace conectado ao Sentinel. |
| `SENTINEL_API_VERSION` | Não | `2025-09-01` | Versão da API ARM `Microsoft.SecurityInsights`. Mantenha o padrão. |
| `DEFENDER_API_AUDIENCE` | Não | `https://api.securitycenter.microsoft.com/.default` | Audience OAuth 2.0 do MDE (`WindowsDefenderATP`). Aceita também `https://api.security.microsoft.com/.default` quando aplicável. |

#### C. Servidor MCP, Controles Operacionais, Segurança e Auditoria

| Variável | Padrão | Valores Aceitos / Limites | Descrição |
|---|---|---|---|
| `MCP_ENV_FILE` | `.env` | Caminho de arquivo | Variável de ambiente opcional usada nos clientes MCP para apontar o caminho absoluto do `.env`. |
| `MCP_SERVER_NAME` | `MCP-Microsoft-Security` | Texto | Nome anunciado pelo servidor durante o handshake MCP. |
| `MCP_TRANSPORT` | `stdio` | `stdio` \| `streamable-http` | Transporte de comunicação (`stdio` para IDEs/Desktop; `streamable-http` para rede interna). |
| `MCP_HOST` | `127.0.0.1` | IP / Hostname | Interface de bind quando `MCP_TRANSPORT=streamable-http` (mantenha `127.0.0.1` ou proteja com TLS/proxy). |
| `MCP_PORT` | `8000` | `1` a `65535` | Porta TCP quando `MCP_TRANSPORT=streamable-http`. |
| `ENABLE_READ_ONLY` | `true` | `true` *(obrigatório na v1)* | Bloqueia qualquer operação mutante ou comando de controle KQL. Definir `false` aborta a inicialização. |
| `ENABLE_AUDIT_LOG` | `true` | `true` \| `false` | Ativa trilha de auditoria JSONL por chamada com `correlation_id`, duração e redação de segredos. |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` | Nível de detalhamento dos logs operacionais enviados para `stderr`. |
| `REQUEST_TIMEOUT` | `30` | `1.0` a `300.0` (segundos) | Timeout por requisição HTTPS às APIs Microsoft. |
| `MAX_RETRIES` | `3` | `0` a `10` | Retentativas automáticas com *exponential backoff* e *jitter* (`Retry-After`) para HTTP `429` e `5xx`. |
| `MAX_RESULTS` | `100` | `1` a `1000` | Teto máximo de registros retornados por página/consulta para proteger a janela de contexto do LLM. |
| `RATE_LIMIT_REQUESTS_PER_MINUTE` | `60` | `1` a `1000` | Limite interno de requisições por minuto enviadas pelo servidor às APIs Microsoft. |
| `LOG_FILE_PATH` | *(vazio)* | Caminho de arquivo | Grava cópia dos logs operacionais em arquivo (além do `stderr`; `stdout` permanece 100% limpo). |
| `AUDIT_LOG_FILE_PATH` | *(vazio)* | Caminho de arquivo | Grava trilha dedicada de auditoria em formato JSON Lines (ex.: `logs/audit.jsonl`). |

---

### 6.2. Exemplo de `.env` Preenchido (Com UUIDs Fictícios de Referência)

![Environment Configuration](docs/images/04-env-configuration.png)

> [!IMPORTANT]
> As variáveis `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_SUBSCRIPTION_ID` e `SENTINEL_WORKSPACE_ID` passam por validação estrita de formato UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`). Se você não for utilizar uma variável opcional, **deixe-a totalmente em branco após o `=`** (nunca escreva textos como `<meu-id>` ou `nao-usado`).

```ini
# --- Microsoft Entra ID (obrigatórios para autenticação ao vivo; UUIDs fictícios de exemplo) ---
AZURE_TENANT_ID=11111111-1111-1111-1111-111111111111
AZURE_CLIENT_ID=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee

# Opção A: Client Secret (copie o VALUE do portal, nunca o Secret ID)
AZURE_CLIENT_SECRET=coloque_aqui_o_VALUE_do_client_secret

# Opção B: Certificado X.509 para Produção (deixe em branco se usar Client Secret)
AZURE_CLIENT_CERT_PATH=
AZURE_CLIENT_CERT_THUMBPRINT=
AZURE_CLIENT_CERT_PASSWORD=

# --- Microsoft Sentinel & Log Analytics (opcionais; deixe vazio se usar apenas Defender) --
# Quando utilizar Sentinel/KQL, preencha UUIDs válidos para AZURE_SUBSCRIPTION_ID e
# SENTINEL_WORKSPACE_ID, além dos nomes do Resource Group e do Workspace:
AZURE_SUBSCRIPTION_ID=
AZURE_RESOURCE_GROUP=
SENTINEL_WORKSPACE_ID=
SENTINEL_WORKSPACE_NAME=
SENTINEL_API_VERSION=2025-09-01

# --- Microsoft Defender for Endpoint ------------------------------------------
DEFENDER_API_AUDIENCE=https://api.securitycenter.microsoft.com/.default

# --- Servidor MCP e Controles de Segurança ------------------------------------
MCP_SERVER_NAME=MCP-Microsoft-Security
MCP_TRANSPORT=stdio
LOG_LEVEL=INFO
REQUEST_TIMEOUT=30
MAX_RETRIES=3
MAX_RESULTS=100
RATE_LIMIT_REQUESTS_PER_MINUTE=60
ENABLE_AUDIT_LOG=true
ENABLE_READ_ONLY=true
```

---

### 6.3. Como Funciona o Uso Parcial (Apenas Defender ou Apenas Sentinel)

- **Cenário 1 — Apenas Defender XDR e/ou Defender for Endpoint (sem Sentinel):**
  Deixe `AZURE_SUBSCRIPTION_ID=`, `AZURE_RESOURCE_GROUP=`, `SENTINEL_WORKSPACE_ID=` e `SENTINEL_WORKSPACE_NAME=` vazios. Todas as ferramentas de XDR, MDE e Threat Intelligence funcionarão normalmente. Nas ferramentas multi-fonte (`investigate_ip`, `investigate_hash`, `investigate_domain`, `generate_investigation_summary`), o servidor coleta tudo do Defender e apenas registra no campo `information_gaps` que o Sentinel não está configurado, sem gerar erro.
- **Cenário 2 — Sentinel somente via Log Analytics KQL (sem coordenadas ARM):**
  Se você preencher apenas `SENTINEL_WORKSPACE_ID` (deixando Subscription, Resource Group ou Workspace Name em branco), `run_sentinel_query` e `get_sentinel_tables` funcionam normalmente, e `get_sentinel_incidents` / `get_sentinel_incident_details` realizam **fallback automático** consultando a tabela KQL `SecurityIncident`! *(Apenas `get_sentinel_analytics_rules`, `get_sentinel_entities` e `check_workbook_publish_readiness` exigem as coordenadas ARM completas).*
- **Cenário 3 — Apenas Microsoft Sentinel (sem licença Defender for Endpoint):**
  Configure o App Registration apenas com os papéis Azure RBAC (`Log Analytics Reader` e `Microsoft Sentinel Reader`) e as variáveis do Sentinel. Todas as ferramentas de incidentes, entidades, regras analíticas e consultas KQL do Sentinel operarão integralmente.

---

### 6.4. Validar Configuração e Testar Conexões Reais

Antes de conectar ao seu cliente de IA, execute os dois diagnósticos incluídos no projeto:

#### 1. Validação Offline de Sintaxe e Prontidão (`validate_config.py`)

Verifica formatos UUID, método de autenticação ativo, arquivos de certificado e quais serviços estão prontos — **sem imprimir nenhum segredo**:

```bash
# Com uv:
uv run python scripts/validate_config.py

# Ou com .venv ativado (pip):
python scripts/validate_config.py
```

**Saída esperada (`exit code 0`):**
```json
{
  "configuration_valid": true,
  "summary": {
    "mcp_server_name": "MCP-Microsoft-Security",
    "mcp_transport": "stdio",
    "enable_read_only": true,
    "auth_method": "client_secret",
    "auth_configured": true,
    "sentinel_workspace_configured": true,
    "sentinel_arm_configured": true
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

#### 2. Teste de Autenticação MSAL e Conectividade nas APIs Microsoft (`test_connections.py`)

Adquire tokens reais em cada audiência isolada e executa sondas leves somente leitura (`limit=1` e `/metadata`) nos serviços configurados:

```bash
# Com uv:
uv run python scripts/test_connections.py

# Ou com .venv ativado (pip):
python scripts/test_connections.py
```

**Saída esperada quando tudo está autenticado e autorizado (`exit code 0`):**
```json
{
  "auth_configured": true,
  "auth_method": "client_secret",
  "checks": {
    "token_microsoft_graph": "OK",
    "token_defender_for_endpoint": "OK",
    "token_azure_log_analytics": "OK",
    "token_azure_management": "OK",
    "graph_defender_xdr": "OK",
    "defender_for_endpoint": "OK",
    "log_analytics_metadata": "OK",
    "sentinel_arm_incidents": "OK"
  },
  "status": "COMPLETED"
}
```

*(Se você não configurou o Sentinel, `token_azure_log_analytics` e `token_azure_management` aparecerão como `"SKIPPED (...)"`, o que é esperado).*

Detalhes adicionais: [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

---

## 7. Integração Passo a Passo com Clientes MCP

> [!IMPORTANT]
> **Boas Práticas na Configuração dos Clientes MCP:**
> 1. **Zero segredos no JSON:** Nunca coloque `AZURE_CLIENT_SECRET` dentro do JSON do cliente MCP. Passe apenas `"MCP_ENV_FILE"` apontando para o caminho absoluto do seu `.env`.
> 2. **Caminhos absolutos:** Substitua `C:/caminho/para/mcp-microsoft-defender-xdr-sentinel` (Windows) ou `/opt/mcp-microsoft-defender-xdr-sentinel` (Linux/macOS) pelo diretório real onde você clonou o repositório *(dica: no JSON do Windows, você pode usar barras normais `/` ou barras duplas `\\`)*.
> 3. **Sem flags de CLI em `args`:** O módulo `mcp_microsoft_security.server` lê todas as opções de variáveis de ambiente (`MCP_TRANSPORT`, `MCP_ENV_FILE`), portanto `args` deve conter apenas `["-m", "mcp_microsoft_security.server"]`.

---

### 7.1. Antigravity IDE (`mcp_config.json`)

Abra a configuração MCP do Antigravity IDE:
- **Windows:** `%USERPROFILE%\.gemini\antigravity\mcp_config.json`
- **Linux / macOS:** `~/.gemini/antigravity/mcp_config.json`

**Windows:**
```json
{
  "mcpServers": {
    "microsoft-security": {
      "command": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.venv/Scripts/python.exe",
      "args": ["-m", "mcp_microsoft_security.server"],
      "cwd": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel",
      "env": {
        "MCP_ENV_FILE": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.env",
        "MCP_TRANSPORT": "stdio"
      }
    }
  }
}
```
![Microsoft Sentinel Log Analytics Workspace](docs/images/14.png)

imagem exemplo de configuração no antigravity ide

**Linux / macOS:**
```json
{
  "mcpServers": {
    "microsoft-security": {
      "command": "/opt/mcp-microsoft-defender-xdr-sentinel/.venv/bin/python",
      "args": ["-m", "mcp_microsoft_security.server"],
      "cwd": "/opt/mcp-microsoft-defender-xdr-sentinel",
      "env": {
        "MCP_ENV_FILE": "/opt/mcp-microsoft-defender-xdr-sentinel/.env",
        "MCP_TRANSPORT": "stdio"
      }
    }
  }
}
```

---

### 7.2. LM Studio (`mcp.json`)

No **LM Studio** (`0.3.17+`), abra o painel lateral direito no chat → aba **Program** (ícone de plug/terminal) → **Install** → **Edit `mcp.json`**, ou edite diretamente:
- **Windows:** `%USERPROFILE%\.lmstudio\mcp.json`
- **Linux / macOS:** `~/.lmstudio/mcp.json`

```json
{
  "mcpServers": {
    "microsoft-security": {
      "command": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.venv/Scripts/python.exe",
      "args": ["-m", "mcp_microsoft_security.server"],
      "env": {
        "MCP_ENV_FILE": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.env",
        "MCP_TRANSPORT": "stdio",
        "LOG_LEVEL": "INFO"
      }
    }
  }
}
```

*(No Linux/macOS, troque `command` para `"/opt/mcp-microsoft-defender-xdr-sentinel/.venv/bin/python"` e `MCP_ENV_FILE` para `"/opt/mcp-microsoft-defender-xdr-sentinel/.env"`).*

---

### 7.3. Claude Desktop (`claude_desktop_config.json`)

Edite o arquivo de configuração do Claude Desktop e reinicie o aplicativo:
- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`
- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`

**Windows:**
```json
{
  "mcpServers": {
    "microsoft-security": {
      "command": "C:\\caminho\\para\\mcp-microsoft-defender-xdr-sentinel\\.venv\\Scripts\\python.exe",
      "args": ["-m", "mcp_microsoft_security.server"],
      "env": {
        "MCP_ENV_FILE": "C:\\caminho\\para\\mcp-microsoft-defender-xdr-sentinel\\.env",
        "MCP_TRANSPORT": "stdio",
        "LOG_LEVEL": "INFO"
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
        "MCP_ENV_FILE": "/opt/mcp-microsoft-defender-xdr-sentinel/.env",
        "MCP_TRANSPORT": "stdio",
        "LOG_LEVEL": "INFO"
      }
    }
  }
}
```

---

### 7.4. Cursor (`.cursor/mcp.json`)

Crie `.cursor/mcp.json` na raiz do seu workspace ou configure globalmente em `%USERPROFILE%\.cursor\mcp.json` (Windows) / `~/.cursor/mcp.json` (Linux/macOS):

```json
{
  "mcpServers": {
    "microsoft-security": {
      "command": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.venv/Scripts/python.exe",
      "args": ["-m", "mcp_microsoft_security.server"],
      "env": {
        "MCP_ENV_FILE": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.env",
        "MCP_TRANSPORT": "stdio"
      }
    }
  }
}
```

---

### 7.5. VS Code / GitHub Copilot (`.vscode/mcp.json`)

> [!NOTE]
> Diferentemente dos demais clientes, o arquivo `.vscode/mcp.json` do VS Code utiliza a chave raiz **`"servers"`** e declara explicitamente **`"type": "stdio"`**.

Crie `.vscode/mcp.json` no seu projeto:

```json
{
  "servers": {
    "microsoft-security": {
      "type": "stdio",
      "command": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.venv/Scripts/python.exe",
      "args": ["-m", "mcp_microsoft_security.server"],
      "env": {
        "MCP_ENV_FILE": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.env",
        "MCP_TRANSPORT": "stdio"
      }
    }
  }
}
```

---

### 7.6. Alternativa Invocando Diretamente via `uv --directory`

Em qualquer cliente MCP compatível com `"mcpServers"`, caso o `uv` esteja no `PATH` do sistema operacional, você também pode invocar o entrypoint `mcp-microsoft-security` diretamente via `uv`:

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
        "MCP_ENV_FILE": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.env",
        "MCP_TRANSPORT": "stdio"
      }
    }
  }
}
```

---

### 7.7. Execução Direta via CLI, Streamable HTTP e Docker

**Execução local via STDIO (padrão):**
```bash
uv run mcp-microsoft-security
# Ou com .venv ativado:
mcp-microsoft-security
```

**Execução via Docker (imagem endurecida não-root `mcpuser`, filesystem read-only e `cap_drop: ALL`):**
```bash
# Construir imagem multi-stage
docker compose build

# Executar via STDIO interativo lendo o .env local
docker compose run --rm -i mcp-microsoft-security
```

**Execução como serviço interno `streamable-http` (restrito a `127.0.0.1` ou protegido por proxy TLS):**
1. Defina `MCP_TRANSPORT=streamable-http`, `MCP_HOST=0.0.0.0` (dentro do container) e `MCP_PORT=8000` no `.env`.
2. Publique a porta apenas para loopback local:
```bash
docker run --rm -d \
  --name mcp-microsoft-security \
  --env-file .env \
  -p 127.0.0.1:8000:8000 \
  -v "$(pwd)/logs:/app/logs" \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  mcp-microsoft-security:1.0.0
```

Consulte [deploy/docker/README.md](deploy/docker/README.md), [Dockerfile](Dockerfile), [docker-compose.yml](docker-compose.yml) e o template systemd em [deploy/systemd/mcp-microsoft-security.service](deploy/systemd/mcp-microsoft-security.service).

---

## 8. Catálogo Completo: 36 Ferramentas, 4 Resources e 3 Prompts SOC

Todas as 36 ferramentas operam estritamente em **somente leitura** e retornam um envelope padronizado com `tool`, `correlation_id`, `sources_consulted`, `data_trust: "untrusted_external_data"` e `data`. Referência técnica completa em [docs/TOOLS.md](docs/TOOLS.md).

> [!TIP]
> **Regras Rápidas de Parâmetros Validadas pelo Servidor:**
> - **`timespan`**: Deve usar duração **ISO-8601** (ex.: `PT1H`, `PT12H`, `PT24H`, `P1D`, `P7D`, `P30D`) ou intervalo `<inicio_ISO>/<fim_ISO>`. Formatos informais como `"7d"` ou `"24h"` são rejeitados com `VALIDATION_ERROR`.
> - **`severity` varia por API da Microsoft**:
>   - Defender XDR (`get_alerts`, `get_incidents`): `unknown`, `informational`, `low`, `medium`, `high`.
>   - Microsoft Sentinel (`get_sentinel_incidents`): `Informational`, `Low`, `Medium`, `High` *(o Sentinel não possui severidade `Critical` em incidentes)*.
>   - Defender for Endpoint TVM (`get_vulnerabilities`, `get_security_recommendations`): `Low`, `Medium`, `High`, `Critical`.
> - **Consultas KQL**: Somente consultas tabulares de leitura. Qualquer *dot-command* iniciado por `.` (`.show`, `.drop`, `.set`, `.alter`, `.ingest`) é bloqueado com `READ_ONLY_VIOLATION`.

---

### 8.1. Defender XDR — Alertas e Incidentes (`7 Ferramentas`)

| # | Ferramenta | Parâmetros Principais | O que Retorna | Permissão Necessária (Graph App) |
|---|---|---|---|:---:|
| **01** | `get_alerts` | `severity`, `status`, `start_date`, `end_date`, `limit=50` | Lista alertas de segurança unificados do Defender XDR (`/security/alerts_v2`). | `SecurityAlert.Read.All` |
| **02** | `get_alert_details` | `alert_id` *(obrigatório)* | Detalhes completos, técnicas MITRE ATT&CK e evidências brutas de um alerta XDR. | `SecurityAlert.Read.All` |
| **03** | `get_incidents` | `status`, `severity`, `start_date`, `end_date`, `limit=50` | Lista incidentes correlacionados no Defender XDR (`/security/incidents`). | `SecurityIncident.Read.All` |
| **04** | `get_incident_details` | `incident_id` *(obrigatório)* | Metadados completos, classificação, status e URL web de um incidente XDR. | `SecurityIncident.Read.All` |
| **05** | `get_incident_alerts` | `incident_id` *(obrigatório)*, `limit=50` | Lista todos os alertas agrupados dentro de um incidente específico do XDR. | `SecurityAlert.Read.All` + `SecurityIncident.Read.All` |
| **06** | `get_incident_entities` | `incident_id` *(obrigatório)* | Extrai e categoriza entidades do incidente (IPs, máquinas, usuários, hashes/arquivos, URLs). | `SecurityAlert.Read.All` + `SecurityIncident.Read.All` |
| **07** | `run_advanced_hunting` | `query` *(obrigatório)*, `timespan`, `limit` | Executa consulta KQL somente leitura no *Advanced Hunting* do Defender XDR (`DeviceProcessEvents`, `IdentityLogonEvents`, `EmailEvents`, etc.). | `ThreatHunting.Read.All` |

---

### 8.2. Microsoft Defender for Endpoint — Dispositivos, TVM & Exposição (`6 Ferramentas`)

| # | Ferramenta | Parâmetros Principais | O que Retorna | Permissão Necessária (`WindowsDefenderATP` App) |
|---|---|---|---|:---:|
| **08** | `get_machines` | `machine_id`, `health_status`, `risk_score`, `limit=50` | Inventário de endpoints monitorados pelo MDE com SO, IP, saúde do sensor e risco. | `Machine.Read.All` |
| **09** | `get_machine_details` | `machine_id` *(obrigatório)* | Perfil detalhado de um dispositivo MDE (DNS, tags RBAC, último IP, onboarding, exposição). | `Machine.Read.All` |
| **10** | `get_machine_alerts` | `machine_id` *(obrigatório)*, `limit=50` | Lista alertas de segurança disparados especificamente em um endpoint MDE. | `Alert.Read.All` + `Machine.Read.All` |
| **11** | `get_machine_exposure` | `machine_id` *(opcional)* | Pontuação de exposição organizacional por grupos de máquinas e postura detalhada do dispositivo. | `Score.Read.All` + `Machine.Read.All` + `Vulnerability.Read.All` + `SecurityRecommendation.Read.All` |
| **12** | `get_vulnerabilities` | `machine_id`, `severity`, `limit=50` | Lista CVEs detectadas pelo Defender Vulnerability Management (por host ou em toda a organização). | `Vulnerability.Read.All` |
| **13** | `get_security_recommendations` | `machine_id`, `severity`, `limit=50` | Lista recomendações de hardening e correção do TVM por dispositivo ou organização. | `SecurityRecommendation.Read.All` |

---

### 8.3. Microsoft Sentinel & Log Analytics KQL (`6 Ferramentas`)

| # | Ferramenta | Parâmetros Principais | O que Retorna | Papel Azure RBAC Necessário |
|---|---|---|---|:---:|
| **14** | `get_sentinel_incidents` | `severity`, `status`, `start_date`, `end_date`, `limit=50` | Lista incidentes do Microsoft Sentinel via ARM REST API (com fallback automático para KQL `SecurityIncident`). | `Microsoft Sentinel Reader` + `Log Analytics Reader` |
| **15** | `get_sentinel_incident_details` | `incident_id` *(obrigatório)* | Detalhes completos de um incidente do Sentinel (por GUID ARM ou `IncidentNumber` via KQL). | `Microsoft Sentinel Reader` + `Log Analytics Reader` |
| **16** | `run_sentinel_query` | `query` *(obrigatório)*, `timespan="P1D"`, `limit` | Executa consulta KQL somente leitura no Log Analytics Workspace do Sentinel. | `Log Analytics Reader` |
| **17** | `get_sentinel_tables` | *(nenhum)* | Lista todas as tabelas ingeridas e seus schemas de colunas no Workspace do Sentinel. | `Log Analytics Reader` |
| **18** | `get_sentinel_analytics_rules` | `limit=50` | Lista as regras analíticas (*Analytics Rules*) configuradas no Microsoft Sentinel via ARM. | `Microsoft Sentinel Reader` |
| **19** | `get_sentinel_entities` | `incident_id` *(obrigatório — GUID ARM)* | Lista entidades vinculadas a um incidente do Sentinel via endpoint ARM `/entities`. | `Microsoft Sentinel Reader` |

---

### 8.4. Threat Intelligence (`5 Ferramentas`)

| # | Ferramenta | Parâmetros Principais | O que Retorna | Permissões Necessárias |
|---|---|---|---|:---:|
| **20** | `get_threat_indicators` | `indicator_type`, `limit=50` | Lista IOCs customizados cadastrados no Defender e artigos recentes de inteligência do Microsoft Graph TI. | Graph `ThreatIntelligence.Read.All` + MDE `Ti.Read.All` |
| **21** | `get_indicator_details` | `indicator_id` *(obrigatório)* | Metadados completos de um indicador customizado do Defender ou `articleIndicator` do Graph TI. | Graph `ThreatIntelligence.Read.All` + MDE `Ti.Read.All` |
| **22** | `search_ip_reputation` | `ip_address` *(obrigatório — IPv4/IPv6)* | Reputação, classificação de host, DNS passivo reverso no Graph TI e presença nos IOCs do tenant. | Graph `ThreatIntelligence.Read.All` + MDE `Ti.Read.All` |
| **23** | `search_file_hash` | `file_hash` *(obrigatório — MD5/SHA1/SHA256)* | Pesquisa um hash nos indicadores customizados do MDE e em evidências de alertas do Defender XDR. | Graph `ThreatIntelligence.Read.All`, `SecurityAlert.Read.All` + MDE `Ti.Read.All` |
| **24** | `search_domain_indicator` | `domain` *(obrigatório — FQDN)* | Consulta reputação de domínio, registros de DNS passivo no Graph TI e IOCs customizados do MDE. | Graph `ThreatIntelligence.Read.All` + MDE `Ti.Read.All` |

---

### 8.5. Correlação & Investigação SOC Multi-Fonte (`8 Ferramentas`)

| # | Ferramenta | Parâmetros Principais | O que Retorna | Permissões Necessárias |
|---|---|---|---|:---:|
| **25** | `correlate_incidents` | `incident_id`, `lookback_hours=72`, `limit=30` | Correlaciona incidentes entre Defender XDR e Sentinel (distinguindo vínculos exatos `providerIncidentId` de sobreposições heurísticas). | Graph `SecurityIncident.Read.All`, `SecurityAlert.Read.All` + RBAC `Microsoft Sentinel Reader`, `Log Analytics Reader` |
| **26** | `correlate_indicators` | `indicator`, `lookback_hours=72`, `limit=30` | Rastreia IOCs compartilhados entre alertas XDR, indicadores customizados MDE e tabelas do Sentinel. | Graph `ThreatIntelligence.Read.All`, `SecurityAlert.Read.All`, `SecurityIncident.Read.All` + MDE `Ti.Read.All`, `Alert.Read.All`, `Machine.Read.All` + RBAC `Log Analytics Reader` |
| **27** | `investigate_ip` | `ip_address` *(obrigatório)*, `timespan="P7D"` | Investigação 360° de IP combinando Graph TI, Advanced Hunting (`DeviceNetworkEvents`, `IdentityLogonEvents`, `EmailUrlInfo`) e busca multi-tabela no Sentinel. | Graph `ThreatIntelligence.Read.All`, `SecurityAlert.Read.All`, `ThreatHunting.Read.All` + MDE `Ti.Read.All`, `Machine.Read.All` + RBAC `Log Analytics Reader` |
| **28** | `investigate_hash` | `file_hash` *(obrigatório)*, `timespan="P7D"` | Investigação 360° de hash (MD5/SHA1/SHA256) cruzando TI, execuções/arquivos no XDR (`DeviceProcessEvents`, `DeviceFileEvents`) e eventos no Sentinel. | Graph `ThreatIntelligence.Read.All`, `SecurityAlert.Read.All`, `ThreatHunting.Read.All` + MDE `Ti.Read.All`, `Alert.Read.All` + RBAC `Log Analytics Reader` |
| **29** | `investigate_domain` | `domain` *(obrigatório)*, `timespan="P7D"` | Investigação 360° de domínio cruzando reputação/DNS passivo, conexões de rede/DNS/e-mail no XDR e logs do Sentinel. | Graph `ThreatIntelligence.Read.All`, `SecurityAlert.Read.All`, `ThreatHunting.Read.All` + MDE `Ti.Read.All` + RBAC `Log Analytics Reader` |
| **30** | `investigate_machine` | `machine_id` *(obrigatório)* | Dossiê completo de endpoint agregando perfil MDE, alertas ativos, CVEs detectadas, recomendações de segurança e nível de exposição. | MDE `Machine.Read.All`, `Alert.Read.All`, `Vulnerability.Read.All`, `SecurityRecommendation.Read.All`, `Score.Read.All` (+ Graph `SecurityAlert.Read.All`, `ThreatHunting.Read.All` / RBAC `Log Analytics Reader` na matriz multi-fonte) |
| **31** | `build_incident_timeline` | `incident_id` *(obrigatório)*, `source="auto"` | Constrói linha do tempo cronológica em UTC unificando criação/atualização do incidente e alertas do Defender XDR e Sentinel. | Graph `SecurityIncident.Read.All`, `SecurityAlert.Read.All` + RBAC `Microsoft Sentinel Reader`, `Log Analytics Reader` |
| **32** | `generate_investigation_summary` | `incident_id` *(obrigatório)*, `source="auto"` | Gera relatório técnico estruturado em 13 seções (resumo executivo, entidades, IOCs enriquecidos com TI, dispositivos, timeline, evidências confirmadas separadas de hipóteses, lacunas e recomendações). | Graph `SecurityIncident.Read.All`, `SecurityAlert.Read.All`, `ThreatIntelligence.Read.All` + MDE `Machine.Read.All`, `Ti.Read.All` + RBAC `Microsoft Sentinel Reader`, `Log Analytics Reader` |

---

### 8.6. SOC Executive Dashboard & Workbook Engine (`4 Ferramentas`)

| # | Ferramenta | Parâmetros Principais | O que Retorna | Permissões Necessárias |
|---|---|---|---|:---:|
| **33** | `validate_soc_dashboard_sources` | `check_sentinel=True`, `check_defender_xdr=True` | Audita ao vivo quais tabelas e colunas exigidas pelos 7 domínios do Dashboard Executivo existem no Sentinel e no Advanced Hunting. | Graph `ThreatHunting.Read.All` + RBAC `Log Analytics Reader` |
| **34** | `get_soc_executive_metrics` | `timespan="P7D"`, `severity`, `sections`, `include_xdr=True`, `limit=25` | Coleta KPIs executivos ao vivo em 7 domínios (`soc_overview`, `defender_xdr`, `endpoint_security`, `identity_security`, `vulnerability_management`, `threat_intelligence`, `mitre_attack`). | Graph `ThreatHunting.Read.All` + RBAC `Log Analytics Reader` |
| **35** | `generate_soc_executive_workbook` | `output_directory`, `location="brazilsouth"`, `validate_live_schema=False`, `include_payloads=True` | Gera o Workbook independente **SOC Executive Dashboard** em formato `Notebook/1.0` e ARM Template (sem escrever no Azure). | Graph `ThreatHunting.Read.All` + RBAC `Log Analytics Reader` |
| **36** | `check_workbook_publish_readiness` | *(nenhum)* | Verifica via ARM (somente leitura) a região do Workspace, Workbooks existentes e pré-requisitos RBAC para publicação. | RBAC `Microsoft Sentinel Reader` + `Workbook Reader` |

---

### 8.7. MCP Resources Disponíveis (`4 Resources`)

| URI do Resource | O que Fornece |
|---|---|
| `security://schemas/kql-tables` | Schemas de referência das principais tabelas KQL do Defender XDR (*Advanced Hunting*) e do Microsoft Sentinel (*Log Analytics*). |
| `security://schemas/investigation-report` | Contrato JSON oficial de **13 seções** e política de confiança (`trust_policy`) para relatórios técnicos de investigação SOC. |
| `security://context/status` | Diagnóstico em tempo real da configuração do servidor MCP e prontidão de cada serviço (`services_ready`), livre de segredos. |
| `security://permissions/matrix` | Matriz completa de menor privilégio mapeando cada uma das 36 ferramentas às permissões Graph, MDE e Azure RBAC correspondentes. |

---

### 8.8. MCP Prompts Reutilizáveis para Analistas SOC (`3 Prompts`)

| Nome do Prompt | Argumentos | Finalidade Operacional |
|---|---|---|
| `soc_incident_triage` | `incident_id` *(obrigatório)*, `platform="auto"` | Roteiro estruturado de triagem L1/L2 encadeando resumo técnico, correlação XDR/Sentinel, inspeção de hosts/IPs e separação entre fatos confirmados e hipóteses. |
| `soc_threat_hunt_playbook` | `indicator` *(obrigatório)*, `timespan="P7D"` | Playbook de caça a ameaças multi-plataforma para um IOC (IP, hash ou domínio) combinando `investigate_*`, `correlate_indicators` e buscas KQL escopadas. |
| `soc_executive_briefing` | `lookback_hours=24` | Gera briefing situacional conciso para passagem de turno ou liderança do SOC cobrindo incidentes críticos/altos, correlação de alertas e CVEs críticas. |

---

### 8.9. Exemplos de Prompts em Linguagem Natural para Copiar e Testar

Após conectar seu cliente MCP, copie qualquer um dos comandos abaixo diretamente no chat do seu assistente:

1. **Briefing de Turno / Triagem Inicial do SOC:**
   > *"Liste os incidentes ativos de severidade High no Defender XDR e no Microsoft Sentinel nas últimas 72 horas, correlacione os dois ambientes e destaque quais alertas têm técnicas MITRE ATT&CK associadas."*
2. **Investigação Profunda e Linha do Tempo de Incidente:**
   > *"Gere um relatório técnico completo de investigação e a linha do tempo em UTC para o incidente `1042`, separando evidências confirmadas de hipóteses analíticas e listando todas as entidades envolvidas."*
3. **Caça a Indicador de Comprometimento (IP / Hash / Domínio):**
   > *"Investigue o endereço IP `203.0.113.45` nos últimos 7 dias (`P7D`) cruzando reputação de Threat Intelligence, conexões no Defender XDR Advanced Hunting e tabelas do Microsoft Sentinel."*
4. **Threat Hunting com KQL no Defender XDR:**
   > *"Execute uma busca KQL no Advanced Hunting nos últimos 7 dias (`P7D`) procurando execuções de `powershell.exe` ou `pwsh.exe` com parâmetros `-enc` ou `EncodedCommand` na tabela `DeviceProcessEvents`."*
5. **Gestão de Vulnerabilidades e Exposição de Endpoints (TVM):**
   > *"Liste as máquinas com `risk_score` High no Defender for Endpoint, consulte o Exposure Score organizacional e mostre as vulnerabilidades de severidade `Critical` detectadas."*
6. **Métricas Executivas do SOC (7 Domínios):**
   > *"Valide as fontes do SOC Dashboard e colete as métricas executivas dos últimos 7 dias (`P7D`) para me apresentar um resumo executivo de incidentes, identidades de risco, vulnerabilidades e táticas MITRE ATT&CK."*

---

## 9. SOC Executive Dashboard Workbook

O motor `SOCDashboardEngine` (`src/mcp_microsoft_security/dashboard/`) permite validar seu schema real e gerar um Workbook independente chamado **SOC Executive Dashboard** (com UUID dedicado, **sem alterar** Workbooks existentes no seu ambiente) cobrindo **7 domínios**: *SOC Overview*, *Defender XDR*, *Endpoint Security*, *Identity Security*, *Vulnerability Management*, *Threat Intelligence* e *MITRE ATT&CK*.

### Passo 1: Gerar ou Atualizar os Artefatos do Workbook

```bash
# Geração offline rápida dos arquivos JSON em deploy/workbooks/:
uv run python scripts/build_soc_dashboard.py

# Ou validando ao vivo tabelas/colunas, métricas reais e prontidão ARM (substitua a região se necessário):
uv run python scripts/build_soc_dashboard.py --validate-live --location brazilsouth --timespan P7D
```

Dois arquivos prontos são gerados em `deploy/workbooks/`:
- [`deploy/workbooks/SOC_Executive_Dashboard.workbook.json`](deploy/workbooks/SOC_Executive_Dashboard.workbook.json) — Template visual oficial `Notebook/1.0` para colar no portal.
- [`deploy/workbooks/SOC_Executive_Dashboard.arm.json`](deploy/workbooks/SOC_Executive_Dashboard.arm.json) — Template ARM `Microsoft.Insights/workbooks` (`category: "sentinel"`).

### Passo 2A: Importar Manualmente no Portal Microsoft Defender (Recomendado em Read-Only)

Como o servidor MCP nunca executa operações de escrita no Azure, a forma mais simples e sem necessidade de permissões extras no Service Principal é importar o JSON pelo portal:

1. Acesse o portal **Microsoft Defender** em `https://security.microsoft.com`.
2. No menu lateral esquerdo, navegue até **Dashboards & reports** → **Workbooks** *(ou no Portal Azure → **Microsoft Sentinel** → **Threat management** → **Workbooks**)*.
3. Clique em **+ Add workbook** (ou **New**) no topo.
4. Na barra superior do workbook em branco, clique em **Edit** (*Editar*) e em seguida clique no ícone **`</>` (*Advanced Editor*)**.
5. Certifique-se de que **Template Type** esteja em **Gallery Template**, apague o conteúdo padrão, **cole todo o conteúdo de `deploy/workbooks/SOC_Executive_Dashboard.workbook.json`** e clique em **Apply** (*Aplicar*).
6. Clique em **Done Editing** e depois no ícone de disquete **Save** (*Salvar*):
   - **Title**: `SOC Executive Dashboard`
   - **Subscription / Resource group**: selecione a assinatura e o Resource Group do seu Workspace do Sentinel.
   - **Location**: selecione a **mesma região** do seu Log Analytics Workspace (ex.: `Brazil South`, `East US`).

### Passo 2B: Implantação Automatizada via Azure CLI (ARM Template)

Caso sua conta de administrador ou esteira CI/CD possua o papel **`Workbook Contributor`** no Resource Group do Sentinel, publique via Azure CLI (ajustando `location` para a região do seu Workspace):

```bash
az deployment group create \
  --resource-group "<SEU_RESOURCE_GROUP>" \
  --template-file "deploy/workbooks/SOC_Executive_Dashboard.arm.json" \
  --parameters workspaceName="<SEU_WORKSPACE_NAME>" location="brazilsouth"
```

Documentação completa do Dashboard: [docs/SOC_EXECUTIVE_DASHBOARD.md](docs/SOC_EXECUTIVE_DASHBOARD.md).

---

## 10. Estrutura de Pastas do Projeto

```text
mcp-microsoft-defender-xdr-sentinel/
├── .env.example                     # Modelo seguro de variáveis de ambiente (copie para .env)
├── Dockerfile                       # Imagem Docker multi-stage endurecida (usuário não-root)
├── docker-compose.yml               # Execução containerizada read-only com cap_drop: ALL
├── pyproject.toml                   # Metadados do pacote Python, dependências e regras Ruff/Mypy/Pytest
├── uv.lock                          # Lockfile determinístico de dependências
├── SECURITY.md                      # Política de segurança e garantia Read-Only
├── scripts/
│   ├── validate_config.py           # Diagnóstico offline de configuração (.env) sem expor segredos
│   ├── test_connections.py          # Teste real de tokens MSAL e sondas leves nas 4 APIs Microsoft
│   └── build_soc_dashboard.py       # Gerador CLI do Workbook SOC Executive Dashboard
├── deploy/
│   ├── docker/README.md             # Guia de operação via Docker e Streamable HTTP
│   ├── systemd/                     # Unidade systemd endurecida para servidores Linux
│   └── workbooks/                   # Artefatos gerados (.workbook.json e .arm.json)
├── docs/
│   ├── ARCHITECTURE.md              # Arquitetura em camadas e fluxo de dados
│   ├── AUTHENTICATION.md            # Guia detalhado MSAL, Client Secret e Certificado X.509
│   ├── CONFIGURATION.md             # Referência de parâmetros do .env
│   ├── INSTALLATION.md              # Instalação em Windows, Linux, macOS, Docker e clientes MCP
│   ├── PERMISSIONS.md               # Guia de permissões Graph, MDE e Azure RBAC por ferramenta
│   ├── SECURITY.md                  # Controles DevSecOps, KQL Guard, Redação e Auditoria
│   ├── SOC_EXECUTIVE_DASHBOARD.md   # Arquitetura e implantação do SOC Executive Dashboard
│   ├── TOOLS.md                     # Catálogo técnico das 36 Tools, 4 Resources e 3 Prompts
│   └── TROUBLESHOOTING.md           # Guia completo de diagnóstico e resolução de erros
├── src/mcp_microsoft_security/
│   ├── config.py                    # Validação Pydantic Settings e relatório de prontidão
│   ├── exceptions.py                # Hierarquia de erros seguros com dicas de remediação
│   ├── server.py                    # Servidor FastMCP e injeção de dependências (AppContext)
│   ├── auth/                        # Provedores de credencial e TokenManager MSAL isolado (4 scopes)
│   ├── connectors/                  # Conectores HTTPS (Graph, XDR, MDE, Log Analytics, Sentinel, TI)
│   ├── dashboard/                   # Motor SOCDashboardEngine, catálogo KQL e Workbook Builder
│   ├── resources/                   # 4 Resources MCP e 3 Prompts operacionais de SOC
│   ├── security/                    # Matriz de permissões, Read-Only/KQL Guard, Redação, Rate Limit, Audit
│   ├── services/                    # Serviços de Incidente, Hunting, Correlação e Investigação 360°
│   ├── tools/                       # 12 módulos registrando as 36 ferramentas MCP
│   └── utils/                       # Cliente HTTP seguro, paginação OData, retry/backoff e sanitização
└── tests/
    ├── unit/                        # Suíte de testes unitários offline (mocks HTTP/MSAL)
    └── integration/                 # Testes de integração opcionais contra tenant real
```

---

## 11. Solução Rápida de Problemas Comuns (Troubleshooting)

| Sintoma / Código de Erro | Causa Mais Provável | Como Resolver Rapidamente |
|---|---|---|
| **`CONFIGURATION_ERROR`** (`must be a valid UUID string` ou `ENABLE_READ_ONLY`) | Texto inválido em variável UUID (`AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_SUBSCRIPTION_ID`, `SENTINEL_WORKSPACE_ID`), arquivo `.pem` ausente ou `ENABLE_READ_ONLY=false`. | Preencha um UUID válido ou deixe a variável **totalmente vazia** (`VAR=`). Mantenha `ENABLE_READ_ONLY=true` e rode `uv run python scripts/validate_config.py`. |
| **HTTP `401` / `AUTHENTICATION_ERROR` (`AADSTS7000215`)** | Foi copiado o **Secret ID** (formato UUID) em vez do **Secret Value**, ou o Client Secret expirou. | No Entra ID → *Certificates & secrets → Client secrets*, crie um novo segredo, copie a coluna **Value** e atualize `AZURE_CLIENT_SECRET` no `.env`. |
| **HTTP `401` (`AADSTS700027` / erro ao carregar PEM)** | Divergência entre a chave privada `.pem` local e o certificado público enviado ao Entra ID, ou senha incorreta. | Confira se `AZURE_CLIENT_CERT_THUMBPRINT` corresponde ao certificado `.crt`/`.cer` enviado ao Entra ID e se `AZURE_CLIENT_CERT_PATH` aponta para a chave privada PEM. |
| **HTTP `403` no Graph ou Defender for Endpoint (`AUTHORIZATION_ERROR`)** | Permissões adicionadas como *Delegated* em vez de **Application permissions**, ausência das permissões `WindowsDefenderATP`, falta de **Grant admin consent**, ou audiência MDE incompatível. | Em *API permissions*, confirme que todas são do tipo **Application**, clique em **`✔ Grant admin consent`**, confirme `DEFENDER_API_AUDIENCE=https://api.securitycenter.microsoft.com/.default` no `.env` e **reinicie o servidor/cliente MCP** para renovar os tokens em cache. |
| **HTTP `403` no Sentinel ou Log Analytics** | O App Registration não recebeu os papéis Azure RBAC no Workspace, ou o RBAC ainda está propagando. | No Portal Azure → *Log Analytics Workspace → Access control (IAM) → Add role assignment*, atribua **`Log Analytics Reader`** e **`Microsoft Sentinel Reader`** ao App Registration e aguarde até 5 minutos. |
| **HTTP `404` / `NOT_FOUND` no Sentinel / Log Analytics** | `SENTINEL_WORKSPACE_ID` foi preenchido com o nome do workspace em vez do GUID, ou `AZURE_RESOURCE_GROUP` / `SENTINEL_WORKSPACE_NAME` estão incorretos. | Na tela *Overview* do Log Analytics Workspace, copie o **Workspace ID (GUID)** para `SENTINEL_WORKSPACE_ID` e o **nome** do recurso para `SENTINEL_WORKSPACE_NAME`. |
| **`VALIDATION_ERROR` ou `READ_ONLY_VIOLATION` ao rodar ferramenta** | `timespan` fora do padrão ISO-8601 (ex.: `7d`), `severity="Critical"` em `get_sentinel_incidents`, ou comando KQL iniciado por ponto (`.show`, `.drop`). | Use `timespan` ISO-8601 (`PT24H`, `P7D`), `severity="High"` para incidentes do Sentinel, e envie apenas queries KQL tabulares de leitura. |
| **Cliente MCP não inicia / desconecta no STDIO** | Caminho do `python.exe` incorreto, barras `\` não escapadas no JSON Windows, falta de `MCP_ENV_FILE` ou flag CLI inválida em `args`. | Use barras `/` (ou `\\`) nos caminhos absolutos do JSON, mantenha `"args": ["-m", "mcp_microsoft_security.server"]` sem flags extras e aponte `"MCP_ENV_FILE"` para o `.env`. |

Guia completo de diagnóstico passo a passo: [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

---

## 12. Testes, Qualidade e Segurança (Modo Read-Only)

### Executar Linter, Verificação de Tipos e Testes Automatizados

Toda a suíte unitária roda **100% offline** (sem necessidade de credenciais Microsoft reais):

```bash
# 1. Análise estática e regras de segurança (Ruff / Bandit rules S*)
uv run ruff check src tests scripts

# 2. Verificação estrita de tipos estáticos (Mypy)
uv run mypy src

# 3. Suíte completa de testes unitários offline (Pytest)
uv run pytest -v

# 4. (Opcional) Testes de integração ao vivo quando o .env possuir credenciais reais:
# PowerShell: $env:RUN_INTEGRATION_TESTS="true"; uv run pytest -m integration -v
# Linux/macOS: RUN_INTEGRATION_TESTS=true uv run pytest -m integration -v
```

### Garantias de Segurança Corporativa

1. **Somente Leitura por Design (`ENABLE_READ_ONLY=true`)**: Nenhuma rota de escrita, isolamento de host, bloqueio de IOC, alteração de status de incidente ou comando administrativo KQL existe no servidor.
2. **Isolamento de Escopos OAuth 2.0**: Quatro instâncias `ConfidentialClientApplication` (MSAL) isoladas com margem de renovação preventiva de 300 segundos e retry único em rotação 401.
3. **Prevenção de SSRF e Injeção**: Validação estrita de hosts permitidos durante paginação OData (`@odata.nextLink`), escape de literais OData, validação de identificadores contra *path traversal* e inspeção sintática de KQL.
4. **Canal STDIO Limpo e Auditoria Segura**: Nenhum log operacional jamais escreve em `stdout`; todos os eventos e trilhas JSONL vão para `stderr` (e arquivos opcionais) com higienização automática de segredos.

Consulte a política completa em [SECURITY.md](SECURITY.md) e [docs/SECURITY.md](docs/SECURITY.md).

---

## Documentação Complementar

- [Arquitetura Técnica](docs/ARCHITECTURE.md)
- [Guia de Instalação e Clientes MCP](docs/INSTALLATION.md)
- [Autenticação MSAL, Client Secret e Certificados X.509](docs/AUTHENTICATION.md)
- [Matriz Detalhada de Permissões e RBAC](docs/PERMISSIONS.md)
- [Configuração de Variáveis de Ambiente](docs/CONFIGURATION.md)
- [Catálogo Completo de Ferramentas, Resources e Prompts](docs/TOOLS.md)
- [SOC Executive Dashboard Workbook](docs/SOC_EXECUTIVE_DASHBOARD.md)
- [Modelo de Segurança e Controles DevSecOps](docs/SECURITY.md)
- [Solução de Problemas (Troubleshooting)](docs/TROUBLESHOOTING.md)

---

## Licença

Distribuído sob a licença **MIT**. Consulte o arquivo [LICENSE](LICENSE) para mais informações.
