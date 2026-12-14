# Guia Completo de Solução de Problemas (Troubleshooting)

Este guia reúne diagnósticos diretos e correções passo a passo para os erros mais comuns durante a instalação, autenticação no Microsoft Entra ID, configuração de permissões RBAC, operação parcial de módulos e conexão STDIO com clientes MCP.

---

## 0. Diagnóstico Rápido em 2 Comandos

Sempre que encontrar qualquer falha, execute os dois scripts diagnósticos na raiz do projeto antes de depurar o cliente MCP:

```powershell
# 1. Valida formato do .env, UUIDs, caminhos de certificado e módulos prontos (Offline)
uv run python scripts/validate_config.py

# 2. Testa emissão de tokens nas 4 audiências MSAL e chamadas reais leves nas APIs (Online)
uv run python scripts/test_connections.py
```

*(Caso utilize `venv + pip` sem `uv`, ative o ambiente virtual e execute `python scripts/validate_config.py` e `python scripts/test_connections.py`.)*

Para inspecionar detalhes adicionais sem expor segredos (todos os tokens são redigidos automaticamente), defina temporariamente `LOG_LEVEL=DEBUG` no `.env`.

---

## 1. `CONFIGURATION_ERROR` (Erros no Arquivo `.env`)

### 1.1 `must be a valid UUID string` em `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_SUBSCRIPTION_ID` ou `SENTINEL_WORKSPACE_ID`
- **Causa:** Um desses 4 campos foi preenchido com texto descritivo (ex.: `SENTINEL_WORKSPACE_ID=meu-workspace` ou `AZURE_SUBSCRIPTION_ID=coloque-aqui`). O `Settings` (`config.py`) valida estritamente esses campos com `uuid.UUID()`.
- **Correção:**
  - Informe um GUID válido de 36 caracteres (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
  - Se você **não utiliza** um módulo opcional (como o Sentinel), deixe a variável **totalmente vazia** (ex.: `SENTINEL_WORKSPACE_ID=`). Strings vazias são convertidas automaticamente para `None`.

### 1.2 `Both AZURE_CLIENT_CERT_PATH and AZURE_CLIENT_CERT_THUMBPRINT must be set together` ou `Certificate file does not exist`
- **Causa:** Apenas uma das variáveis de certificado foi preenchida, ou o caminho aponta para um arquivo inexistente/relativo fora do diretório de trabalho do cliente MCP.
- **Correção:** Use sempre o **caminho absoluto** para a chave privada PEM em `AZURE_CLIENT_CERT_PATH` (ex.: `C:/caminho/para/certs/mcp-entra-private.pem`), informe os 40 caracteres hexadecimais do thumbprint SHA-1 em `AZURE_CLIENT_CERT_THUMBPRINT` e, se o PEM for criptografado, preencha `AZURE_CLIENT_CERT_PASSWORD`.

### 1.3 `ENABLE_READ_ONLY must be true in v1`
- **Causa:** `ENABLE_READ_ONLY` foi alterado para `false` no `.env`.
- **Correção:** Mantenha `ENABLE_READ_ONLY=true`. O servidor foi projetado estritamente para investigação SOC somente leitura.

---

## 2. `AUTHENTICATION_ERROR` / HTTP 401 (Microsoft Entra ID & MSAL)

### 2.1 `AADSTS7000215: Invalid client secret provided` (Armadilha *Value* vs *Secret ID*)
- **Sintoma:** `scripts/test_connections.py` falha nos tokens com `invalid_client` e descrição `AADSTS7000215`.
- **Causa Principal (90% dos casos):** Ao criar o Client Secret no Entra ID (**Certificates & secrets → Client secrets**), foi copiada a coluna **`Secret ID`** (que parece um UUID `a1b2c3d4-...`) em vez da coluna **`Value`**, ou o segredo expirou.
- **Correção:**
  1. Acesse [`https://entra.microsoft.com`](https://entra.microsoft.com) → **App registrations** → seu app → **Certificates & secrets** → **Client secrets**.
  2. Como o Entra ID oculta o *Value* após sair da tela, clique em **+ New client secret** para gerar um novo.
  3. Copie imediatamente o conteúdo da coluna **`Value`** (e **não** `Secret ID`), atualize `AZURE_CLIENT_SECRET=` no `.env` e reinicie o cliente MCP.

### 2.2 `AADSTS700016: Application with identifier '...' was not found` ou `AADSTS90002: Tenant '...' not found`
- **Causa:** `AZURE_CLIENT_ID` e `AZURE_TENANT_ID` foram invertidos no `.env`, ou o App Registration foi criado em outro diretório/tenant.
- **Correção:** Na aba **Overview** do App Registration no Entra ID, confira:
  - **Directory (tenant) ID** → `AZURE_TENANT_ID`
  - **Application (client) ID** → `AZURE_CLIENT_ID`

### 2.3 `AADSTS700027: Client assertion contains an invalid signature` (Certificado X.509)
- **Causa:** A chave privada `.pem` local não corresponde ao certificado público `.cer`/`.crt` enviado ao Entra ID, ou o `AZURE_CLIENT_CERT_THUMBPRINT` está incorreto.
- **Correção:** Verifique o thumbprint SHA-1 do certificado público (`openssl x509 -in certs/mcp-entra-public.crt -noout -fingerprint -sha1`), confirme que ele é idêntico ao exibido em **Certificates & secrets → Certificates** no Entra ID e atualize `AZURE_CLIENT_CERT_THUMBPRINT` (consulte [AUTHENTICATION.md](AUTHENTICATION.md)).

---

## 3. `AUTHORIZATION_ERROR` / HTTP 403 no Graph & Defender for Endpoint (MDE)

### 3.1 `HTTP 403` com `Missing application roles` no Defender for Endpoint (`get_machines`, `get_vulnerabilities`, `investigate_machine`)
- **Sintoma:** Ferramentas do Graph (`get_incidents`) funcionam, mas ferramentas de endpoint (`defender_for_endpoint`) retornam `HTTP 403`.
- **Causas e Correções:**
  1. **Permissões do `WindowsDefenderATP` ausentes:** As permissões de endpoint (`Machine.Read.All`, `Alert.Read.All`, `Vulnerability.Read.All`, `SecurityRecommendation.Read.All`, `Score.Read.All`, `Ti.Read.All`) **não** ficam dentro de *Microsoft Graph*. No Entra ID, vá em **API permissions → + Add a permission → aba `APIs my organization uses` → busque `WindowsDefenderATP` → Application permissions** (veja o guia passo a passo em [PERMISSIONS.md](PERMISSIONS.md)).
  2. **Permissões `Delegated` em vez de `Application`:** Confirme na coluna **Type** de *API permissions* que todas estão como **`Application`**. Permissões `Delegated` não são incluídas em tokens de *Client Credentials*.
  3. **Falta de Admin Consent:** Clique no botão **`✓ Grant admin consent for <Seu Tenant>`** até que todas as permissões exibam o check verde *Granted*.
  4. **Audiência MDE incorreta (`DEFENDER_API_AUDIENCE`):** Quando as permissões são concedidas em `WindowsDefenderATP`, o recurso OAuth 2.0 esperado é `https://api.securitycenter.microsoft.com/.default` (padrão atual do projeto). Confirme no `.env`:
     ```dotenv
     DEFENDER_API_AUDIENCE=https://api.securitycenter.microsoft.com/.default
     ```
  5. **Token antigo em cache no servidor MCP:** Após conceder permissões e Admin Consent no portal, **reinicie o servidor/cliente MCP** para descartar o JWT antigo em memória e emitir um novo token com os novos `roles`.

### 3.2 `HTTP 403` no Microsoft Graph (`get_alerts`, `get_incidents`, `run_advanced_hunting`)
- **Causa:** Permissão `Application` ausente no **Microsoft Graph** ou Admin Consent pendente.
- **Correção:** Confirme `SecurityAlert.Read.All`, `SecurityIncident.Read.All`, `ThreatHunting.Read.All` e `ThreatIntelligence.Read.All` como **Application permissions** com **Admin Consent** ativo e reinicie o servidor MCP.

---

## 4. `AUTHORIZATION_ERROR` / HTTP 403 no Sentinel, Log Analytics & Workbooks

### 4.1 `HTTP 403 InsufficientAccessError` em `run_sentinel_query` ou `get_sentinel_tables`
- **Causa:** O Service Principal não possui leitura de dados no workspace Log Analytics. (Lembre-se: permissões do Log Analytics/Sentinel **não** existem no menu *API permissions* do Entra ID!)
- **Correção:**
  1. Abra [`https://portal.azure.com`](https://portal.azure.com) → **Log Analytics workspaces** → seu workspace (ou o **Resource Group**) → **Access control (IAM)** → **+ Add** → **Add role assignment**.
  2. Selecione o papel **`Log Analytics Reader`**.
  3. Em **Members** → **+ Select members**, digite o nome exato do seu App Registration, selecione-o e clique em **Review + assign**.
  4. Aguarde de **1 a 5 minutos** para a propagação do Azure RBAC e rode novamente `uv run python scripts/test_connections.py`.

### 4.2 `HTTP 403 AuthorizationFailed` em `get_sentinel_incidents`, `get_sentinel_analytics_rules` ou `get_sentinel_entities`
- **Causa:** Falta o papel **`Microsoft Sentinel Reader`** no escopo ARM do workspace ou Resource Group.
- **Correção:** Em **Access control (IAM)** do Workspace ou Resource Group no Portal do Azure, adicione **`Microsoft Sentinel Reader`** ao seu App Registration.

### 4.3 Aviso de Permissão em `check_workbook_publish_readiness` ou no Deploy de Workbook
- **Causa:** A leitura da coleção ARM `Microsoft.Insights/workbooks` exige permissão no nível do **Resource Group**.
- **Correção:**
  - Para verificação somente leitura via MCP (`check_workbook_publish_readiness`): atribua **`Workbook Reader`** (ou `Microsoft Sentinel Reader` + `Workbook Reader`) ao App Registration no escopo do **Resource Group**.
  - Para implantar o Workbook no Defender **sem precisar de RBAC extra de escrita**: use a **Importação Manual via Advanced Editor (`</>`)** em `https://security.microsoft.com` → *Dashboards & reports → Workbooks* usando `deploy/workbooks/SOC_Executive_Dashboard.workbook.json` (veja [SOC_EXECUTIVE_DASHBOARD.md](SOC_EXECUTIVE_DASHBOARD.md)).
  - Para deploy automatizado via `az deployment group create`: a conta de usuário/pipeline que executa a Azure CLI deve possuir **`Workbook Contributor`** no Resource Group.

---

## 5. `NOT_FOUND` / HTTP 404 (Workspace GUID vs Nome & Threat Intelligence)

### 5.1 Confusão entre `SENTINEL_WORKSPACE_ID` (GUID) e `SENTINEL_WORKSPACE_NAME` (Texto)
- **Sintoma:** `HTTP 404 PathNotFoundError` / `WorkspaceNotFoundError` nas ferramentas do Sentinel.
- **Causa:** Os dois identificadores do workspace foram trocados. A API de KQL (`api.loganalytics.azure.com`) exige o **GUID**, enquanto a API ARM (`management.azure.com`) exige o **nome textual do recurso**.
- **Correção no `.env`:**
  ```dotenv
  # GUID copiado em Log Analytics workspace -> Overview -> Workspace ID:
  SENTINEL_WORKSPACE_ID=22222222-2222-2222-2222-222222222222

  # Nome textual do recurso Azure (e seu Resource Group / Subscription):
  SENTINEL_WORKSPACE_NAME=law-soc-prod
  AZURE_RESOURCE_GROUP=rg-soc-prod
  AZURE_SUBSCRIPTION_ID=33333333-3333-3333-3333-333333333333
  ```

### 5.2 `HTTP 404` em Consultas de Threat Intelligence (`search_ip_reputation`, `search_domain_indicator`)
- **Causa:** O Microsoft Graph Threat Intelligence retorna `404` quando não possui registro catalogado para aquele IP/domínio específico, ou quando o tenant não possui licença ativa de Microsoft Defender XDR / Sentinel / Defender TI.
- **Comportamento:** O conector trata ausências de inteligência sem fabricar reputação e ainda verifica os indicadores customizados do tenant (`/api/indicators`) quando o MDE está disponível.

---

## 6. Operação em Ambientes Parciais (Só Defender XDR/MDE ou Só Sentinel)

### Cenário A — Organização utiliza apenas Microsoft Defender XDR / MDE (Sem Microsoft Sentinel)
1. Deixe as 4 variáveis do Sentinel em branco no `.env`:
   ```dotenv
   AZURE_SUBSCRIPTION_ID=
   AZURE_RESOURCE_GROUP=
   SENTINEL_WORKSPACE_ID=
   SENTINEL_WORKSPACE_NAME=
   ```
2. `validate_config.py` emitirá apenas `warnings` informativos (com `"configuration_valid": true`) e `test_connections.py` marcará o Sentinel como `SKIPPED`.
3. Todas as ferramentas de Defender XDR, Advanced Hunting, MDE, TVM e Threat Intelligence funcionarão normalmente. No módulo de Dashboard, chame `validate_soc_dashboard_sources(check_sentinel=False, check_defender_xdr=True)`.

### Cenário B — Organização possui apenas `SENTINEL_WORKSPACE_ID` (Sem coordenadas ARM ou sem MDE)
1. Configurando `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, credencial + `SENTINEL_WORKSPACE_ID` (com papel `Log Analytics Reader`), funcionam integralmente:
   - `run_sentinel_query` e `get_sentinel_tables`
   - `get_sentinel_incidents` e `get_sentinel_incident_details` *(ativam automaticamente o fallback KQL sobre a tabela `SecurityIncident`!)*
   - `get_soc_executive_metrics(include_xdr=False)` e `generate_soc_executive_workbook`
2. Apenas as ferramentas exclusivas de gestão ARM (`get_sentinel_analytics_rules`, `get_sentinel_entities` e `check_workbook_publish_readiness`) exigem obrigatoriamente `AZURE_SUBSCRIPTION_ID`, `AZURE_RESOURCE_GROUP` e `SENTINEL_WORKSPACE_NAME`.

---

## 7. `VALIDATION_ERROR` & `READ_ONLY_VIOLATION` ao Executar Ferramentas

| Mensagem de Erro | Causa | Como Corrigir |
|---|---|---|
| `Invalid ISO-8601 timespan: '7d'` | Formato abreviado não-ISO | Use duração ISO-8601: `"PT1H"`, `"PT24H"`, `"P1D"`, `"P7D"`, `"P30D"` |
| `Invalid Sentinel severity: 'Critical'` | A API de Incidentes do Sentinel só aceita até `High` | Em `get_sentinel_incidents`, use `"High"`, `"Medium"`, `"Low"` ou `"Informational"` (`"Critical"` é válido apenas em `get_vulnerabilities` / `get_security_recommendations` do MDE) |
| `KQL management/control command '.show' is forbidden` | O KQL Guard bloqueia qualquer comando iniciado por `.` | Envie apenas consultas tabulares KQL puras (ex.: `SecurityIncident \| take 10`), sem dot-commands (`.show`, `.drop`, `.set`, `.alter`, `.ingest`) |

---

## 8. `RATE_LIMIT_EXCEEDED` (HTTP 429) e Timeouts (`SERVICE_TIMEOUT`)

- **HTTP 429 (Throttling Microsoft):** O `SecureHttpClient` respeita automaticamente o cabeçalho `Retry-After` com backoff exponencial até `MAX_RETRIES` (padrão `3`). Se o uso concorrente for intenso (ex.: Advanced Hunting tem cotas rígidas por minuto no Graph), reduza `RATE_LIMIT_REQUESTS_PER_MINUTE=30` no `.env` e restrinja `timespan` e `limit`.
- **`SERVICE_TIMEOUT`:** Consultas KQL pesadas de 30 dias podem exceder 30 segundos. Otimize os filtros `where TimeGenerated > ago(...)` no início da query KQL ou aumente `REQUEST_TIMEOUT=60` (máx. `300`) no `.env`.

---

## 9. Problemas de Conexão STDIO nos Clientes MCP (IDE / Desktop)

### 9.1 Servidor não inicia ou erro de parse JSON ao abrir o cliente MCP
1. **Barras invertidas não escapadas no Windows:** Em JSON, `"C:\Users\..."` é inválido. Use sempre barras normais (`"C:/caminho/para/..."`) ou barras duplas (`"C:\\caminho\\para\\..."`).
2. **Flags de linha de comando inexistentes em `args`:** O servidor **não** aceita `--transport stdio` nem `--port` via `args`. Use exatamente `"args": ["-m", "mcp_microsoft_security.server"]` (ou `["--directory", "...", "run", "mcp-microsoft-security"]` com `uv`) e passe configurações no bloco `"env"`.
3. **Esquema do VS Code (`.vscode/mcp.json`):** Diferente do Claude Desktop, Cursor, LM Studio e Antigravity (que usam `"mcpServers"`), o VS Code exige a chave de topo **`"servers"`** e `"type": "stdio"` (veja exemplos prontos em [INSTALLATION.md](INSTALLATION.md)).
4. **Arquivo `.env` não encontrado pelo processo filho:** Clientes MCP frequentemente iniciam o processo Python a partir do diretório do sistema (`C:\Windows\System32` ou `$HOME`). Sempre defina `"MCP_ENV_FILE": "C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/.env"` dentro do bloco `"env"` do JSON do cliente.
5. **Política de Execução do PowerShell (`ExecutionPolicy`):** Ao apontar `"command"` diretamente para `.../.venv/Scripts/python.exe`, o cliente MCP **não depende** do PowerShell nem é bloqueado por `ExecutionPolicy`. Caso ocorra bloqueio ao ativar `.venv` manualmente no terminal, rode `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`.
6. **Poluição de `stdout`:** No protocolo MCP via `stdio`, o canal `stdout` pertence exclusivamente às mensagens JSON-RPC. O **MCP-Microsoft-Security** grava 100% dos seus logs em `stderr`. Nunca envolva o comando do servidor em scripts `.bat`/`.sh` que imprimam mensagens de boas-vindas (`echo`) em `stdout`.
