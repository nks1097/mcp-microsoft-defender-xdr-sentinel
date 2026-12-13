# Matriz de Permissões e Menor Privilégio (Least Privilege)

Todas as **36 ferramentas** do **MCP-Microsoft-Security** exigem exclusivamente permissões **somente leitura (`Read` / `Reader`)**. **Nunca** conceda permissões `ReadWrite` ou papéis de escrita ao Service Principal do servidor MCP.

> **Nota sobre Operação Modular (Uso Parcial):**
> Se sua organização utiliza apenas **Microsoft Defender XDR / MDE** (sem Sentinel), configure somente as Etapas 1, 2 e 3. Se utiliza apenas **Microsoft Sentinel / Log Analytics**, configure somente a Etapa 4 (e opcionalmente `ThreatIntelligence.Read.All` na Etapa 1).

---

## 1. Guia Passo a Passo nos Portais Microsoft (Click-by-Click)

### Etapa 1 — Permissões no Microsoft Graph (Defender XDR & Threat Intelligence)

1. Acesse [`https://entra.microsoft.com`](https://entra.microsoft.com) → **Applications** → **App registrations** e abra o seu aplicativo (criado em [AUTHENTICATION.md](AUTHENTICATION.md)).
2. No menu lateral esquerdo, clique em **Manage** → **API permissions**.
3. Clique em **+ Add a permission**.
4. Selecione o card **Microsoft Graph**.
5. Clique em **Application permissions** *(ATENÇÃO: **NÃO** selecione "Delegated permissions" — o fluxo Client Credentials ignora permissões delegadas e retornará HTTP 403!)*.
6. Pesquise e marque exatamente estas **4 permissões**:
   - `SecurityAlert.Read.All`
   - `SecurityIncident.Read.All`
   - `ThreatHunting.Read.All`
   - `ThreatIntelligence.Read.All`
7. Clique em **Add permissions**.

---

### Etapa 2 — Permissões no Microsoft Defender for Endpoint (`WindowsDefenderATP`)

> **Onde encontrar o Defender for Endpoint no Entra ID?**
> A API do Microsoft Defender for Endpoint **não aparece** na grade principal (*Commonly used Microsoft APIs*). Você deve buscá-la na aba **`APIs my organization uses`**.

1. Ainda em **API permissions**, clique novamente em **+ Add a permission**.
2. No topo do painel lateral direito, clique na aba do meio: **`APIs my organization uses`** (*APIs que minha organização usa*).
3. Na caixa de busca, digite **`WindowsDefenderATP`** (ou `Microsoft Defender for Endpoint`) e clique no resultado **`WindowsDefenderATP`** (Application ID oficial da Microsoft: `fc780465-2017-40d4-a0c5-307022471b92`).
4. Clique em **Application permissions** *(novamente, **NÃO** escolha Delegated permissions)*.
5. Expanda cada categoria e marque estas **6 permissões**:
   - **Alert** → `Alert.Read.All`
   - **Machine** → `Machine.Read.All`
   - **Score** → `Score.Read.All`
   - **SecurityRecommendation** → `SecurityRecommendation.Read.All`
   - **Ti** → `Ti.Read.All`
   - **Vulnerability** → `Vulnerability.Read.All`
6. Clique em **Add permissions**.

*(Nota: Caso `WindowsDefenderATP` não apareça na busca, significa que o tenant ainda não provisionou uma licença do Microsoft Defender for Endpoint P1/P2 ou Microsoft 365 E5 Security. Nesse caso, você ainda pode usar normalmente todas as ferramentas do Graph/XDR e do Sentinel.)*

---

### Etapa 3 — Conceder o Consentimento do Administrador (`Grant admin consent`)

Adicionar permissões de aplicação à lista **não as ativa** até que um administrador aprove o consentimento do tenant:

1. Na tela **API permissions**, localize o botão ao lado de *+ Add a permission*:
   **`✓ Grant admin consent for <Nome do seu Tenant>`**
   *(Requer perfil Global Administrator, Privileged Role Administrator ou Cloud Application Administrator.)*
2. Clique no botão e confirme em **Yes**.
3. Verifique a coluna **Status**: todas as **10 permissões** (`Application`) devem exibir um ícone verde **`Granted for <Nome do seu Tenant>`**.
4. *(Opcional)* Você pode remover a permissão delegada padrão `User.Read` clicando em `...` → *Remove permission*, mantendo a lista estritamente limpa.

---

### Etapa 4 — Atribuir Papéis Azure RBAC (IAM) para Microsoft Sentinel & Log Analytics

> **Diferença Arquitetural Importante:**
> As permissões do **Microsoft Sentinel** e do **Log Analytics** **NÃO** ficam no menu *API permissions* do Microsoft Entra ID. Elas são controladas por **Azure RBAC (Access control / IAM)** diretamente no recurso Azure.

1. Acesse o **Portal do Azure** em [`https://portal.azure.com`](https://portal.azure.com).
2. Navegue até o **Resource Group** que hospeda seu workspace Sentinel (`Resource groups` → `<SEU_RESOURCE_GROUP>`) **ou** diretamente até o **Log Analytics workspace** (`Log Analytics workspaces` → `<SEU_WORKSPACE_NAME>`).
   - *Recomendação:* Atribuir no escopo do **Resource Group** do SOC permite que o mesmo papel de leitura cubra tanto o Workspace do Sentinel quanto a verificação somente leitura de `Microsoft.Insights/workbooks` (`check_workbook_publish_readiness`).
3. No menu lateral esquerdo, clique em **Access control (IAM)** → **+ Add** → **Add role assignment**.
4. Na aba **Role** (Função), pesquise por **`Log Analytics Reader`**, selecione-a na lista e clique em **Next**.
5. Na aba **Members** (Membros):
   - Mantenha **Assign access to**: `User, group, or service principal`.
   - Clique em **+ Select members**.
   - No painel à direita, **digite o nome exato do seu App Registration** (ex.: `MCP-Microsoft-Security-SOC`). *(O portal Azure não lista Service Principals por padrão até que você digite o nome na busca.)*
   - Clique sobre o aplicativo encontrado, clique em **Select** e depois em **Review + assign** (duas vezes).
6. Repita os passos 3 a 5 para atribuir também o papel **`Microsoft Sentinel Reader`** ao mesmo App Registration.
7. *(Opcional — Prontidão de Workbooks)*: Atribua o papel **`Workbook Reader`** no escopo do **Resource Group** caso utilize a ferramenta `check_workbook_publish_readiness` para inspecionar recursos `Microsoft.Insights/workbooks`.
8. *(Opcional — Apenas fora do MCP)*: O papel **`Workbook Contributor`** **não** é usado pelo servidor MCP (que é 100% read-only), sendo necessário apenas para o engenheiro ou pipeline CI/CD que desejar publicar `deploy/workbooks/SOC_Executive_Dashboard.arm.json` via Azure CLI (`az deployment group create`).

#### Onde copiar as coordenadas do Sentinel para o `.env`
Enquanto estiver no Portal do Azure, anote os 4 valores do seu ambiente Sentinel:
- `AZURE_SUBSCRIPTION_ID`: **Subscriptions** (ou **Overview** do Workspace) → **Subscription ID** (UUID).
- `AZURE_RESOURCE_GROUP`: **Overview** do Workspace → **Resource group** (texto, ex.: `rg-soc-prod`).
- `SENTINEL_WORKSPACE_ID`: **Log Analytics workspaces** → seu workspace → **Overview** → **Workspace ID** (formato UUID `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` — **obrigatório para KQL**).
- `SENTINEL_WORKSPACE_NAME`: **Nome** do recurso Log Analytics Workspace (texto, ex.: `law-soc-prod` — **obrigatório para endpoints ARM**).

> **Tempo de Propagação do Azure RBAC:** Após atribuir `Log Analytics Reader` e `Microsoft Sentinel Reader`, o Azure ARM pode levar de **1 a 5 minutos** para propagar a autorização nos endpoints `api.loganalytics.azure.com` e `management.azure.com`.

---

## 2. Resumo das Permissões por Domínio

### 2.1 Microsoft Graph (`Application Permissions` + Admin Consent)

| Permissão | Finalidade Técnica | Endpoint(s) Habilitado(s) |
|---|---|---|
| `SecurityAlert.Read.All` | Leitura de alertas unificados Defender XDR e evidências (`evidence`) | `GET /v1.0/security/alerts_v2`, `/security/alerts_v2/{id}` |
| `SecurityIncident.Read.All` | Leitura de incidentes unificados Defender XDR | `GET /v1.0/security/incidents`, `/security/incidents/{id}` |
| `ThreatHunting.Read.All` | Execução de consultas KQL somente leitura no Advanced Hunting | `POST /v1.0/security/runHuntingQuery` |
| `ThreatIntelligence.Read.All` | Leitura de hosts, reputação, Passive DNS e artigos no Graph TI | `GET /v1.0/security/threatIntelligence/*` |

### 2.2 Microsoft Defender for Endpoint / `WindowsDefenderATP` (`Application Permissions` + Admin Consent)

| Permissão | Finalidade Técnica | Endpoint(s) Habilitado(s) |
|---|---|---|
| `Machine.Read.All` | Inventário de dispositivos, status de sensor, IP e nível de risco | `GET /api/machines`, `/api/machines/{id}` |
| `Alert.Read.All` | Alertas nativos associados a endpoints MDE | `GET /api/machines/{id}/alerts` |
| `Vulnerability.Read.All` | Vulnerabilidades de software detectadas pelo Defender TVM | `GET /api/machines/{id}/vulnerabilities`, `/api/vulnerabilities/machinesVulnerabilities` |
| `SecurityRecommendation.Read.All` | Recomendações de hardening e postura de segurança (TVM) | `GET /api/machines/{id}/recommendations`, `/api/recommendations` |
| `Score.Read.All` | Pontuação de exposição organizacional por grupos de máquinas | `GET /api/exposureScore/ByMachineGroups` |
| `Ti.Read.All` | Leitura de indicadores customizados de ameaça (IOCs do tenant) | `GET /api/indicators`, `/api/indicators/{id}` |

### 2.3 Azure RBAC Roles (IAM no Workspace / Resource Group)

| Papel Azure RBAC | Escopo Recomendado | Finalidade Técnica |
|---|---|---|
| `Log Analytics Reader` | Log Analytics Workspace (ou Resource Group) | Execução de KQL (`POST /v1/workspaces/{id}/query`), leitura de metadados/tabelas e métricas KQL do Dashboard |
| `Microsoft Sentinel Reader` | Resource Group ou Workspace do Sentinel | Leitura via ARM REST API de incidentes Sentinel, Analytics Rules (`/alertRules`) e entidades (`/entities`) |
| `Workbook Reader` *(opcional)* | Resource Group do Sentinel | Permite que `check_workbook_publish_readiness` valide leitura em `Microsoft.Insights/workbooks` |
| `Workbook Contributor` *(somente externo)* | Resource Group do Sentinel | **Não atribuir ao MCP.** Usado apenas pelo administrador ao publicar `SOC_Executive_Dashboard.arm.json` via `az deployment group create` |

---

## 3. Matriz Completa das 36 Ferramentas MCP (`security/permissions.py`)

A tabela abaixo espelha 100% o catálogo declarativo `TOOL_PERMISSIONS` em `src/mcp_microsoft_security/security/permissions.py` (também exposto em tempo de execução pelo resource `security://permissions/matrix`):

| # | Ferramenta MCP | Audiências OAuth2 (`MicrosoftService`) | Microsoft Graph (`Application`) | Defender for Endpoint (`WindowsDefenderATP`) | Azure RBAC (Workspace / RG) |
|---|---|---|---|---|---|
| 1 | `get_alerts` | `microsoft_graph` | `SecurityAlert.Read.All` | — | — |
| 2 | `get_alert_details` | `microsoft_graph` | `SecurityAlert.Read.All` | — | — |
| 3 | `get_incidents` | `microsoft_graph` | `SecurityIncident.Read.All` | — | — |
| 4 | `get_incident_details` | `microsoft_graph` | `SecurityIncident.Read.All` | — | — |
| 5 | `get_incident_alerts` | `microsoft_graph` | `SecurityAlert.Read.All`, `SecurityIncident.Read.All` | — | — |
| 6 | `get_incident_entities` | `microsoft_graph` | `SecurityAlert.Read.All`, `SecurityIncident.Read.All` | — | — |
| 7 | `run_advanced_hunting` | `microsoft_graph` | `ThreatHunting.Read.All` | — | — |
| 8 | `get_machines` | `defender_for_endpoint` | — | `Machine.Read.All` | — |
| 9 | `get_machine_details` | `defender_for_endpoint` | — | `Machine.Read.All` | — |
| 10 | `get_machine_alerts` | `defender_for_endpoint` | — | `Alert.Read.All`, `Machine.Read.All` | — |
| 11 | `get_vulnerabilities` | `defender_for_endpoint` | — | `Vulnerability.Read.All` | — |
| 12 | `get_security_recommendations` | `defender_for_endpoint` | — | `SecurityRecommendation.Read.All` | — |
| 13 | `get_machine_exposure` | `defender_for_endpoint` | — | `Score.Read.All`, `Machine.Read.All`, `Vulnerability.Read.All`, `SecurityRecommendation.Read.All` | — |
| 14 | `get_sentinel_incidents` | `azure_management`, `azure_log_analytics` | — | — | `Microsoft Sentinel Reader`, `Log Analytics Reader` |
| 15 | `get_sentinel_incident_details` | `azure_management`, `azure_log_analytics` | — | — | `Microsoft Sentinel Reader`, `Log Analytics Reader` |
| 16 | `run_sentinel_query` | `azure_log_analytics` | — | — | `Log Analytics Reader` |
| 17 | `get_sentinel_tables` | `azure_log_analytics` | — | — | `Log Analytics Reader` |
| 18 | `get_sentinel_analytics_rules` | `azure_management` | — | — | `Microsoft Sentinel Reader` |
| 19 | `get_sentinel_entities` | `azure_management` | — | — | `Microsoft Sentinel Reader` |
| 20 | `get_threat_indicators` | `microsoft_graph`, `defender_for_endpoint` | `ThreatIntelligence.Read.All` | `Ti.Read.All` | — |
| 21 | `get_indicator_details` | `microsoft_graph`, `defender_for_endpoint` | `ThreatIntelligence.Read.All` | `Ti.Read.All` | — |
| 22 | `search_ip_reputation` | `microsoft_graph`, `defender_for_endpoint` | `ThreatIntelligence.Read.All` | `Ti.Read.All` | — |
| 23 | `search_file_hash` | `microsoft_graph`, `defender_for_endpoint` | `ThreatIntelligence.Read.All`, `SecurityAlert.Read.All` | `Ti.Read.All` | — |
| 24 | `search_domain_indicator` | `microsoft_graph`, `defender_for_endpoint` | `ThreatIntelligence.Read.All` | `Ti.Read.All` | — |
| 25 | `correlate_incidents` | `microsoft_graph`, `azure_management`, `azure_log_analytics` | `SecurityIncident.Read.All`, `SecurityAlert.Read.All` | — | `Microsoft Sentinel Reader`, `Log Analytics Reader` |
| 26 | `correlate_indicators` | `microsoft_graph`, `defender_for_endpoint`, `azure_log_analytics` | `ThreatIntelligence.Read.All`, `SecurityAlert.Read.All`, `SecurityIncident.Read.All` | `Ti.Read.All`, `Alert.Read.All`, `Machine.Read.All` | `Log Analytics Reader` |
| 27 | `investigate_ip` | `microsoft_graph`, `defender_for_endpoint`, `azure_log_analytics` | `ThreatIntelligence.Read.All`, `SecurityAlert.Read.All`, `ThreatHunting.Read.All` | `Ti.Read.All`, `Machine.Read.All` | `Log Analytics Reader` |
| 28 | `investigate_hash` | `microsoft_graph`, `defender_for_endpoint`, `azure_log_analytics` | `ThreatIntelligence.Read.All`, `SecurityAlert.Read.All`, `ThreatHunting.Read.All` | `Ti.Read.All`, `Alert.Read.All` | `Log Analytics Reader` |
| 29 | `investigate_domain` | `microsoft_graph`, `defender_for_endpoint`, `azure_log_analytics` | `ThreatIntelligence.Read.All`, `SecurityAlert.Read.All`, `ThreatHunting.Read.All` | `Ti.Read.All` | `Log Analytics Reader` |
| 30 | `investigate_machine` | `defender_for_endpoint`, `microsoft_graph`, `azure_log_analytics` | `SecurityAlert.Read.All`, `ThreatHunting.Read.All` | `Machine.Read.All`, `Alert.Read.All`, `Vulnerability.Read.All`, `SecurityRecommendation.Read.All`, `Score.Read.All` | `Log Analytics Reader` |
| 31 | `build_incident_timeline` | `microsoft_graph`, `azure_management`, `azure_log_analytics` | `SecurityIncident.Read.All`, `SecurityAlert.Read.All` | — | `Microsoft Sentinel Reader`, `Log Analytics Reader` |
| 32 | `generate_investigation_summary` | `microsoft_graph`, `defender_for_endpoint`, `azure_management`, `azure_log_analytics` | `SecurityIncident.Read.All`, `SecurityAlert.Read.All`, `ThreatIntelligence.Read.All` | `Machine.Read.All`, `Ti.Read.All` | `Microsoft Sentinel Reader`, `Log Analytics Reader` |
| 33 | `validate_soc_dashboard_sources` | `azure_log_analytics`, `microsoft_graph` | `ThreatHunting.Read.All` | — | `Log Analytics Reader` |
| 34 | `get_soc_executive_metrics` | `azure_log_analytics`, `microsoft_graph` | `ThreatHunting.Read.All` | — | `Log Analytics Reader` |
| 35 | `generate_soc_executive_workbook` | `azure_log_analytics`, `microsoft_graph` | `ThreatHunting.Read.All` *(quando `validate_live_schema=True`)* | — | `Log Analytics Reader` *(quando `validate_live_schema=True`)* |
| 36 | `check_workbook_publish_readiness` | `azure_management` | — | — | `Microsoft Sentinel Reader`, `Workbook Reader` |

---

## 4. Nota sobre Permissões Delegadas (Fluxos Interativos Futuros)

O **MCP-Microsoft-Security** foi projetado para rodar como serviço local ou interno via **Application Permissions** (OAuth 2.0 Client Credentials). Caso uma organização adapte o código no futuro para autenticação delegada em nome de usuário (`Delegated`), o Microsoft Graph exige `SecurityAlert.Read.All`, `SecurityIncident.Read.All`, `ThreatHunting.Read.All` e `ThreatIntelligence.Read` combinadas com o papel de diretório **Security Reader** no Entra ID (contas pessoais Microsoft não são suportadas).
