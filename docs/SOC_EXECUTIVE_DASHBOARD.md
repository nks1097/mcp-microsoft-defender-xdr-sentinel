# SOC Executive Dashboard — Arquitetura e Guia de Implantação

## 1. Visão Geral

O módulo **SOC Executive Dashboard** (`src/mcp_microsoft_security/dashboard/`) adiciona ao **MCP-Microsoft-Security**:
1. Coleta e validação **somente leitura (read-only)** de métricas executivas reais across 7 domínios de SOC.
2. Geração automática de um Workbook independente chamado **SOC Executive Dashboard** (UUID dedicado, **sem alterar** o Workbook *Threat Intelligence* existente), compatível com **Microsoft Defender → Dashboards & reports → Workbooks**.

---

## 2. Separação de Fontes e Tabelas Validadas

As consultas KQL são estritamente separadas por fonte em [`kql_catalog.py`](../src/mcp_microsoft_security/dashboard/kql_catalog.py):

| Seção do Dashboard | Fonte Principal (Workbook `queryType: 0`) | Fonte Complementar (Defender XDR Advanced Hunting) |
|---|---|---|
| **1. SOC Overview** | `SecurityIncident`, `SecurityAlert` | — |
| **2. Defender XDR** | `AlertInfo`, `SecurityIncident` | `AlertInfo` |
| **3. Endpoint Security** | `DeviceInfo`, `AlertEvidence` | `DeviceInfo` |
| **4. Identity Security** | `AlertEvidence`, `AADRiskyUsers`, `SigninLogs` | `IdentityInfo` |
| **5. Vulnerability Management** | `DeviceTvmSoftwareVulnerabilities` *(quando ingerida no Log Analytics)* | `DeviceTvmSoftwareVulnerabilities` *(tabela snapshot **sem** coluna `Timestamp`)* |
| **6. Threat Intelligence** | `ThreatIntelIndicators` *(tabela moderna com `IsActive`, `Revoked`, `ObservableKey`, `Confidence`)* | — |
| **7. MITRE ATT&CK** | `SecurityAlert` (`Tactics`), `AlertInfo` (`AttackTechniques`) | `AlertInfo` (`AttackTechniques`) |

---

## 3. Verificação de Publicação e Permissões

No portal unificado **Microsoft Defender → Dashboards & reports → Workbooks**, os Workbooks são armazenados como recursos ARM `Microsoft.Insights/workbooks` com `kind: "shared"` e `properties.category: "sentinel"`.

- Como o servidor MCP opera estritamente em modo **read-only** (`ENABLE_READ_ONLY=true`) e o Service Principal do laboratório não possui o papel **`Workbook Contributor`** (`Microsoft.Insights/workbooks/write`), **a publicação automática via API ARM não é executada automaticamente**.
- Use a ferramenta `check_workbook_publish_readiness` para verificar em tempo real a região do Workspace, Subscription e permissões RBAC.

---

## 4. Como Implantar o Workbook **SOC Executive Dashboard**

### Passo 0 — Gerar/Atualizar os Artefatos

```powershell
uv run python scripts/build_soc_dashboard.py --validate-live
```

Isso gera dois arquivos independentes em `deploy/workbooks/`:
- `deploy/workbooks/SOC_Executive_Dashboard.workbook.json` (formato oficial `Notebook/1.0`)
- `deploy/workbooks/SOC_Executive_Dashboard.arm.json` (ARM Template `Microsoft.Insights/workbooks`, `category: "sentinel"`)

### Opção A — Importação Manual no Portal Microsoft Defender (Recomendado em Read-Only)

1. Acesse **Microsoft Defender** (`https://security.microsoft.com`) → **Dashboards & reports** → **Workbooks**.
2. Clique em **+ Add workbook** (ou **New**).
3. Na barra superior, clique em **Edit** e depois no ícone **`</>` (Advanced Editor)**.
4. Cole todo o conteúdo de `deploy/workbooks/SOC_Executive_Dashboard.workbook.json` (mantendo **Gallery Template** selecionado) e clique em **Apply**.
5. Clique em **Done Editing** e depois no ícone **Save**:
   - **Title**: `SOC Executive Dashboard`
   - **Subscription / Resource Group**: sua subscription e resource group do workspace (`<SEU_WORKSPACE_NAME>`)
   - **Location**: `brazilsouth` (mesma região do workspace)
6. O novo Workbook aparecerá em **Dashboards & reports → Workbooks**, totalmente independente do Workbook *Threat Intelligence*.

### Opção B — Publicação Automatizada via Azure CLI (ARM Template)

Requer que o usuário ou pipeline possua o papel Azure RBAC **`Workbook Contributor`** no Resource Group do workspace:

```powershell
az deployment group create `
  --resource-group "<SEU_RESOURCE_GROUP>" `
  --template-file "deploy/workbooks/SOC_Executive_Dashboard.arm.json" `
  --parameters workspaceName="<SEU_WORKSPACE_NAME>" location="brazilsouth"
```

---

## 5. Novas Ferramentas MCP Adicionadas (Read-Only)

1. `validate_soc_dashboard_sources` — Valida tabelas e colunas no Sentinel e Defender XDR.
2. `get_soc_executive_metrics` — Retorna KPIs e tabelas ao vivo das 7 seções com filtros de `timespan` e `severity`.
3. `generate_soc_executive_workbook` — Gera o JSON `Notebook/1.0` e o ARM Template do **SOC Executive Dashboard**.
4. `check_workbook_publish_readiness` — Verifica elegibilidade e RBAC para publicação no Defender Portal.
