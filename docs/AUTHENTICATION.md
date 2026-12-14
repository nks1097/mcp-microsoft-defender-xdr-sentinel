# Autenticação Microsoft Entra ID — Guia Passo a Passo e Arquitetura MSAL

O **MCP-Microsoft-Security** autentica-se nas APIs corporativas de segurança da Microsoft utilizando o fluxo **OAuth 2.0 Client Credentials** (App-Only / Service Principal) através da biblioteca oficial **MSAL (`msal.ConfidentialClientApplication`)**.

Este documento cobre:
1. O passo a passo completo no portal **Microsoft Entra ID** para registrar a aplicação.
2. Como configurar **Client Secret** (evitando a armadilha clássica *Value* vs *Secret ID*) ou **Certificado X.509** em produção (com comandos prontos para `openssl` e Windows PowerShell).
3. Como funciona o isolamento estrito das **4 audiências OAuth 2.0** no `TokenManager`.

---

## 1. Passo 1 — Criar o App Registration no Microsoft Entra ID

1. Acesse o centro de administração do **Microsoft Entra** em [`https://entra.microsoft.com`](https://entra.microsoft.com) (ou no [`https://portal.azure.com`](https://portal.azure.com) → busque por **Microsoft Entra ID**).
2. No menu lateral esquerdo, expanda **Identity** (ou **Applications**) → **App registrations**.
3. Clique em **+ New registration** no topo da página.
4. Preencha os campos:
   - **Name**: `MCP-Microsoft-Security-SOC` (ou o padrão de nomenclatura do seu SOC; este mesmo nome será usado depois para atribuir RBAC no Sentinel).
   - **Supported account types**: selecione **Accounts in this organizational directory only (Single tenant)**.
   - **Redirect URI (optional)**: **deixe em branco** (servidores headless com *Client Credentials* não utilizam Redirect URI).
5. Clique em **Register**.
6. Você será redirecionado para a tela **Overview** do aplicativo recém-criado. Copie imediatamente os dois identificadores UUID para o seu arquivo `.env`:
   - **Directory (tenant) ID** → `AZURE_TENANT_ID`
   - **Application (client) ID** → `AZURE_CLIENT_ID`

```dotenv
AZURE_TENANT_ID=00000000-0000-0000-0000-000000000000
AZURE_CLIENT_ID=11111111-1111-1111-1111-111111111111
```

---

## 2. Passo 2 — Configurar a Credencial da Aplicação

O `CredentialProvider` (`src/mcp_microsoft_security/auth/credential_provider.py`) suporta mecanismos de credencial com a seguinte ordem de precedência:
1. **Certificado X.509** (`AZURE_CLIENT_CERT_PATH` + `AZURE_CLIENT_CERT_THUMBPRINT`) — **Recomendado para Produção**
2. **Client Secret** (`AZURE_CLIENT_SECRET`) — **Desenvolvimento / Ambientes Controlados**
3. **Azure Key Vault** (`AZURE_KEY_VAULT_URL`) — *Ponto de extensão arquitetural*

Escolha a **Opção A (Client Secret)** para início rápido/homologação ou a **Opção B (Certificado X.509)** para operação produtiva no SOC.

---

### Opção A — Client Secret (Início Rápido / Ambientes Controlados)

1. Dentro do seu App Registration no Microsoft Entra ID, acesse **Manage** → **Certificates & secrets**.
2. Selecione a aba **Client secrets** e clique em **+ New client secret**.
3. Informe uma descrição (ex.: `mcp-soc-local`) e o prazo de expiração (ex.: `180 days (6 months)`), depois clique em **Add**.
4. Na tabela exibida logo após a criação, aparecerão duas colunas: **`Value`** e **`Secret ID`**.

> **ATENÇÃO CRÍTICA — Copie `Value`, NUNCA `Secret ID`!**
> - **`Value`**: é a senha real da aplicação (uma string longa com letras, números e símbolos como `~`, `.`, `_`, `-`). Ela só é exibida **uma única vez** no momento da criação.
> - **`Secret ID`**: é apenas o identificador cadastral do segredo (formato UUID `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
> - Se você colar o `Secret ID` em `AZURE_CLIENT_SECRET`, todas as autenticações falharão com HTTP 401 e código **`AADSTS7000215: Invalid client secret provided`**.

5. Configure no seu `.env`:
   ```dotenv
   AZURE_CLIENT_SECRET=cole_aqui_o_conteudo_da_coluna_Value
   AZURE_CLIENT_CERT_PATH=
   AZURE_CLIENT_CERT_THUMBPRINT=
   ```

---

### Opção B — Certificado X.509 (Recomendado para Produção SOC)

Na autenticação por certificado, a chave privada nunca sai da estação/servidor do MCP: o MSAL assina localmente uma asserção JWT (`client_assertion`) usando a chave privada PEM (carregada via `cryptography` em memória), enquanto o Microsoft Entra ID valida a assinatura usando apenas o certificado público `.cer`/`.crt`.

#### B.1 Gerando o Certificado com `openssl` (Linux, macOS ou Windows Git Bash)

```bash
mkdir -p certs

# 1. Gerar chave privada RSA 4096 bits (PEM) e certificado público X.509 (.crt) válido por 365 dias
openssl req -x509 -newkey rsa:4096 -sha256 -days 365 -nodes \
  -keyout certs/mcp-entra-private.pem \
  -out certs/mcp-entra-public.crt \
  -subj "/CN=MCP-Microsoft-Security-SOC"

# 2. Restringir permissões de leitura da chave privada (Linux/macOS)
chmod 600 certs/mcp-entra-private.pem

# 3. Obter o Thumbprint SHA-1 hexadecimal (40 caracteres) para AZURE_CLIENT_CERT_THUMBPRINT
openssl x509 -in certs/mcp-entra-public.crt -noout -fingerprint -sha1
```

> **Dica:** Caso deseje criptografar a chave privada em disco, remova a flag `-nodes` do comando `openssl req` (ou use `-aes256`) e informe a senha escolhida na variável `AZURE_CLIENT_CERT_PASSWORD` do `.env`. O `CertificateCredentialProvider` normaliza automaticamente dois-pontos (`:`) e espaços no thumbprint, mas recomenda-se colar os 40 caracteres hexadecimais limpos (ex.: `A1B2C3D4E5F6...`).

#### B.2 Gerando o Certificado no Windows PowerShell (`New-SelfSignedCertificate`)

Execute os comandos abaixo no PowerShell (compatível com Windows PowerShell 5.1 e PowerShell 7+):

```powershell
New-Item -ItemType Directory -Force -Path ".\certs" | Out-Null

# 1. Criar certificado autoassinado RSA 4096 / SHA-256 no repositório do usuário atual
$cert = New-SelfSignedCertificate `
  -Subject "CN=MCP-Microsoft-Security-SOC" `
  -CertStoreLocation "Cert:\CurrentUser\My" `
  -KeyExportPolicy Exportable `
  -KeySpec Signature `
  -KeyLength 4096 `
  -KeyAlgorithm RSA `
  -HashAlgorithm SHA256 `
  -NotAfter (Get-Date).AddYears(1)

# 2. Exibir o Thumbprint SHA-1 (copie este valor de 40 caracteres para AZURE_CLIENT_CERT_THUMBPRINT)
Write-Host "AZURE_CLIENT_CERT_THUMBPRINT=$($cert.Thumbprint)"

# 3. Exportar o certificado PÚBLICO (.cer) para upload no Microsoft Entra ID
Export-Certificate -Cert $cert -FilePath ".\certs\mcp-entra-public.cer" | Out-Null

# 4. Exportar temporariamente em PFX e converter a chave privada para PEM (PKCS#8) usando Python/cryptography do projeto
$tempPass = ConvertTo-SecureString -String "TempExport#2026!" -Force -AsPlainText
Export-PfxCertificate -Cert $cert -FilePath ".\certs\temp.pfx" -Password $tempPass | Out-Null

uv run python -c "from pathlib import Path; from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, pkcs12; key, _, _ = pkcs12.load_key_and_certificates(Path('certs/temp.pfx').read_bytes(), b'TempExport#2026!'); Path('certs/mcp-entra-private.pem').write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))"

Remove-Item ".\certs\temp.pfx" -Force
```

*(Se preferir converter o `.pfx` via OpenSSL em vez do Python: `openssl pkcs12 -in certs/temp.pfx -nocerts -nodes -out certs/mcp-entra-private.pem`.)*

#### B.3 Upload do Certificado Público no Microsoft Entra ID

1. No portal do Microsoft Entra ID, abra seu App Registration → **Manage** → **Certificates & secrets**.
2. Selecione a aba **Certificates** (ao lado de *Client secrets*) e clique em **Upload certificate**.
3. Selecione apenas o arquivo **público** gerado (`certs/mcp-entra-public.crt` ou `certs/mcp-entra-public.cer`). **Nunca** faça upload da chave privada `.pem`.
4. Clique em **Add** e confirme que o **Thumbprint** exibido no portal coincide com o seu thumbprint SHA-1.
5. Configure no `.env` (deixando `AZURE_CLIENT_SECRET=` vazio):

```dotenv
AZURE_CLIENT_SECRET=
AZURE_CLIENT_CERT_PATH=C:/caminho/para/mcp-microsoft-defender-xdr-sentinel/certs/mcp-entra-private.pem
AZURE_CLIENT_CERT_THUMBPRINT=A1B2C3D4E5F60123456789ABCDEF0123456789AB
AZURE_CLIENT_CERT_PASSWORD=
```

*(Nota: Nunca comite a pasta `certs/` ou arquivos `.pem`/`.pfx` no Git.)*

---

### Opção C — Azure Key Vault (Ponto de Extensão)

A classe `KeyVaultCredentialProvider` está estruturada em `src/mcp_microsoft_security/auth/credential_provider.py` (`AZURE_KEY_VAULT_URL`) como ponto de extensão para ambientes corporativos que desejem acoplar `azure-identity` (`ManagedIdentityCredential`) + `azure-keyvault-secrets`. Na versão atual (`v1.0`), utilize **Certificado X.509** ou **Client Secret** para autenticação imediata.

---

## 3. Arquitetura de Isolamento Estrito das 4 Audiências OAuth 2.0

As APIs de segurança da Microsoft **não aceitam um token único compartilhado**. Um token emitido para o Microsoft Graph é rejeitado com `HTTP 401` pela API do Defender for Endpoint ou pelo Log Analytics, e vice-versa.

Para garantir isolamento criptográfico e evitar vazamento cruzado de tokens entre serviços, o `TokenManager` (`src/mcp_microsoft_security/auth/token_manager.py`) mantém **quatro instâncias completamente independentes de `EntraIDAuthProvider`**, cada qual com sua própria `msal.ConfidentialClientApplication`, seu próprio `msal.TokenCache` em memória e seu próprio `asyncio.Lock`:

| Enum Interno (`MicrosoftService`) | Identificador de Serviço | Endpoint REST Alvo | Escopo OAuth 2.0 (`/.default`) | Ferramentas que Utilizam |
|---|---|---|---|---|
| `MicrosoftService.GRAPH` | `microsoft_graph` | `https://graph.microsoft.com/v1.0` | `https://graph.microsoft.com/.default` | Alertas e Incidentes Defender XDR, Advanced Hunting, Graph Threat Intelligence, Dashboard XDR |
| `MicrosoftService.DEFENDER_ENDPOINT` | `defender_for_endpoint` | `https://api.securitycenter.microsoft.com` | `https://api.securitycenter.microsoft.com/.default` *(configurável via `DEFENDER_API_AUDIENCE`)* | Máquinas MDE, Alertas de Máquina, Vulnerabilidades TVM, Recomendações, Exposure Score, IOCs Customizados |
| `MicrosoftService.LOG_ANALYTICS` | `azure_log_analytics` | `https://api.loganalytics.azure.com/v1` | `https://api.loganalytics.io/.default` | `run_sentinel_query`, `get_sentinel_tables`, fallback KQL de incidentes, métricas KQL do Dashboard SOC |
| `MicrosoftService.AZURE_MANAGEMENT` | `azure_management` | `https://management.azure.com` | `https://management.azure.com/.default` | Incidentes Sentinel ARM, Analytics Rules, Entities, `check_workbook_publish_readiness` |

### Detalhes Técnicos Importantes sobre as Audiências

1. **`DEFENDER_API_AUDIENCE` (Padrão `WindowsDefenderATP` vs Unificado no MDE):**
   - O padrão do projeto é `https://api.securitycenter.microsoft.com/.default`, que corresponde ao recurso OAuth 2.0 utilizado pelo aplicativo corporativo **`WindowsDefenderATP`** no Entra ID (garantindo que os `roles` como `Machine.Read.All` e `Score.Read.All` sejam incluídos no token).
   - Caso seu tenant utilize permissões mapeadas para o recurso unificado, também é aceito `https://api.security.microsoft.com/.default`. O validador de configuração aceita exclusivamente esses dois valores oficiais.
2. **Diferença de domínio no Log Analytics (`api.loganalytics.io` vs `api.loganalytics.azure.com`):**
   - No Azure Monitor Logs, o endpoint HTTPS de consulta é `https://api.loganalytics.azure.com/v1/workspaces/{workspaceId}/query`, porém o **recurso/audiência OAuth 2.0** registrado no Entra ID é `https://api.loganalytics.io/.default`. O `TokenManager` gerencia essa separação automaticamente.

---

## 4. Ciclo de Vida do Token, Cache e Proteção de Segredos

- **Buffer de Expiração de 300 Segundos:** Os tokens (tipicamente válidos por 3599s / 1 hora) ficam em cache em memória por serviço e são renovados preventivamente quando faltam menos de **5 minutos (`300s`)** para expirar.
- **Auto-Refresh em `HTTP 401`:** Caso ocorra revogação intermediária ou rotação de chave e a API retorne `HTTP 401`, o `SecureHttpClient` executa automaticamente **uma** aquisição forçada (`force_refresh=True`) e repete a requisição uma única vez antes de reportar `AUTHENTICATION_ERROR`.
- **Concessão de Novas Permissões Requer Reinício:** Em fluxos *Client Credentials*, a lista de permissões (`roles` claim no JWT) é gravada dentro do token no momento da emissão pelo Entra ID. Sempre que você adicionar novas permissões no portal e clicar em **Grant admin consent**, **reinicie o servidor MCP** (ou aguarde a expiração do cache) para obter um novo token contendo os novos `roles`.
- **Proteção contra Vazamento de Credenciais:**
  - Segredos e senhas de certificado são encapsulados em `pydantic.SecretStr`.
  - O módulo `src/mcp_microsoft_security/security/secrets.py` aplica redação automática de JWTs (`eyJ...`), cabeçalhos `Bearer`, chaves privadas PEM e campos sensíveis em logs operacionais (`stderr`), trilhas de auditoria JSONL e respostas de erro enviadas ao LLM.

---

## Próximo Passo Obrigatório

Autenticar com sucesso (receber um token) **não significa** ter autorização de leitura nas APIs. Agora siga o guia **[PERMISSIONS.md](PERMISSIONS.md)** para conceder as permissões de aplicação no **Microsoft Graph**, no **WindowsDefenderATP** e os papéis **Azure RBAC** no Workspace do Microsoft Sentinel.
