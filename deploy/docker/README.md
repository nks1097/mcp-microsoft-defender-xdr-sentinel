# Implantação via Docker — MCP-Microsoft-Security

A execução principal recomendada para estações de analistas é local via **STDIO**. O Docker é disponibilizado como modalidade opcional para padronização de ambiente ou execução interna controlada via `streamable-http`.

## Construção da Imagem

```bash
docker compose build
```

## Execução Local STDIO (interativa)

```bash
docker compose run --rm -i mcp-microsoft-security
```

## Execução Streamable HTTP em Rede Interna

1. Ajuste no `.env`:
   - `MCP_TRANSPORT=streamable-http`
   - `MCP_HOST=0.0.0.0` (protegido por firewall/reverse proxy TLS)
   - `MCP_PORT=8000`
2. Inicie com mapeamento de porta restrito a `127.0.0.1`:

```bash
docker run --rm -d \
  --name mcp-microsoft-security \
  --env-file .env \
  -p 127.0.0.1:8000:8000 \
  -v "$(pwd)/logs:/app/logs" \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  mcp-microsoft-security:1.0.0
```
