# ==============================================================================
# MCP-Microsoft-Security — Hardened Multi-Stage Dockerfile
# No credentials are embedded; pass secrets at runtime via --env-file or env vars.
# ==============================================================================
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

RUN pip install --no-cache-dir uv==0.13.6

WORKDIR /app
COPY pyproject.toml uv.lock* README.md LICENSE ./
COPY src ./src

RUN uv sync --frozen --no-dev --no-editable || uv sync --no-dev

# --- Runtime Stage ------------------------------------------------------------
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH" \
    MCP_SERVER_NAME="MCP-Microsoft-Security" \
    MCP_TRANSPORT="stdio" \
    ENABLE_READ_ONLY="true" \
    ENABLE_AUDIT_LOG="true" \
    LOG_LEVEL="INFO"

RUN groupadd --gid 10001 mcpuser && \
    useradd --uid 10001 --gid mcpuser --create-home --shell /usr/sbin/nologin mcpuser && \
    mkdir -p /app/logs && \
    chown -R mcpuser:mcpuser /app

WORKDIR /app
COPY --from=builder --chown=mcpuser:mcpuser /app/.venv /app/.venv
COPY --from=builder --chown=mcpuser:mcpuser /app/src /app/src
COPY --chown=mcpuser:mcpuser scripts/validate_config.py /app/scripts/validate_config.py

USER mcpuser
VOLUME ["/app/logs"]

HEALTHCHECK --interval=60s --timeout=10s --start-period=10s --retries=3 \
    CMD python /app/scripts/validate_config.py >/dev/null 2>&1 || exit 1

ENTRYPOINT ["mcp-microsoft-security"]
