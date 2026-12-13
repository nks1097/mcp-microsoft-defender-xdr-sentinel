# Security Architecture & Controls

1. **Strict Read-Only Mode (`ENABLE_READ_ONLY=true`)**: Enforced before every tool execution; no write, isolate, block, or delete endpoints are implemented.
2. **KQL Query Guard (`security/validation.py`)**: Strips comments and string literals, rejects any `.` management/control command (`.drop`, `.delete`, `.alter`, `.create`, `.set`, `.append`, `.ingest`, etc.), and caps query length (16,000 chars) and result count (`MAX_RESULTS`).
3. **OData & Path Traversal Protection**: Strict regex/type validation for IP addresses, file hashes, domains, ISO dates, timespans, and resource identifiers; single-quote escaping in OData filters.
4. **SSRF Prevention in Pagination**: `@odata.nextLink` URLs are verified to use `https://` and belong to expected Microsoft API hostnames before following.
5. **Secret Redaction (`security/secrets.py`)**: Scrubs JWTs, Bearer tokens, PEM private keys, and sensitive keys (`client_secret`, `access_token`, `password`, etc.) across logs, audit events, and error responses.
6. **Prompt Injection Defense (`utils/sanitization.py`)**: Strips control characters, truncates oversized payloads, and tags all tool outputs with `"data_trust": "untrusted_external_data"`.
7. **Audit Trail (`security/audit.py`)**: Every tool execution logs timestamp, `correlation_id`, tool name, service, redacted params, duration, HTTP status, and outcome to `stderr` and optional rotating JSONL files.
8. **Rate Limiting & Retry-After (`security/rate_limit.py`, `utils/http_client.py`)**: Per-service sliding-window rate limiter plus bounded exponential backoff respecting `Retry-After` on HTTP 429.
