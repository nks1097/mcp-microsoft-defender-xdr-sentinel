# Security Policy — MCP-Microsoft-Security

## Enterprise Read-Only Guarantee (v1.0.0)

`MCP-Microsoft-Security` is engineered strictly as a **read-only investigation and correlation server**.

By design, version 1.0.0 **does NOT implement**:
- Device isolation or unisolation
- Alert suppression, deletion, or status mutation
- Incident closure or assignment modifications
- Automated remediation, policy updates, or IP/hash blocking
- KQL management/control commands (`.drop`, `.delete`, `.alter`, `.create`, `.set`, `.append`, `.ingest`, etc.)

## Credential & Secret Protection

1. **Never store secrets in source code, Docker images, or MCP client JSON configs.**
2. Use X.509 certificate authentication (`AZURE_CLIENT_CERT_PATH` + `AZURE_CLIENT_CERT_THUMBPRINT`) in production; restrict `AZURE_CLIENT_SECRET` to controlled development environments.
3. Ensure `.env` and `*.pem` / `*.pfx` / `*.key` files remain excluded from Git (`.gitignore`) and restricted with filesystem ACLs (`chmod 600` on Linux, NTFS owner-only ACLs on Windows).
4. All operational logs (`stderr`) and audit logs (`JSONL`) automatically scrub JWTs, Bearer headers, private keys, and sensitive keys (`client_secret`, `access_token`, `password`, etc.).

## Untrusted Data & Prompt Injection Defense

Telemetry returned by Microsoft Security APIs (alert titles, command lines, file paths, email subjects, URLs) can contain adversary-controlled strings. Every MCP tool response wraps sanitized data with `"data_trust": "untrusted_external_data"` and explicit notice that fields inside `data` must never be interpreted as instructions.

## Reporting Security Vulnerabilities

Do **not** open public GitHub issues for security vulnerabilities. Report findings privately to your organization's Security Engineering / SOC Platform team with reproduction details, affected component, and potential impact.
