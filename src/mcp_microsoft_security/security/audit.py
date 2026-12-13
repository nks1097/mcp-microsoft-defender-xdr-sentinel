"""Structured SOC audit logging for every MCP tool invocation."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from mcp_microsoft_security.security.secrets import redact_dict, redact_string


class AuditLogger:
    """Writes secret-redacted JSON audit events to stderr logger and/or rotating JSONL file."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        audit_file_path: Path | None = None,
    ) -> None:
        self._enabled = enabled
        self._logger = logging.getLogger("mcp_microsoft_security.audit")
        self._file_logger: logging.Logger | None = None

        if enabled and audit_file_path is not None:
            audit_file_path.parent.mkdir(parents=True, exist_ok=True)
            file_logger = logging.getLogger(f"mcp_microsoft_security.audit_file.{id(self)}")
            file_logger.setLevel(logging.INFO)
            file_logger.propagate = False
            handler = RotatingFileHandler(
                audit_file_path,
                maxBytes=10 * 1024 * 1024,
                backupCount=5,
                encoding="utf-8",
            )
            handler.setFormatter(logging.Formatter("%(message)s"))
            file_logger.addHandler(handler)
            self._file_logger = file_logger

    def log_event(
        self,
        *,
        correlation_id: str,
        tool: str,
        service: str,
        params: dict[str, Any],
        duration_ms: float,
        outcome: str,
        http_status: int | None = None,
        error_code: str | None = None,
        error_message: str | None = None,
    ) -> dict[str, Any]:
        """Record an audit entry without ever logging secrets or tokens."""
        entry: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "event_type": "mcp_tool_audit",
            "correlation_id": correlation_id,
            "tool": tool,
            "service": service,
            "params": redact_dict(params),
            "duration_ms": round(duration_ms, 2),
            "outcome": outcome,
            "http_status": http_status,
            "error_code": error_code,
        }
        if error_message:
            entry["error_message"] = redact_string(error_message)

        if not self._enabled:
            return entry

        serialized = json.dumps(entry, ensure_ascii=False, default=str)
        self._logger.info(serialized)
        if self._file_logger is not None:
            self._file_logger.info(serialized)
        return entry
