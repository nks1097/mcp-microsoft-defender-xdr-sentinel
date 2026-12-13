"""Structured JSON logging strictly to stderr (preserving STDIO MCP transport) and optional file."""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from mcp_microsoft_security.security.secrets import redact_string


class SecretRedactionFilter(logging.Filter):
    """Scrubs potential secrets/tokens from every emitted log record."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_string(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_string(arg) if isinstance(arg, str) else arg for arg in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: redact_string(v) if isinstance(v, str) else v for k, v in record.args.items()
                }
        return True


class StructuredJsonFormatter(logging.Formatter):
    """Formats log records as single-line JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_string(record.getMessage()),
        }
        correlation_id = getattr(record, "correlation_id", None)
        if correlation_id:
            payload["correlation_id"] = correlation_id
        if record.exc_info and record.exc_info[0] is not None:
            payload["exception_type"] = record.exc_info[0].__name__
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(
    *,
    level: str = "INFO",
    log_file_path: Path | None = None,
) -> logging.Logger:
    """Configure package logger to emit JSON logs strictly to stderr (never stdout)."""
    root_logger = logging.getLogger("mcp_microsoft_security")
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    root_logger.setLevel(numeric_level)
    root_logger.propagate = False

    # Clear existing handlers to avoid duplicate emissions on reconfiguration
    root_logger.handlers.clear()

    formatter = StructuredJsonFormatter()
    redaction_filter = SecretRedactionFilter()

    stderr_handler = logging.StreamHandler(sys.stderr)
    stderr_handler.setLevel(numeric_level)
    stderr_handler.setFormatter(formatter)
    stderr_handler.addFilter(redaction_filter)
    root_logger.addHandler(stderr_handler)

    if log_file_path is not None:
        log_file_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            log_file_path,
            maxBytes=10 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        file_handler.setLevel(numeric_level)
        file_handler.setFormatter(formatter)
        file_handler.addFilter(redaction_filter)
        root_logger.addHandler(file_handler)

    return root_logger


def get_logger(name: str) -> logging.Logger:
    """Return a child logger under the mcp_microsoft_security namespace."""
    if name.startswith("mcp_microsoft_security"):
        return logging.getLogger(name)
    return logging.getLogger(f"mcp_microsoft_security.{name}")
