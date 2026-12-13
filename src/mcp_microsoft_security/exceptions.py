"""Centralized, secret-safe exception hierarchy for MCP-Microsoft-Security."""

from __future__ import annotations

from typing import Any


class MCPSecurityError(Exception):
    """Base exception for all MCP-Microsoft-Security errors."""

    default_code = "MCP_SECURITY_ERROR"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        status_code: int | None = None,
        service: str | None = None,
        remediation: str | None = None,
        correlation_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code or self.default_code
        self.status_code = status_code
        self.service = service
        self.remediation = remediation
        self.correlation_id = correlation_id

    def to_safe_dict(self) -> dict[str, Any]:
        """Serialize error safely without exposing secrets or internal stack traces."""
        payload: dict[str, Any] = {
            "error": True,
            "code": self.code,
            "message": self.message,
        }
        if self.status_code is not None:
            payload["status_code"] = self.status_code
        if self.service:
            payload["service"] = self.service
        if self.remediation:
            payload["remediation"] = self.remediation
        if self.correlation_id:
            payload["correlation_id"] = self.correlation_id
        return payload


class ConfigurationError(MCPSecurityError):
    """Raised when required configuration is missing or invalid."""

    default_code = "CONFIGURATION_ERROR"


class AuthenticationError(MCPSecurityError):
    """Raised when Microsoft Entra ID authentication or token acquisition fails."""

    default_code = "AUTHENTICATION_ERROR"


class AuthorizationError(MCPSecurityError):
    """Raised on HTTP 403 or insufficient Microsoft API / Azure RBAC permissions."""

    default_code = "AUTHORIZATION_ERROR"


class ValidationError(MCPSecurityError):
    """Raised when input parameters, filters, or queries fail validation."""

    default_code = "VALIDATION_ERROR"


class NotFoundError(MCPSecurityError):
    """Raised when a requested Microsoft security resource or workspace is not found."""

    default_code = "NOT_FOUND"


class RateLimitError(MCPSecurityError):
    """Raised when an upstream API or local limiter throttles requests (HTTP 429)."""

    default_code = "RATE_LIMIT_EXCEEDED"

    def __init__(
        self,
        message: str,
        *,
        retry_after: float | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(message, **kwargs)
        self.retry_after = retry_after

    def to_safe_dict(self) -> dict[str, Any]:
        data = super().to_safe_dict()
        if self.retry_after is not None:
            data["retry_after_seconds"] = self.retry_after
        return data


class UpstreamServiceError(MCPSecurityError):
    """Raised on HTTP 5xx or unexpected upstream Microsoft API failures."""

    default_code = "UPSTREAM_SERVICE_ERROR"


class ServiceTimeoutError(MCPSecurityError):
    """Raised when an upstream HTTP request exceeds the configured timeout."""

    default_code = "SERVICE_TIMEOUT"


class ConnectivityError(MCPSecurityError):
    """Raised when the server cannot establish a network connection to an upstream API."""

    default_code = "CONNECTIVITY_ERROR"


class ReadOnlyViolationError(MCPSecurityError):
    """Raised when an operation violates strict read-only SOC policy."""

    default_code = "READ_ONLY_VIOLATION"
