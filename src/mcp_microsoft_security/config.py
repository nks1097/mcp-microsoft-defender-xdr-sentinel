"""Environment-based configuration loading and startup validation."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from uuid import UUID

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from mcp_microsoft_security.exceptions import ConfigurationError

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
TransportType = Literal["stdio", "streamable-http"]


def _empty_str_to_none(value: object) -> object:
    if isinstance(value, str) and value.strip() == "":
        return None
    return value


class Settings(BaseSettings):
    """Validated enterprise configuration loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Microsoft Entra ID Authentication
    azure_tenant_id: str | None = Field(default=None, alias="AZURE_TENANT_ID")
    azure_client_id: str | None = Field(default=None, alias="AZURE_CLIENT_ID")
    azure_client_secret: SecretStr | None = Field(default=None, alias="AZURE_CLIENT_SECRET")

    # Production certificate authentication (preferred over client secret)
    azure_client_cert_path: Path | None = Field(default=None, alias="AZURE_CLIENT_CERT_PATH")
    azure_client_cert_thumbprint: str | None = Field(
        default=None, alias="AZURE_CLIENT_CERT_THUMBPRINT"
    )
    azure_client_cert_password: SecretStr | None = Field(
        default=None, alias="AZURE_CLIENT_CERT_PASSWORD"
    )

    # Future Azure Key Vault support
    azure_key_vault_url: str | None = Field(default=None, alias="AZURE_KEY_VAULT_URL")

    # Azure / Microsoft Sentinel
    azure_subscription_id: str | None = Field(default=None, alias="AZURE_SUBSCRIPTION_ID")
    azure_resource_group: str | None = Field(default=None, alias="AZURE_RESOURCE_GROUP")
    sentinel_workspace_id: str | None = Field(default=None, alias="SENTINEL_WORKSPACE_ID")
    sentinel_workspace_name: str | None = Field(default=None, alias="SENTINEL_WORKSPACE_NAME")
    sentinel_api_version: str = Field(default="2025-09-01", alias="SENTINEL_API_VERSION")

    # Defender for Endpoint audience (WindowsDefenderATP default)
    defender_api_audience: str = Field(
        default="https://api.securitycenter.microsoft.com/.default",
        alias="DEFENDER_API_AUDIENCE",
    )

    # MCP Server Settings
    mcp_server_name: str = Field(default="MCP-Microsoft-Security", alias="MCP_SERVER_NAME")
    mcp_transport: TransportType = Field(default="stdio", alias="MCP_TRANSPORT")
    mcp_host: str = Field(default="127.0.0.1", alias="MCP_HOST")
    mcp_port: int = Field(default=8000, ge=1, le=65535, alias="MCP_PORT")

    # Operational & Security Controls
    log_level: LogLevel = Field(default="INFO", alias="LOG_LEVEL")
    request_timeout: float = Field(default=30.0, ge=1.0, le=300.0, alias="REQUEST_TIMEOUT")
    max_retries: int = Field(default=3, ge=0, le=10, alias="MAX_RETRIES")
    max_results: int = Field(default=100, ge=1, le=1000, alias="MAX_RESULTS")
    rate_limit_requests_per_minute: int = Field(
        default=60, ge=1, le=1000, alias="RATE_LIMIT_REQUESTS_PER_MINUTE"
    )
    enable_audit_log: bool = Field(default=True, alias="ENABLE_AUDIT_LOG")
    enable_read_only: bool = Field(default=True, alias="ENABLE_READ_ONLY")

    # Optional log files (operational logs always go to stderr, never stdout)
    log_file_path: Path | None = Field(default=None, alias="LOG_FILE_PATH")
    audit_log_file_path: Path | None = Field(default=None, alias="AUDIT_LOG_FILE_PATH")

    @field_validator(
        "azure_tenant_id",
        "azure_client_id",
        "azure_subscription_id",
        "sentinel_workspace_id",
        mode="before",
    )
    @classmethod
    def _validate_optional_uuid(cls, value: object, info: object) -> str | None:
        cleaned = _empty_str_to_none(value)
        if cleaned is None:
            return None
        if not isinstance(cleaned, str):
            raise ValueError("Expected UUID string.")
        stripped = cleaned.strip()
        try:
            UUID(stripped)
        except ValueError as exc:
            field_name = getattr(info, "field_name", "identifier")
            raise ValueError(f"{field_name} must be a valid UUID string.") from exc
        return stripped

    @field_validator(
        "azure_client_secret",
        "azure_client_cert_password",
        mode="before",
    )
    @classmethod
    def _normalize_optional_secret(cls, value: object) -> object:
        return _empty_str_to_none(value)

    @field_validator(
        "azure_client_cert_path",
        "log_file_path",
        "audit_log_file_path",
        mode="before",
    )
    @classmethod
    def _normalize_optional_path(cls, value: object) -> object:
        return _empty_str_to_none(value)

    @field_validator(
        "azure_client_cert_thumbprint",
        "azure_key_vault_url",
        "azure_resource_group",
        "sentinel_workspace_name",
        mode="before",
    )
    @classmethod
    def _normalize_optional_str(cls, value: object) -> str | None:
        cleaned = _empty_str_to_none(value)
        if cleaned is None:
            return None
        return str(cleaned).strip()

    @field_validator("log_level", mode="before")
    @classmethod
    def _normalize_log_level(cls, value: object) -> str:
        if value is None or (isinstance(value, str) and not value.strip()):
            return "INFO"
        return str(value).strip().upper()

    @field_validator("mcp_transport", mode="before")
    @classmethod
    def _normalize_transport(cls, value: object) -> str:
        if value is None or (isinstance(value, str) and not value.strip()):
            return "stdio"
        return str(value).strip().lower()

    @field_validator("defender_api_audience")
    @classmethod
    def _validate_defender_audience(cls, value: str) -> str:
        stripped = value.strip()
        allowed = {
            "https://api.security.microsoft.com/.default",
            "https://api.securitycenter.microsoft.com/.default",
        }
        if stripped not in allowed:
            raise ValueError("DEFENDER_API_AUDIENCE must be one of: " + ", ".join(sorted(allowed)))
        return stripped

    @field_validator("azure_key_vault_url")
    @classmethod
    def _validate_key_vault_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.startswith("https://"):
            raise ValueError("AZURE_KEY_VAULT_URL must start with https://")
        return value

    @property
    def auth_method(self) -> str:
        """Return active credential method without exposing secret material."""
        if self.azure_client_cert_path and self.azure_client_cert_thumbprint:
            return "certificate"
        if self.azure_client_secret and self.azure_client_secret.get_secret_value().strip():
            return "client_secret"
        if self.azure_key_vault_url:
            return "key_vault_pending"
        return "unconfigured"

    @property
    def is_auth_configured(self) -> bool:
        """True when Tenant ID, Client ID, and a supported credential are present."""
        return bool(
            self.azure_tenant_id
            and self.azure_client_id
            and self.auth_method in {"certificate", "client_secret"}
        )

    @property
    def is_log_analytics_configured(self) -> bool:
        """True when Sentinel / Log Analytics workspace ID is set."""
        return bool(self.sentinel_workspace_id)

    @property
    def is_sentinel_arm_configured(self) -> bool:
        """True when full Azure ARM coordinates for Sentinel REST API are set."""
        return bool(
            self.azure_subscription_id
            and self.azure_resource_group
            and self.sentinel_workspace_name
        )

    def safe_summary(self) -> dict[str, object]:
        """Return a non-secret configuration summary suitable for status resources and logs."""
        return {
            "mcp_server_name": self.mcp_server_name,
            "mcp_transport": self.mcp_transport,
            "log_level": self.log_level,
            "request_timeout": self.request_timeout,
            "max_retries": self.max_retries,
            "max_results": self.max_results,
            "rate_limit_requests_per_minute": self.rate_limit_requests_per_minute,
            "enable_audit_log": self.enable_audit_log,
            "enable_read_only": self.enable_read_only,
            "auth_method": self.auth_method,
            "auth_configured": self.is_auth_configured,
            "tenant_configured": bool(self.azure_tenant_id),
            "client_configured": bool(self.azure_client_id),
            "sentinel_workspace_configured": self.is_log_analytics_configured,
            "sentinel_arm_configured": self.is_sentinel_arm_configured,
            "defender_api_audience": self.defender_api_audience,
        }


@dataclass(slots=True)
class ValidationReport:
    """Result of validating enterprise server configuration."""

    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    services_ready: dict[str, bool] = field(default_factory=dict)


def validate_settings(settings: Settings, *, require_auth: bool = False) -> ValidationReport:
    """Validate configuration readiness across all Microsoft security integrations."""
    errors: list[str] = []
    warnings: list[str] = []

    if not settings.enable_read_only:
        errors.append(
            "ENABLE_READ_ONLY must be true in v1. Write and remediation actions are disabled."
        )

    if not settings.azure_tenant_id:
        msg = "AZURE_TENANT_ID is not configured."
        (errors if require_auth else warnings).append(msg)

    if not settings.azure_client_id:
        msg = "AZURE_CLIENT_ID is not configured."
        (errors if require_auth else warnings).append(msg)

    if settings.azure_client_cert_path or settings.azure_client_cert_thumbprint:
        if not (settings.azure_client_cert_path and settings.azure_client_cert_thumbprint):
            errors.append(
                "Both AZURE_CLIENT_CERT_PATH and AZURE_CLIENT_CERT_THUMBPRINT must be set together."
            )
        elif not settings.azure_client_cert_path.is_file():
            errors.append(f"Certificate file does not exist: {settings.azure_client_cert_path}")
    elif settings.auth_method == "key_vault_pending":
        warnings.append(
            "AZURE_KEY_VAULT_URL is set, but Key Vault credential retrieval is an extension "
            "point; configure a certificate or AZURE_CLIENT_SECRET for immediate authentication."
        )
    elif settings.auth_method == "unconfigured":
        msg = (
            "No Microsoft Entra ID credential configured. Provide AZURE_CLIENT_CERT_PATH + "
            "AZURE_CLIENT_CERT_THUMBPRINT (recommended) or AZURE_CLIENT_SECRET."
        )
        (errors if require_auth else warnings).append(msg)

    if not settings.sentinel_workspace_id:
        warnings.append(
            "SENTINEL_WORKSPACE_ID is not set; Sentinel KQL queries and Log Analytics metadata "
            "tools will be unavailable."
        )

    if not settings.is_sentinel_arm_configured:
        warnings.append(
            "AZURE_SUBSCRIPTION_ID, AZURE_RESOURCE_GROUP, and SENTINEL_WORKSPACE_NAME are not "
            "all set; Sentinel ARM analytics rules/entities REST endpoints may fall back to "
            "Log Analytics or report configuration guidance."
        )

    if settings.mcp_transport == "streamable-http" and settings.mcp_host not in {
        "127.0.0.1",
        "localhost",
        "::1",
    }:
        warnings.append(
            f"MCP_HOST is set to {settings.mcp_host} with streamable-http; ensure TLS and "
            "network access controls protect this endpoint."
        )

    auth_ready = settings.is_auth_configured and not any(
        "Certificate" in err or "AZURE_" in err for err in errors
    )
    services_ready = {
        "entra_id_auth": auth_ready,
        "graph_defender_xdr": auth_ready,
        "defender_for_endpoint": auth_ready,
        "threat_intelligence": auth_ready,
        "sentinel_log_analytics": auth_ready and settings.is_log_analytics_configured,
        "sentinel_arm": auth_ready and settings.is_sentinel_arm_configured,
    }

    return ValidationReport(
        valid=len(errors) == 0,
        errors=errors,
        warnings=warnings,
        services_ready=services_ready,
    )


def load_settings(*, strict_auth: bool = False) -> Settings:
    """Load and validate Settings, raising ConfigurationError on invalid configuration."""
    try:
        # Respect explicit env_file override if provided
        env_file = os.getenv("MCP_ENV_FILE")
        settings = Settings(_env_file=env_file) if env_file else Settings()  # type: ignore[call-arg]
    except Exception as exc:  # pragma: no cover - pydantic wraps validation errors
        raise ConfigurationError(
            f"Invalid configuration: {exc}",
            remediation="Verify .env and environment variable formats against .env.example.",
        ) from exc

    report = validate_settings(settings, require_auth=strict_auth)
    if not report.valid:
        raise ConfigurationError(
            "; ".join(report.errors),
            remediation="Check .env configuration and run scripts/validate_config.py.",
        )
    return settings
