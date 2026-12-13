"""Unit tests for configuration validation and secret protection."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import SecretStr

from mcp_microsoft_security.config import Settings, validate_settings


def test_settings_defaults_are_safe() -> None:
    cfg = Settings(_env_file=None)
    assert cfg.mcp_transport == "stdio"
    assert cfg.enable_read_only is True
    assert cfg.enable_audit_log is True
    assert cfg.max_results == 100
    assert cfg.auth_method == "unconfigured"


def test_settings_rejects_invalid_uuid() -> None:
    with pytest.raises(Exception, match="valid UUID"):
        Settings(_env_file=None, AZURE_TENANT_ID="not-a-uuid")


def test_settings_rejects_non_https_key_vault() -> None:
    with pytest.raises(Exception, match="https://"):
        Settings(_env_file=None, AZURE_KEY_VAULT_URL="http://insecure.vault.azure.net")


def test_validate_settings_requires_read_only() -> None:
    cfg = Settings(_env_file=None, ENABLE_READ_ONLY=False)
    report = validate_settings(cfg, require_auth=False)
    assert report.valid is False
    assert any("ENABLE_READ_ONLY" in err for err in report.errors)


def test_validate_settings_certificate_requires_both_fields(tmp_path: Path) -> None:
    cert = tmp_path / "cert.pem"
    cert.write_text("dummy", encoding="utf-8")
    cfg = Settings(
        _env_file=None,
        AZURE_TENANT_ID="11111111-1111-1111-1111-111111111111",
        AZURE_CLIENT_ID="22222222-2222-2222-2222-222222222222",
        AZURE_CLIENT_CERT_PATH=cert,
    )
    report = validate_settings(cfg, require_auth=True)
    assert report.valid is False
    assert any("AZURE_CLIENT_CERT_THUMBPRINT" in err for err in report.errors)


def test_safe_summary_never_leaks_secret() -> None:
    secret_val = "super-secret-value-xyz"
    cfg = Settings(
        _env_file=None,
        AZURE_TENANT_ID="11111111-1111-1111-1111-111111111111",
        AZURE_CLIENT_ID="22222222-2222-2222-2222-222222222222",
        AZURE_CLIENT_SECRET=SecretStr(secret_val),
    )
    summary_text = str(cfg.safe_summary())
    assert secret_val not in summary_text
    assert cfg.auth_method == "client_secret"
