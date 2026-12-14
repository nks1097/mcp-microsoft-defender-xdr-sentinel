"""Unit tests for isolated Microsoft Entra ID authentication and credential providers."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pydantic import SecretStr

from mcp_microsoft_security.auth.credential_provider import (
    CertificateCredentialProvider,
    ClientSecretCredentialProvider,
    build_credential_provider,
)
from mcp_microsoft_security.auth.entra_id import get_scopes_for_service
from mcp_microsoft_security.auth.token_manager import TokenManager
from mcp_microsoft_security.config import Settings
from mcp_microsoft_security.exceptions import AuthenticationError, ConfigurationError
from mcp_microsoft_security.security.permissions import MicrosoftService


class _StubMSALApp:
    """In-memory stub simulating msal.ConfidentialClientApplication."""

    def __init__(self, *, scopes_seen: list[list[str]], fail: bool = False, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.scopes_seen = scopes_seen
        self.fail = fail
        self.client_calls = 0
        self.silent_calls = 0
        self.silent_token: str | None = None

    def acquire_token_silent(self, scopes: list[str], account: Any = None) -> dict[str, Any] | None:
        self.silent_calls += 1
        if self.silent_token:
            return {"access_token": self.silent_token, "expires_in": 3600}
        return None

    def acquire_token_for_client(self, scopes: list[str]) -> dict[str, Any]:
        self.client_calls += 1
        self.scopes_seen.append(scopes)
        if self.fail:
            return {
                "error": "invalid_client",
                "error_description": "AADSTS7000215: Invalid client secret provided.",
            }
        scope_tag = scopes[0].split("/")[2]
        token = f"mock-jwt-{scope_tag}-call{self.client_calls}"
        self.silent_token = token
        return {"access_token": token, "expires_in": 3600}


def test_scopes_are_strictly_separated_per_service() -> None:
    cfg = Settings(_env_file=None)
    scopes = {svc: get_scopes_for_service(svc, cfg)[0] for svc in MicrosoftService}
    assert scopes[MicrosoftService.GRAPH] == "https://graph.microsoft.com/.default"
    assert (
        scopes[MicrosoftService.DEFENDER_ENDPOINT]
        == "https://api.securitycenter.microsoft.com/.default"
    )
    assert scopes[MicrosoftService.LOG_ANALYTICS] == "https://api.loganalytics.io/.default"
    assert scopes[MicrosoftService.AZURE_MANAGEMENT] == "https://management.azure.com/.default"
    assert len(set(scopes.values())) == 4


@pytest.mark.asyncio
async def test_token_manager_isolates_tokens_and_caches_per_service() -> None:
    cfg = Settings(
        _env_file=None,
        AZURE_TENANT_ID="11111111-1111-1111-1111-111111111111",
        AZURE_CLIENT_ID="22222222-2222-2222-2222-222222222222",
        AZURE_CLIENT_SECRET=SecretStr("unit-test-secret"),
    )
    apps: list[_StubMSALApp] = []
    scopes_seen: list[list[str]] = []

    def _factory(**kwargs: Any) -> _StubMSALApp:
        app = _StubMSALApp(scopes_seen=scopes_seen, **kwargs)
        apps.append(app)
        return app

    tm = TokenManager(cfg, msal_app_factory=_factory)

    graph_tok1 = await tm.get_token(MicrosoftService.GRAPH)
    graph_tok2 = await tm.get_token(MicrosoftService.GRAPH)
    mde_tok = await tm.get_token(MicrosoftService.DEFENDER_ENDPOINT)
    la_tok = await tm.get_token(MicrosoftService.LOG_ANALYTICS)
    arm_tok = await tm.get_token(MicrosoftService.AZURE_MANAGEMENT)

    assert graph_tok1 == graph_tok2
    assert len({graph_tok1, mde_tok, la_tok, arm_tok}) == 4
    assert len(apps) == 4
    assert apps[0].client_calls == 1  # Graph cached on second call

    refreshed = await tm.get_token(MicrosoftService.GRAPH, force_refresh=True)
    assert refreshed != graph_tok1
    assert apps[0].client_calls == 2


@pytest.mark.asyncio
async def test_auth_failure_raises_authentication_error_without_leaking_secret() -> None:
    secret = "ultra-sensitive-secret-token"
    cfg = Settings(
        _env_file=None,
        AZURE_TENANT_ID="11111111-1111-1111-1111-111111111111",
        AZURE_CLIENT_ID="22222222-2222-2222-2222-222222222222",
        AZURE_CLIENT_SECRET=SecretStr(secret),
    )

    def _fail_factory(**kwargs: Any) -> _StubMSALApp:
        return _StubMSALApp(scopes_seen=[], fail=True, **kwargs)

    tm = TokenManager(cfg, msal_app_factory=_fail_factory)
    with pytest.raises(AuthenticationError) as exc_info:
        await tm.get_token(MicrosoftService.GRAPH)

    assert secret not in str(exc_info.value)
    assert secret not in str(exc_info.value.to_safe_dict())


def test_certificate_credential_provider_prioritized_over_secret(tmp_path: Path) -> None:
    # Generate an ephemeral RSA private key & self-signed cert strictly for unit testing
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_key = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mcp-unit-test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    thumbprint = cert.fingerprint(hashes.SHA1()).hex().upper()  # noqa: S303

    key_path = tmp_path / "test_key.pem"
    key_path.write_bytes(pem_key)

    cfg = Settings(
        _env_file=None,
        AZURE_TENANT_ID="11111111-1111-1111-1111-111111111111",
        AZURE_CLIENT_ID="22222222-2222-2222-2222-222222222222",
        AZURE_CLIENT_SECRET=SecretStr("fallback-secret"),
        AZURE_CLIENT_CERT_PATH=key_path,
        AZURE_CLIENT_CERT_THUMBPRINT=thumbprint,
    )
    provider = build_credential_provider(cfg)
    assert isinstance(provider, CertificateCredentialProvider)
    cred = provider.get_msal_credential()
    assert cred["thumbprint"] == thumbprint
    assert "BEGIN PRIVATE KEY" in cred["private_key"]

    secret_provider = ClientSecretCredentialProvider("abc")
    assert "abc" not in repr(secret_provider)


def test_missing_credentials_raises_configuration_error() -> None:
    cfg = Settings(_env_file=None)
    with pytest.raises(ConfigurationError):
        build_credential_provider(cfg)
