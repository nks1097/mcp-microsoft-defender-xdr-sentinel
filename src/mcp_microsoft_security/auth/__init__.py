"""Isolated Microsoft Entra ID (MSAL) authentication providers and token manager."""

from mcp_microsoft_security.auth.credential_provider import (
    CertificateCredentialProvider,
    ClientSecretCredentialProvider,
    CredentialProvider,
    KeyVaultCredentialProvider,
    build_credential_provider,
)
from mcp_microsoft_security.auth.entra_id import EntraIDAuthProvider, get_scopes_for_service
from mcp_microsoft_security.auth.token_manager import TokenManager

__all__ = [
    "CertificateCredentialProvider",
    "ClientSecretCredentialProvider",
    "CredentialProvider",
    "EntraIDAuthProvider",
    "KeyVaultCredentialProvider",
    "TokenManager",
    "build_credential_provider",
    "get_scopes_for_service",
]
