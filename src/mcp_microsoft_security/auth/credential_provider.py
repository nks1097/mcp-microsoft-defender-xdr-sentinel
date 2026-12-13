"""Credential providers supporting certificate (production), client secret, and Key Vault."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from mcp_microsoft_security.config import Settings
from mcp_microsoft_security.exceptions import ConfigurationError


class CredentialProvider(ABC):
    """Abstract credential provider returning MSAL-compatible client_credential objects."""

    @property
    @abstractmethod
    def method_name(self) -> str:
        """Human-readable name of the credential mechanism."""

    @abstractmethod
    def get_msal_credential(self) -> str | dict[str, str]:
        """Return the client_credential argument for msal.ConfidentialClientApplication."""


class CertificateCredentialProvider(CredentialProvider):
    """Production credential provider using an X.509 certificate private key + thumbprint."""

    def __init__(
        self,
        cert_path: Path,
        thumbprint: str,
        passphrase: str | None = None,
    ) -> None:
        self._cert_path = cert_path
        self._thumbprint = thumbprint.replace(":", "").replace(" ", "").upper()
        self._passphrase = passphrase

    @property
    def method_name(self) -> str:
        return "certificate"

    def get_msal_credential(self) -> dict[str, str]:
        if not self._cert_path.is_file():
            raise ConfigurationError(
                f"Client certificate file not found: {self._cert_path}",
                remediation="Set AZURE_CLIENT_CERT_PATH to an existing PEM private key file.",
            )
        raw_bytes = self._cert_path.read_bytes()
        password_bytes = self._passphrase.encode("utf-8") if self._passphrase else None
        try:
            private_key = serialization.load_pem_private_key(raw_bytes, password=password_bytes)
            pem_bytes = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        except Exception as exc:
            raise ConfigurationError(
                "Failed to load PEM private key for Entra ID certificate authentication.",
                remediation="Verify PEM format and AZURE_CLIENT_CERT_PASSWORD.",
            ) from exc

        return {
            "private_key": pem_bytes.decode("utf-8"),
            "thumbprint": self._thumbprint,
        }


class ClientSecretCredentialProvider(CredentialProvider):
    """Credential provider using an Entra ID client secret for controlled environments."""

    def __init__(self, secret: str) -> None:
        if not secret or not secret.strip():
            raise ConfigurationError("AZURE_CLIENT_SECRET cannot be empty.")
        self._secret = secret

    @property
    def method_name(self) -> str:
        return "client_secret"

    def get_msal_credential(self) -> str:
        return self._secret

    def __repr__(self) -> str:
        return "ClientSecretCredentialProvider(secret=[REDACTED])"


class KeyVaultCredentialProvider(CredentialProvider):
    """Future extension point for retrieving client certificates/secrets from Azure Key Vault."""

    def __init__(self, vault_url: str) -> None:
        self._vault_url = vault_url

    @property
    def method_name(self) -> str:
        return "azure_key_vault"

    def get_msal_credential(self) -> str | dict[str, str]:
        raise ConfigurationError(
            "Azure Key Vault credential provider is configured as an extension point and "
            "requires azure-identity / azure-keyvault-secrets integration.",
            remediation=(
                "Configure AZURE_CLIENT_CERT_PATH + AZURE_CLIENT_CERT_THUMBPRINT (recommended) "
                "or AZURE_CLIENT_SECRET for immediate authentication."
            ),
        )


def build_credential_provider(settings: Settings) -> CredentialProvider:
    """Select the highest-priority configured credential provider (certificate > secret)."""
    if settings.azure_client_cert_path and settings.azure_client_cert_thumbprint:
        cert_pw = (
            settings.azure_client_cert_password.get_secret_value()
            if settings.azure_client_cert_password
            else None
        )
        return CertificateCredentialProvider(
            cert_path=settings.azure_client_cert_path,
            thumbprint=settings.azure_client_cert_thumbprint,
            passphrase=cert_pw,
        )

    if settings.azure_client_secret and settings.azure_client_secret.get_secret_value().strip():
        return ClientSecretCredentialProvider(settings.azure_client_secret.get_secret_value())

    if settings.azure_key_vault_url:
        return KeyVaultCredentialProvider(settings.azure_key_vault_url)

    raise ConfigurationError(
        "No Microsoft Entra ID credential configured.",
        remediation=(
            "Set AZURE_CLIENT_CERT_PATH and AZURE_CLIENT_CERT_THUMBPRINT (recommended), "
            "or AZURE_CLIENT_SECRET in .env."
        ),
    )
