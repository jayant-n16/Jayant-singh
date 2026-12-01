"""Secret resolution.

Code asks for secrets by *name*; the provider decides where they live. The
``env`` provider reads ``OPLIA_SECRET_<NAME>`` and exists for local development
and CI. Production uses Vault, AWS Secrets Manager or Azure Key Vault (``vault``,
``aws-secrets-manager``, ``azure-key-vault``). Secret values are never logged, never placed in
exceptions, and never written to the database.
"""

from __future__ import annotations

import os
import re
from typing import Protocol

_NAME_RE = re.compile(r"^[a-z0-9_]{1,64}$")


class SecretNotFoundError(LookupError):
    """Raised when a named secret is not available. Carries the name only."""


class SecretProvider(Protocol):
    def get(self, name: str) -> str: ...


def _check_name(name: str) -> None:
    if not _NAME_RE.fullmatch(name):
        raise ValueError(f"invalid secret name {name!r}: use lowercase letters, digits, underscore")


class EnvSecretProvider:
    """Reads ``OPLIA_SECRET_<NAME>`` from the process environment."""

    def __init__(self, environ: dict[str, str] | None = None) -> None:
        self._environ = environ if environ is not None else os.environ

    def get(self, name: str) -> str:
        _check_name(name)
        value = self._environ.get(f"OPLIA_SECRET_{name.upper()}")
        if not value:
            raise SecretNotFoundError(name)
        return value


class StaticSecretProvider:
    """In-memory provider for tests."""

    def __init__(self, values: dict[str, str]) -> None:
        self._values = dict(values)

    def get(self, name: str) -> str:
        _check_name(name)
        try:
            return self._values[name]
        except KeyError:
            raise SecretNotFoundError(name) from None


SECRET_PROVIDERS = ("env", "vault", "aws-secrets-manager", "azure-key-vault")


def build_secret_provider(kind: str, *, activate_cloud: bool = True) -> SecretProvider:
    """The configured provider. Never falls back to another one: an environment expecting a store fails loudly.

    With ``activate_cloud`` (the default) the cloud credentials saved from the console (AWS access key, Azure
    service principal) are activated for this process - every API and worker process builds its provider here."""
    provider: SecretProvider
    if kind == "env":
        provider = EnvSecretProvider()
    elif kind == "vault":
        from oplia_ctl.vault import VaultSecretProvider

        provider = VaultSecretProvider.from_settings()
    elif kind == "aws-secrets-manager":
        from oplia_ctl.secret_stores import AwsSecretsManagerStore

        provider = AwsSecretsManagerStore.from_settings()
    elif kind == "azure-key-vault":
        from oplia_ctl.secret_stores import AzureKeyVaultStore

        provider = AzureKeyVaultStore.from_settings()
    else:
        raise ValueError(f"unknown secret provider {kind!r}")
    if activate_cloud:
        from oplia_ctl.cloud.credentials import activate_cloud_credentials

        activate_cloud_credentials(provider)
    return provider
