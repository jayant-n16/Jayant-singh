"""Cloud secret stores: AWS Secrets Manager and Azure Key Vault (read AND write).

Both implement the ``SecretProvider`` protocol (``get``) plus the write side the console's Connect screen uses
(:class:`WritableSecretStore`: ``put`` / ``delete`` / ``describe``). Code still asks for secrets by *name*
(``[a-z0-9_]{1,64}``); each store maps the name to its own naming rules:

* AWS Secrets Manager: ``<prefix><name>`` (default prefix ``coc/``, e.g. ``coc/slack_webhook_url``). Secret names
  may contain letters, digits and ``/_+=.@-`` (CreateSecret, Name:
  https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_CreateSecret.html). The value is the
  ``SecretString``. A new value is a new version (PutSecretValue moves ``AWSCURRENT`` to it:
  https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_PutSecretValue.html).
* Azure Key Vault: ``<prefix><name with '_' replaced by '-'>`` (default prefix ``coc-``, e.g.
  ``coc-slack-webhook-url``). Key Vault object names are "a 1-127 character string, containing only 0-9, a-z, A-Z,
  and -" (https://learn.microsoft.com/azure/key-vault/general/about-keys-secrets-certificates). OPLIA names are
  lower-case letters, digits and ``_`` only, so the mapping is one-to-one. A soft-deleted secret blocks a new one
  with the same name ("You aren't able to create a secret ... with the same name as another in the soft deleted
  state": https://learn.microsoft.com/azure/key-vault/general/key-vault-recovery), so ``put`` recovers it first.

Bootstrap: a store is reached with the process's OWN identity - never with credentials kept in the store:
AWS with the standard credential chain of a fresh boto3 session (IRSA / instance role in a cluster, ``aws configure``
on a laptop); Azure with ``DefaultAzureCredential`` (workload or managed identity in a cluster, ``az login`` on a
laptop). That one credential has to exist outside OPLIA; everything else can then be saved from the console.

Secret values are never logged, never put in exceptions and never written to the OPLIA database.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any, Protocol, runtime_checkable

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from oplia_ctl.secrets import SecretNotFoundError, _check_name

MAX_VALUE_LEN = 16 * 1024
_AWS_PREFIX_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/_+=.@-")


class SecretStoreError(RuntimeError):
    """A store refused or failed an operation. The message names the secret, never its value."""


@runtime_checkable
class WritableSecretStore(Protocol):
    kind: str

    def get(self, name: str) -> str: ...

    def put(self, name: str, value: str) -> str:
        """Write a new version; returns the store's version id."""
        ...

    def delete(self, name: str) -> None: ...

    def describe(self) -> str:
        """Where secrets go, for the console (no secret material)."""
        ...

    def location_of(self, name: str) -> str: ...


def _check_value(name: str, value: str) -> None:
    if not isinstance(value, str) or not value or len(value) > MAX_VALUE_LEN or "\x00" in value:
        raise SecretStoreError(f"secret {name}: must be non-empty text up to {MAX_VALUE_LEN} characters")


class _Cache:
    def __init__(self, seconds: float, clock: Callable[[], float]) -> None:
        self._seconds = seconds
        self._clock = clock
        self._data: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def get(self, name: str) -> str | None:
        with self._lock:
            hit = self._data.get(name)
            return hit[0] if hit is not None and hit[1] > self._clock() else None

    def put(self, name: str, value: str) -> None:
        if self._seconds > 0:
            with self._lock:
                self._data[name] = (value, self._clock() + self._seconds)

    def drop(self, name: str | None = None) -> None:
        with self._lock:
            if name is None:
                self._data.clear()
            else:
                self._data.pop(name, None)


# --------------------------------------------------------------------------------------- AWS
class AwsSecretsManagerSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OPLIA_AWS_SM_", extra="ignore")

    region: str = ""                     # region of the store (required)
    prefix: str = "coc/"                 # names resolve to <prefix><name>
    kms_key_id: str = ""                 # optional customer managed KMS key (ARN, key id or alias/...)
    cache_seconds: float = Field(default=300.0, ge=0, le=3600)

    @field_validator("prefix")
    @classmethod
    def _prefix(cls, v: str) -> str:
        if len(v) > 128 or not set(v) <= _AWS_PREFIX_CHARS:
            raise ValueError("prefix: up to 128 letters, digits and /_+=.@- characters")
        return v


def _aws_code(exc: Exception) -> str:
    resp = getattr(exc, "response", None) or {}
    return str((resp.get("Error") or {}).get("Code", ""))


class AwsSecretsManagerStore:
    kind = "aws-secrets-manager"

    def __init__(self, settings: AwsSecretsManagerSettings, client: Any | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        if not settings.region:
            raise ValueError("OPLIA_AWS_SM_REGION is required for OPLIA_SECRET_PROVIDER=aws-secrets-manager")
        self._s = settings
        if client is None:
            import boto3

            # A fresh session: the process's own credential chain (IRSA, instance role, `aws configure`), never the
            # access key that may be stored IN this store for OPLIA's cloud access.
            client = boto3.session.Session().client("secretsmanager", region_name=settings.region)
        self._c = client
        self._cache = _Cache(settings.cache_seconds, clock)

    @classmethod
    def from_settings(cls) -> AwsSecretsManagerStore:
        return cls(AwsSecretsManagerSettings())

    def location_of(self, name: str) -> str:
        _check_name(name)
        return f"{self._s.prefix}{name}"

    def describe(self) -> str:
        return f"AWS Secrets Manager ({self._s.region}), secret names {self._s.prefix}<name>"

    def get(self, name: str) -> str:
        sid = self.location_of(name)
        hit = self._cache.get(name)
        if hit is not None:
            return hit
        try:
            out = self._c.get_secret_value(SecretId=sid)
        except Exception as exc:
            code = _aws_code(exc)
            if code == "ResourceNotFoundException":
                raise SecretNotFoundError(name) from None
            if code == "InvalidRequestException":   # e.g. scheduled for deletion: not usable
                raise SecretNotFoundError(name) from None
            raise SecretStoreError(f"reading secret {name} from AWS Secrets Manager failed: "
                                   f"{code or type(exc).__name__}") from None
        value = out.get("SecretString")
        if not isinstance(value, str) or not value:
            raise SecretNotFoundError(name)
        self._cache.put(name, value)
        return value

    def put(self, name: str, value: str) -> str:
        sid = self.location_of(name)
        _check_value(name, value)
        self._cache.drop(name)
        try:
            try:
                meta = self._c.describe_secret(SecretId=sid)
            except Exception as exc:
                if _aws_code(exc) != "ResourceNotFoundException":
                    raise
                kw: dict[str, Any] = {"Name": sid, "SecretString": value,
                                      "Description": "Managed by the OPLIA control plane (Connect screen)"}
                if self._s.kms_key_id:
                    kw["KmsKeyId"] = self._s.kms_key_id
                return str(self._c.create_secret(**kw).get("VersionId", ""))
            if meta.get("DeletedDate"):
                # scheduled for deletion (a removed entry saved again): restore it first, or it stays unusable
                self._c.restore_secret(SecretId=sid)
            out = self._c.put_secret_value(SecretId=sid, SecretString=value)
        except Exception as exc:
            raise SecretStoreError(f"writing secret {name} to AWS Secrets Manager failed: "
                                   f"{_aws_code(exc) or type(exc).__name__}") from None
        return str(out.get("VersionId", ""))

    def delete(self, name: str) -> None:
        sid = self.location_of(name)
        self._cache.drop(name)
        try:
            # default recovery window (30 days): restorable, and `put` restores it if the name is used again
            self._c.delete_secret(SecretId=sid)
        except Exception as exc:
            if _aws_code(exc) == "ResourceNotFoundException":
                return
            raise SecretStoreError(f"deleting secret {name} from AWS Secrets Manager failed: "
                                   f"{_aws_code(exc) or type(exc).__name__}") from None

    def invalidate(self, name: str | None = None) -> None:
        self._cache.drop(name)


# ------------------------------------------------------------------------------------- Azure
class AzureKeyVaultSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OPLIA_AZURE_KV_", extra="ignore")

    url: str = ""                         # https://<vault-name>.vault.azure.net/
    prefix: str = "coc-"
    cache_seconds: float = Field(default=300.0, ge=0, le=3600)

    @field_validator("url")
    @classmethod
    def _url(cls, v: str) -> str:
        if v and not v.startswith("https://"):
            raise ValueError("OPLIA_AZURE_KV_URL must be https://<vault-name>.vault.azure.net/")
        return v

    @field_validator("prefix")
    @classmethod
    def _prefix(cls, v: str) -> str:
        if len(v) > 40 or any(not (c.isascii() and (c.isalnum() or c == "-")) for c in v):
            raise ValueError("prefix: up to 40 letters, digits and '-' (Key Vault name rules)")
        return v


def _az_status(exc: Exception) -> int:
    return int(getattr(exc, "status_code", 0) or 0)


class AzureKeyVaultStore:
    kind = "azure-key-vault"

    def __init__(self, settings: AzureKeyVaultSettings, client: Any | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        if not settings.url:
            raise ValueError("OPLIA_AZURE_KV_URL is required for OPLIA_SECRET_PROVIDER=azure-key-vault")
        self._s = settings
        if client is None:
            from azure.identity import DefaultAzureCredential
            from azure.keyvault.secrets import SecretClient

            # The process's own identity (workload/managed identity, `az login`), never a service principal whose
            # secret is kept in this vault.
            client = SecretClient(vault_url=settings.url, credential=DefaultAzureCredential())
        self._c = client
        self._cache = _Cache(settings.cache_seconds, clock)

    @classmethod
    def from_settings(cls) -> AzureKeyVaultStore:
        return cls(AzureKeyVaultSettings())

    def location_of(self, name: str) -> str:
        _check_name(name)
        out = f"{self._s.prefix}{name.replace('_', '-')}"
        if len(out) > 127:
            raise ValueError(f"secret name {name!r} is too long for Key Vault (127 characters with the prefix)")
        return out

    def describe(self) -> str:
        return f"Azure Key Vault {self._s.url.rstrip('/')}, secret names {self._s.prefix}<name with '-'>"

    def get(self, name: str) -> str:
        kv_name = self.location_of(name)
        hit = self._cache.get(name)
        if hit is not None:
            return hit
        try:
            value = self._c.get_secret(kv_name).value
        except Exception as exc:
            if _az_status(exc) == 404 or type(exc).__name__ == "ResourceNotFoundError":
                raise SecretNotFoundError(name) from None
            raise SecretStoreError(f"reading secret {name} from Azure Key Vault failed: "
                                   f"{_az_status(exc) or type(exc).__name__}") from None
        if not isinstance(value, str) or not value:
            raise SecretNotFoundError(name)
        self._cache.put(name, value)
        return value

    def put(self, name: str, value: str) -> str:
        kv_name = self.location_of(name)
        _check_value(name, value)
        self._cache.drop(name)
        try:
            props = self._c.set_secret(kv_name, value).properties
        except Exception as exc:
            if _az_status(exc) != 409:
                raise SecretStoreError(f"writing secret {name} to Azure Key Vault failed: "
                                       f"{_az_status(exc) or type(exc).__name__}") from None
            try:   # soft-deleted under this name: recover it (needs 'recover'), then write the new version
                self._c.begin_recover_deleted_secret(kv_name).wait()
                props = self._c.set_secret(kv_name, value).properties
            except Exception as exc2:
                raise SecretStoreError(f"secret {name} is soft-deleted in Azure Key Vault and could not be "
                                       f"recovered ({_az_status(exc2) or type(exc2).__name__}); recover or purge "
                                       "it in the vault, then save again") from None
        return str(getattr(props, "version", "") or "")

    def delete(self, name: str) -> None:
        kv_name = self.location_of(name)
        self._cache.drop(name)
        try:
            self._c.begin_delete_secret(kv_name)  # soft delete: recoverable for the vault's retention period
        except Exception as exc:
            if _az_status(exc) == 404 or type(exc).__name__ == "ResourceNotFoundError":
                return
            raise SecretStoreError(f"deleting secret {name} from Azure Key Vault failed: "
                                   f"{_az_status(exc) or type(exc).__name__}") from None

    def invalidate(self, name: str | None = None) -> None:
        self._cache.drop(name)


def writable_store(provider: Any) -> WritableSecretStore | None:
    """The provider as a writable store, or None (the ``env`` provider cannot save secrets)."""
    return provider if isinstance(provider, WritableSecretStore) else None
