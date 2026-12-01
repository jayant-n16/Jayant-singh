"""How OPLIA authenticates to AWS and Azure for its own cloud work (inventory, assessment, actions).

Two modes per cloud, chosen with non-secret settings (editable on the console's Connect screen):

AWS (``OPLIA_AWS_AUTH``)
    ``default``     the standard AWS credential chain: IRSA / instance role in a cluster, ``aws configure`` or
                    ``AWS_*`` variables on a laptop (nothing stored by OPLIA);
    ``access_key``  an IAM access key kept in the secret store under the names ``aws_access_key_id`` and
                    ``aws_secret_access_key``. It becomes boto3's default session for the process, so every
                    ``boto3.client(...)`` call in OPLIA uses it.
Azure (``OPLIA_AZURE_AUTH``)
    ``default``            ``DefaultAzureCredential`` (workload / managed identity, ``az login``);
    ``service_principal``  ``ClientSecretCredential`` with ``OPLIA_AZURE_TENANT_ID``, ``OPLIA_AZURE_CLIENT_ID`` and the
                           client secret kept in the secret store under ``azure_client_secret``.

Every place in OPLIA that talks to Azure gets its credential from :func:`azure_credential`.
"""

from __future__ import annotations

import hashlib
import logging
import threading
from typing import Any, Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

log = logging.getLogger("oplia.cloud")

AWS_KEY_ID_SECRET = "aws_access_key_id"  # noqa: S105 # nosec B105 - secret NAMES, not values
AWS_SECRET_KEY_SECRET = "aws_secret_access_key"  # noqa: S105 # nosec B105 - secret name
AZURE_CLIENT_SECRET = "azure_client_secret"  # noqa: S105 # nosec B105 - secret name


class CloudCredentialSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OPLIA_", extra="ignore")

    aws_auth: Literal["default", "access_key"] = "default"
    azure_auth: Literal["default", "service_principal"] = "default"
    azure_tenant_id: str = ""
    azure_client_id: str = ""


_lock = threading.Lock()
_provider: Any = None
_azure_cache: dict[str, Any] = {}
_aws_session_set = False


def activate_cloud_credentials(secrets: Any) -> dict[str, str]:
    """Remember the process's secret provider and apply the configured AWS mode. Never raises: a missing or
    unreadable key is logged by name and the standard chain stays in place (calls then fail visibly)."""
    global _provider, _aws_session_set
    cfg = CloudCredentialSettings()
    with _lock:
        _provider = secrets
        _azure_cache.clear()
    out: dict[str, str] = {"aws": cfg.aws_auth, "azure": cfg.azure_auth}
    if cfg.aws_auth == "access_key":
        try:
            key_id, key = secrets.get(AWS_KEY_ID_SECRET), secrets.get(AWS_SECRET_KEY_SECRET)
        except Exception as exc:  # name only, never a value
            log.error("AWS access key mode is set but %s/%s could not be read (%s); "
                      "the standard AWS credential chain is used", AWS_KEY_ID_SECRET, AWS_SECRET_KEY_SECRET,
                      type(exc).__name__)
            out["aws"] = "default (access key unavailable)"
        else:
            import boto3

            boto3.setup_default_session(aws_access_key_id=key_id, aws_secret_access_key=key)
            _aws_session_set = True
    elif _aws_session_set:
        import boto3

        boto3.DEFAULT_SESSION = None  # the mode was switched back: the standard chain again
        _aws_session_set = False
    return out


def _secret_provider() -> Any:
    if _provider is not None:
        return _provider
    from oplia_ctl.config import get_settings
    from oplia_ctl.secrets import build_secret_provider

    return build_secret_provider(get_settings().secret_provider)


def azure_credential() -> Any:
    """The credential every Azure SDK call in OPLIA uses (see the module docstring)."""
    cfg = CloudCredentialSettings()
    if cfg.azure_auth == "service_principal":
        if not (cfg.azure_tenant_id and cfg.azure_client_id):
            raise RuntimeError("OPLIA_AZURE_AUTH=service_principal needs OPLIA_AZURE_TENANT_ID and "
                               "OPLIA_AZURE_CLIENT_ID")
        secret = _secret_provider().get(AZURE_CLIENT_SECRET)
        key = hashlib.sha256(f"{cfg.azure_tenant_id}|{cfg.azure_client_id}|{secret}".encode()).hexdigest()
        with _lock:
            cred = _azure_cache.get(key)
            if cred is None:
                from azure.identity import ClientSecretCredential

                _azure_cache.clear()
                cred = ClientSecretCredential(cfg.azure_tenant_id, cfg.azure_client_id, secret)
                _azure_cache[key] = cred
            return cred
    from azure.identity import DefaultAzureCredential

    return DefaultAzureCredential()
