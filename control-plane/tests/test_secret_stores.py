"""Cloud secret stores (AWS Secrets Manager with moto, Azure Key Vault with a fake SecretClient) and the
cloud-credential modes the Connect screen saves."""

from __future__ import annotations

import os

import boto3
import pytest
from moto import mock_aws

import oplia_ctl.cloud.credentials as creds
from oplia_ctl.secret_stores import (
    AwsSecretsManagerSettings,
    AwsSecretsManagerStore,
    AzureKeyVaultSettings,
    AzureKeyVaultStore,
    SecretStoreError,
    writable_store,
)
from oplia_ctl.secrets import EnvSecretProvider, SecretNotFoundError, StaticSecretProvider, build_secret_provider

VALUE = "s3cr3t-value-THAT-MUST-NOT-LEAK"


@pytest.fixture
def aws_env(monkeypatch):
    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    yield
    boto3.DEFAULT_SESSION = None


@mock_aws
def test_aws_secrets_manager_create_update_read_delete_restore(aws_env):
    store = AwsSecretsManagerStore(AwsSecretsManagerSettings(region="us-east-1", cache_seconds=0))
    with pytest.raises(SecretNotFoundError):
        store.get("db_orders_dsn")
    v1 = store.put("db_orders_dsn", VALUE)                  # create
    assert store.get("db_orders_dsn") == VALUE
    raw = boto3.client("secretsmanager", region_name="us-east-1").describe_secret(SecretId="coc/db_orders_dsn")
    assert raw["Name"] == "coc/db_orders_dsn" and "OPLIA" in raw["Description"]
    v2 = store.put("db_orders_dsn", VALUE + "2")            # new version
    assert v1 and v2 and v1 != v2 and store.get("db_orders_dsn") == VALUE + "2"
    store.delete("db_orders_dsn")                          # scheduled for deletion: unreadable
    with pytest.raises(SecretNotFoundError):
        store.get("db_orders_dsn")
    store.put("db_orders_dsn", VALUE)                       # re-use the name: restored, then written
    assert store.get("db_orders_dsn") == VALUE
    store.delete("never_existed")                          # no error
    assert store.location_of("a_b") == "coc/a_b" and "us-east-1" in store.describe()
    assert writable_store(store) is store


@mock_aws
def test_aws_store_refuses_bad_input_and_never_puts_values_in_errors(aws_env):
    store = AwsSecretsManagerStore(AwsSecretsManagerSettings(region="us-east-1"))
    with pytest.raises(ValueError):
        store.put("Bad Name", VALUE)
    with pytest.raises(SecretStoreError):
        store.put("ok_name", "")

    class Boom:
        def get_secret_value(self, **_):
            raise RuntimeError(VALUE)

    s2 = AwsSecretsManagerStore(AwsSecretsManagerSettings(region="us-east-1"), client=Boom())
    with pytest.raises(SecretStoreError) as e:
        s2.get("x")
    assert VALUE not in str(e.value)
    with pytest.raises(ValueError, match="OPLIA_AWS_SM_REGION"):
        AwsSecretsManagerStore(AwsSecretsManagerSettings())


class _Props:
    def __init__(self, version):
        self.version = version


class _Secret:
    def __init__(self, value, version):
        self.value, self.properties = value, _Props(version)


class _HttpError(Exception):
    def __init__(self, status):
        super().__init__(f"HTTP {status}")
        self.status_code = status


class FakeSecretClient:
    """The parts of azure.keyvault.secrets.SecretClient the store uses, with soft delete."""

    def __init__(self):
        self.live: dict[str, list[str]] = {}
        self.deleted: dict[str, list[str]] = {}

    def get_secret(self, name):
        if name not in self.live:
            raise _HttpError(404)
        return _Secret(self.live[name][-1], str(len(self.live[name])))

    def set_secret(self, name, value):
        if name in self.deleted:
            raise _HttpError(409)   # a soft-deleted secret blocks the name
        self.live.setdefault(name, []).append(value)
        return _Secret(value, str(len(self.live[name])))

    def begin_delete_secret(self, name):
        if name not in self.live:
            raise _HttpError(404)
        self.deleted[name] = self.live.pop(name)

    def begin_recover_deleted_secret(self, name):
        self.live[name] = self.deleted.pop(name)

        class _Poller:
            def wait(self):
                return None
        return _Poller()


def test_azure_key_vault_names_versions_soft_delete_and_recover():
    fake = FakeSecretClient()
    store = AzureKeyVaultStore(AzureKeyVaultSettings(url="https://v.vault.azure.net/", cache_seconds=0), client=fake)
    assert store.location_of("db_orders_dsn") == "coc-db-orders-dsn"
    with pytest.raises(SecretNotFoundError):
        store.get("db_orders_dsn")
    assert store.put("db_orders_dsn", VALUE) == "1"
    assert store.get("db_orders_dsn") == VALUE and fake.live == {"coc-db-orders-dsn": [VALUE]}
    store.delete("db_orders_dsn")
    with pytest.raises(SecretNotFoundError):
        store.get("db_orders_dsn")
    assert store.put("db_orders_dsn", "v2") == "2"         # recovered, then a new version
    assert store.get("db_orders_dsn") == "v2"
    store.delete("missing")


def test_azure_key_vault_settings_and_errors():
    with pytest.raises(ValueError):
        AzureKeyVaultSettings(url="http://v.vault.azure.net/")
    with pytest.raises(ValueError, match="OPLIA_AZURE_KV_URL"):
        AzureKeyVaultStore(AzureKeyVaultSettings(), client=FakeSecretClient())

    class Boom(FakeSecretClient):
        def set_secret(self, name, value):
            raise _HttpError(403)

    store = AzureKeyVaultStore(AzureKeyVaultSettings(url="https://v.vault.azure.net/"), client=Boom())
    with pytest.raises(SecretStoreError) as e:
        store.put("x", VALUE)
    assert VALUE not in str(e.value) and "403" in str(e.value)


def test_env_provider_is_not_writable_and_unknown_provider_fails():
    assert writable_store(EnvSecretProvider()) is None
    with pytest.raises(ValueError):
        build_secret_provider("nope")


@mock_aws
def test_aws_access_key_mode_becomes_the_default_session(aws_env, monkeypatch):
    monkeypatch.setenv("OPLIA_AWS_AUTH", "access_key")
    secrets = StaticSecretProvider({"aws_access_key_id": "AKIAEXAMPLEEXAMPLE01", "aws_secret_access_key": VALUE})
    out = creds.activate_cloud_credentials(secrets)
    assert out["aws"] == "access_key"
    assert boto3.DEFAULT_SESSION is not None
    assert boto3.DEFAULT_SESSION.get_credentials().access_key == "AKIAEXAMPLEEXAMPLE01"
    monkeypatch.setenv("OPLIA_AWS_AUTH", "default")
    creds.activate_cloud_credentials(secrets)               # switched back: the standard chain again
    assert boto3.DEFAULT_SESSION is None


def test_aws_access_key_mode_without_saved_key_keeps_the_standard_chain(monkeypatch, caplog):
    monkeypatch.setenv("OPLIA_AWS_AUTH", "access_key")
    out = creds.activate_cloud_credentials(StaticSecretProvider({}))
    assert out["aws"].startswith("default") and VALUE not in caplog.text


def test_azure_service_principal_uses_client_secret_credential(monkeypatch):
    tenant, client = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
    monkeypatch.setenv("OPLIA_AZURE_AUTH", "service_principal")
    monkeypatch.setenv("OPLIA_AZURE_TENANT_ID", tenant)
    monkeypatch.setenv("OPLIA_AZURE_CLIENT_ID", client)
    creds.activate_cloud_credentials(StaticSecretProvider({"azure_client_secret": VALUE}))
    from azure.identity import ClientSecretCredential, DefaultAzureCredential

    c = creds.azure_credential()
    assert isinstance(c, ClientSecretCredential) and creds.azure_credential() is c   # cached
    monkeypatch.setenv("OPLIA_AZURE_AUTH", "default")
    assert isinstance(creds.azure_credential(), DefaultAzureCredential)
    monkeypatch.setenv("OPLIA_AZURE_AUTH", "service_principal")
    monkeypatch.delenv("OPLIA_AZURE_TENANT_ID")
    with pytest.raises(RuntimeError, match="TENANT_ID"):
        creds.azure_credential()


def test_no_module_builds_its_own_default_azure_credential():
    """Every Azure SDK client in OPLIA takes its credential from cloud.credentials.azure_credential()."""
    root = os.path.join(os.path.dirname(__file__), "..", "src", "oplia_ctl")
    offenders = []
    for dirpath, _, files in os.walk(root):
        for f in files:
            if f.endswith(".py"):
                path = os.path.join(dirpath, f)
                text = open(path, encoding="utf-8").read()
                if "DefaultAzureCredential()" in text and not path.endswith(
                        ("credentials.py", "secret_stores.py", "connect.py")):
                    offenders.append(os.path.relpath(path, root))
    assert offenders == []
