"""A failed Connect / Settings save leaves no orphaned secret and is audited (secret names only).

Before: secrets were written to the store and then the settings were saved; if the settings save failed the
secret stayed in the store, nothing referenced it and no audit entry said why.
"""

import json

import pytest
from moto import mock_aws

from oplia_ctl.secret_stores import (
    AwsSecretsManagerSettings,
    AwsSecretsManagerStore,
    AzureKeyVaultSettings,
    AzureKeyVaultStore,
)
from oplia_ctl.secrets import SecretNotFoundError
from oplia_ctl.vault import VaultSecretProvider, VaultSettings
from tests.test_connect import ALICE, MemoryStore, audits, client_for, make
from tests.test_integration_settings import FakeKV
from tests.test_secret_stores import FakeSecretClient

NEW = "new-client-secret-7c1d9e"          # test values only
OLD = "old-client-secret-0b4a2f"
TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "66666666-7777-8888-9999-000000000000"
SUB = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
BODY = {"auth": "service_principal", "tenant_id": TENANT, "client_id": CLIENT, "client_secret": NEW,
        "subscriptions": [SUB]}


def _aws_store(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    return AwsSecretsManagerStore(AwsSecretsManagerSettings(region="us-east-1", cache_seconds=0))


def _kv_store(_monkeypatch):
    return AzureKeyVaultStore(AzureKeyVaultSettings(url="https://v.vault.azure.net/", cache_seconds=0),
                              client=FakeSecretClient())


def _vault_store(_monkeypatch):
    return VaultSecretProvider(FakeKV(), VaultSettings(addr="https://vault.test:8200", cache_seconds=0))


STORES = {"aws-secrets-manager": _aws_store, "azure-key-vault": _kv_store, "vault": _vault_store}


def _failing_settings(settings, monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("settings store unavailable")
    monkeypatch.setattr(settings, "apply_direct", boom)


def _failure_event(session_factory):
    (ev,) = [e for e in audits(session_factory) if e[1] == "connect_save_failed"]
    return ev[2]


@pytest.mark.parametrize("kind", sorted(STORES))
@mock_aws
def test_new_secret_is_removed_when_the_settings_save_fails(kind, gate, session_factory, monkeypatch):
    store = STORES[kind](monkeypatch)
    settings, svc = make(gate, session_factory, store)
    _failing_settings(settings, monkeypatch)
    with pytest.raises(RuntimeError, match="settings store unavailable"):
        svc.save_azure(BODY, "alice")
    with pytest.raises(SecretNotFoundError):
        store.get("azure_client_secret")
    detail = _failure_event(session_factory)
    assert detail["connection"] == "azure" and detail["error"] == "RuntimeError"
    assert detail["secrets_written"] == ["azure_client_secret"] and detail["secrets_deleted"] == ["azure_client_secret"]
    assert detail["rollback_failed"] == []
    assert NEW not in json.dumps(audits(session_factory))
    assert "connect_saved" not in [e[1] for e in audits(session_factory)]


@pytest.mark.parametrize("kind", sorted(STORES))
@mock_aws
def test_existing_secret_gets_its_previous_value_back(kind, gate, session_factory, monkeypatch):
    store = STORES[kind](monkeypatch)
    store.put("azure_client_secret", OLD)
    settings, svc = make(gate, session_factory, store)
    _failing_settings(settings, monkeypatch)
    with pytest.raises(RuntimeError):
        svc.save_azure(BODY, "alice")
    assert store.get("azure_client_secret") == OLD
    detail = _failure_event(session_factory)
    assert detail["secrets_restored"] == ["azure_client_secret"] and detail["secrets_deleted"] == []
    assert OLD not in json.dumps(audits(session_factory)) and NEW not in json.dumps(audits(session_factory))


class SecondPutFails(MemoryStore):
    def put(self, name, value):
        if name == "aws_secret_access_key":
            raise RuntimeError("store write failed")
        return super().put(name, value)


def test_a_partly_written_pair_is_rolled_back(gate, session_factory, monkeypatch):
    store = SecondPutFails()
    _, svc = make(gate, session_factory, store)
    with pytest.raises(RuntimeError, match="store write failed"):
        svc.save_aws({"auth": "access_key", "access_key_id": "AKIAEXAMPLEEXAMPLE01",
                      "secret_access_key": "k-3f9a", "regions": ["us-east-1"]}, "alice")
    assert store.data == {}       # the key ID written first is gone again
    detail = _failure_event(session_factory)
    assert detail["secrets_written"] == ["aws_access_key_id"] and detail["secrets_deleted"] == ["aws_access_key_id"]


def test_a_failed_rollback_is_reported_not_hidden(gate, session_factory, monkeypatch):
    class NoDelete(MemoryStore):
        def delete(self, name):
            raise RuntimeError("delete denied")
    store = NoDelete()
    settings, svc = make(gate, session_factory, store)
    _failing_settings(settings, monkeypatch)
    with pytest.raises(RuntimeError, match="settings store unavailable"):   # the original error, not the rollback's
        svc.save_azure(BODY, "alice")
    detail = _failure_event(session_factory)
    assert detail["rollback_failed"] == [{"name": "azure_client_secret", "error": "RuntimeError"}]


def test_the_database_form_rolls_back_its_dsn_secret(gate, session_factory, monkeypatch):
    store = MemoryStore()
    settings, svc = make(gate, session_factory, store)
    _failing_settings(settings, monkeypatch)
    with pytest.raises(RuntimeError):
        svc.save_database("orders", {"name": "orders", "engine": "postgres", "cloud": "aws", "role": "primary",
                                     "host": "db.example.com", "port": 5432, "database": "orders",
                                     "username": "oplia_ro", "password": "pw-91c2"}, "alice")
    assert store.data == {}
    assert _failure_event(session_factory)["connection"] == "database:orders"


def test_api_answers_with_an_error_and_nothing_is_left_behind(gate, session_factory, monkeypatch):
    store = MemoryStore()
    settings, svc = make(gate, session_factory, store)
    _failing_settings(settings, monkeypatch)
    client = client_for(gate, svc)
    with pytest.raises(RuntimeError):   # TestClient re-raises unhandled server errors
        client.put("/connect/azure", headers=ALICE, json=BODY)
    assert store.data == {}
