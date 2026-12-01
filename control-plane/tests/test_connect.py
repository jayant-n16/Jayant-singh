"""The console's Connect screen: test and save AWS, Azure and database connections.

Approvers save directly (no proposal); every test and save is audited; secrets go only to the secret store and never
to the OPLIA database, the audit log, an API response or an error message."""

from __future__ import annotations

import json
import os

import boto3
import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from moto import mock_aws
from sqlalchemy import select

import oplia_ctl.cloud.credentials as creds
import oplia_ctl.integration_settings as isettings
from oplia_ctl.api import create_app
from oplia_ctl.auth import OIDCVerifier
from oplia_ctl.connect import ConnectError, ConnectService, build_dsn, db_secret_name
from oplia_ctl.databases.config import DatabaseSettings
from oplia_ctl.integration_settings import IntegrationSettingsService
from oplia_ctl.safety.models import AuditEventRow
from oplia_ctl.secret_stores import AwsSecretsManagerSettings, AwsSecretsManagerStore
from oplia_ctl.secrets import EnvSecretProvider, SecretNotFoundError
from oplia_ctl.vault import VaultClient, VaultError, VaultSecretProvider
from tests.test_api import AUD, ISS, KEY, SECRETS, bearer
from tests.test_integration_settings import everything_stored
from tests.test_vault import POLICY_DIR, approle, bao, needs_vault, root  # noqa: F401 - bao is a fixture

PW = "Pa55-word-THAT-MUST-NOT-LEAK"
AWS_SECRET = "aws-secret-key-THAT-MUST-NOT-LEAK-0123456789"
AZ_SECRET = "azure-client-secret-THAT-MUST-NOT-LEAK"
TENANT, CLIENT = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
SUB = "33333333-3333-3333-3333-333333333333"
PG_URL = os.environ.get("OPLIA_TEST_DATABASE_URL", "")
MYSQL_PORT = os.environ.get("OPLIA_TEST_MYSQL_PORT", "")


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    saved = dict(os.environ)
    for k in list(os.environ):
        if k.startswith("OPLIA_") and not k.startswith("OPLIA_TEST_"):
            monkeypatch.delenv(k)
    monkeypatch.setattr(isettings, "_BASE_ENV", None)
    yield
    os.environ.clear()
    os.environ.update(saved)
    boto3.DEFAULT_SESSION = None


class MemoryStore:
    """A writable secret store (the WritableSecretStore protocol) kept in memory."""

    kind = "memory"

    def __init__(self):
        self.data: dict[str, list[str]] = {}

    def get(self, name):
        if name not in self.data:
            raise SecretNotFoundError(name)
        return self.data[name][-1]

    def put(self, name, value):
        self.data.setdefault(name, []).append(value)
        return str(len(self.data[name]))

    def delete(self, name):
        self.data.pop(name, None)

    def describe(self):
        return "memory store"

    def location_of(self, name):
        return f"mem/{name}"


def audits(session_factory):
    with session_factory() as s:
        return [(e.actor, e.event, json.loads(e.detail_json))
                for e in s.scalars(select(AuditEventRow).order_by(AuditEventRow.seq))]


def make(gate, session_factory, secrets, **kw):
    settings = IntegrationSettingsService(session_factory, environment="dev", secrets=secrets, clock=gate.clock)
    svc = ConnectService(settings, secrets, lambda a, e, d: gate.record_event(actor=a, event=e, detail=d), **kw)
    return settings, svc


def client_for(gate, svc):
    return TestClient(create_app(
        gate=gate, secrets=SECRETS,
        verifier=OIDCVerifier(issuer=ISS, audience=AUD, jwks_url="", key_resolver=lambda _t: KEY.public_key()),
        executors={}, webhook_secret_name="webhook_hmac_secret", webhook_max_skew_seconds=300,
        allowed_blueprints=["control-tower-standard"], approver_role="oplia-approver",
        operator_role="oplia-operator", connect=svc))


ALICE, BOB = bearer("alice", "oplia-approver"), bearer("bob", "oplia-operator")


def no_secret_anywhere(session_factory, *values):
    stored = everything_stored(session_factory)
    for v in values:
        assert v not in stored


# ------------------------------------------------------------------- env provider (a laptop)
def test_env_provider_cannot_save_secrets_and_says_what_to_set(gate, session_factory, monkeypatch):
    _, svc = make(gate, session_factory, EnvSecretProvider())
    st = svc.status()
    assert st["secret_store"]["writable"] is False and "OPLIA_SECRET_" in st["secret_store"]["note"]
    assert "aws configure" in st["secret_store"]["bootstrap"]
    with pytest.raises(ConnectError, match="OPLIA_SECRET_PROVIDER=env"):
        svc.save_aws({"auth": "access_key", "access_key_id": "AKIAEXAMPLEEXAMPLE01",
                      "secret_access_key": AWS_SECRET, "regions": ["us-east-1"]}, "alice")
    body = {"engine": "postgres", "cloud": "aws", "role": "primary", "host": "127.0.0.1", "database": "shop",
            "username": "oplia", "password": PW}
    with pytest.raises(ConnectError) as e:
        svc.save_database("shop-db", body, "alice")
    assert "OPLIA_SECRET_DB_SHOP_DB_DSN" in str(e.value) and PW not in str(e.value)
    # once the variable exists the entry can be saved without a password
    monkeypatch.setenv("OPLIA_SECRET_DB_SHOP_DB_DSN", build_dsn("postgres", host="127.0.0.1", port=5432,
                                                                database="shop", username="oplia", password=PW))
    out = svc.save_database("shop-db", {k: v for k, v in body.items() if k != "password"}, "alice")
    assert out["saved"] and out["secrets"] == []
    assert DatabaseSettings().databases[0].name == "shop-db"   # applied to this process without editing env files
    no_secret_anywhere(session_factory, PW)


# ------------------------------------------------------------------------------------- AWS
@mock_aws
def test_aws_test_and_save_with_access_key_in_secrets_manager(gate, session_factory, monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    store = AwsSecretsManagerStore(AwsSecretsManagerSettings(region="us-east-1", cache_seconds=0))
    _, svc = make(gate, session_factory, store)
    body = {"auth": "access_key", "access_key_id": "AKIAEXAMPLEEXAMPLE01", "secret_access_key": AWS_SECRET,
            "regions": ["us-east-1", "ap-south-1"]}
    r = svc.test_aws(body, "alice")
    assert r["ok"] is True and r["account"] and r["error"] is None
    out = svc.save_aws(body, "alice")
    assert [s["name"] for s in out["secrets"]] == ["aws_access_key_id", "aws_secret_access_key"]
    assert store.get("aws_secret_access_key") == AWS_SECRET          # in Secrets Manager, coc/<name>
    assert os.environ["OPLIA_AWS_AUTH"] == "access_key"
    assert json.loads(os.environ["OPLIA_FINOPS_AWS_REGIONS"]) == ["us-east-1", "ap-south-1"]
    assert boto3.DEFAULT_SESSION.get_credentials().access_key == "AKIAEXAMPLEEXAMPLE01"
    # saving again without the key keeps the saved one
    assert svc.save_aws({"auth": "access_key", "regions": ["us-east-1"]}, "alice")["secrets"] == []
    st = svc.status()["aws"]
    assert st["auth"] == "access_key" and all(s["present"] for s in st["secrets"])
    events = audits(session_factory)
    assert [e[1] for e in events] == ["connect_test", "connect_saved", "connect_saved"]
    assert all(AWS_SECRET not in json.dumps(e[2]) for e in events)
    no_secret_anywhere(session_factory, AWS_SECRET)


def test_aws_input_is_validated_and_errors_never_echo_the_key(gate, session_factory):
    _, svc = make(gate, session_factory, MemoryStore(),
                  aws_session=lambda *_: (_ for _ in ()).throw(RuntimeError(f"denied for {AWS_SECRET}")))
    with pytest.raises(isettings.SettingsError, match="east-us"):
        svc.save_aws({"auth": "default", "regions": ["east-us"]}, "alice")
    with pytest.raises(ConnectError, match="both"):
        svc.save_aws({"auth": "access_key", "access_key_id": "AKIAEXAMPLEEXAMPLE01"}, "alice")
    with pytest.raises(ConnectError, match="only used"):
        svc.save_aws({"auth": "default", "secret_access_key": AWS_SECRET}, "alice")
    with pytest.raises(ConnectError, match="unknown field"):
        svc.save_aws({"auth": "default", "password": "x"}, "alice")
    r = svc.test_aws({"auth": "access_key", "access_key_id": "AKIAEXAMPLEEXAMPLE01",
                      "secret_access_key": AWS_SECRET}, "alice")
    assert r["ok"] is False and AWS_SECRET not in r["error"] and "<redacted>" in r["error"]


# ------------------------------------------------------------------------------------ Azure
class FakeToken:
    token = "tok"


class FakeCredential:
    def __init__(self, tenant, client, secret):
        self.args = (tenant, client, secret)

    def get_token(self, scope):
        assert scope == "https://management.azure.com/.default"
        return FakeToken()


@respx.mock
def test_azure_service_principal_test_and_save(gate, session_factory):
    made = []

    def factory(t, c, s):
        made.append((t, c, s))
        return FakeCredential(t, c, s)

    respx.get(f"https://management.azure.com/subscriptions/{SUB}").mock(
        return_value=httpx.Response(200, json={"displayName": "Dev", "state": "Enabled"}))
    store = MemoryStore()
    _, svc = make(gate, session_factory, store, azure_credential_factory=factory,
                  azure_http=httpx.Client())
    body = {"auth": "service_principal", "tenant_id": TENANT, "client_id": CLIENT, "client_secret": AZ_SECRET,
            "subscriptions": [SUB]}
    r = svc.test_azure(body, "alice")
    assert r == {"ok": True, "subscriptions": [{"subscription": SUB, "display_name": "Dev", "state": "Enabled"}],
                 "error": None}
    assert made == [(TENANT, CLIENT, AZ_SECRET)]
    out = svc.save_azure(body, "alice")
    assert store.data == {"azure_client_secret": [AZ_SECRET]} and out["secrets"][0]["version"] == "1"
    assert os.environ["OPLIA_AZURE_AUTH"] == "service_principal" and os.environ["OPLIA_AZURE_TENANT_ID"] == TENANT
    # the saved secret is used by every Azure SDK call in OPLIA
    from azure.identity import ClientSecretCredential

    assert isinstance(creds.azure_credential(), ClientSecretCredential)
    # a later test without the secret uses the saved one
    assert svc.test_azure({k: v for k, v in body.items() if k != "client_secret"}, "alice")["ok"]
    assert made[-1] == (TENANT, CLIENT, AZ_SECRET)
    no_secret_anywhere(session_factory, AZ_SECRET)
    assert all(AZ_SECRET not in json.dumps(e[2]) for e in audits(session_factory))


@respx.mock
def test_azure_bad_ids_and_failed_subscription(gate, session_factory):
    respx.get(f"https://management.azure.com/subscriptions/{SUB}").mock(
        return_value=httpx.Response(403, json={"error": {"code": "AuthorizationFailed"}}))
    _, svc = make(gate, session_factory, MemoryStore(), azure_credential_factory=FakeCredential,
                  azure_http=httpx.Client())
    with pytest.raises(isettings.SettingsError, match="Tenant ID"):
        svc.save_azure({"auth": "service_principal", "tenant_id": "not-a-guid", "client_id": CLIENT,
                        "client_secret": AZ_SECRET}, "alice")
    with pytest.raises(isettings.SettingsError, match="Tenant ID and Client ID"):
        svc.save_azure({"auth": "service_principal", "client_secret": AZ_SECRET}, "alice")
    r = svc.test_azure({"auth": "service_principal", "tenant_id": TENANT, "client_id": CLIENT,
                        "client_secret": AZ_SECRET, "subscriptions": [SUB]}, "alice")
    assert r["ok"] is False and "403 AuthorizationFailed" in r["error"] and AZ_SECRET not in r["error"]


# -------------------------------------------------------------------------------- databases
def test_dsn_formats_match_the_registry_connectors():
    assert build_dsn("postgres", host="db", port=5432, database="app", username="u@x", password="p/w:@",
                     tls="require") == "postgresql://u%40x:p%2Fw%3A%40@db:5432/app?sslmode=require"
    assert build_dsn("mysql", host="db", port=3306, database="app", username="u", password="p",
                     tls_ca_file="/etc/ca.pem") == "mysql://u:p@db:3306/app?ssl_ca=/etc/ca.pem"
    assert build_dsn("sqlserver", host="db", port=1433, database=None, username="u", password="p",
                     tls="require") == "sqlserver://u:p@db:1433/master?encrypt=require"
    assert build_dsn("oracle", host="db", port=1521, database="FREEPDB1", username="u", password="p") \
        == "oracle://u:p@db:1521/FREEPDB1"
    assert build_dsn("mongodb", host="db", port=27017, database=None, username="u", password="p",
                     tls="true") == "mongodb://u:p@db:27017/?authSource=admin&tls=true"
    assert build_dsn("cockroachdb", host="db", port=26257, database=None, username="u", password="p") \
        == "postgresql://u:p@db:26257/defaultdb"
    with pytest.raises(ConnectError, match="service name"):
        build_dsn("oracle", host="db", port=1521, database=None, username="u", password="p")
    assert db_secret_name("orders-eu") == "db_orders_eu_dsn"


def test_database_form_is_validated(gate, session_factory):
    _, svc = make(gate, session_factory, MemoryStore())
    base = {"engine": "postgres", "cloud": "aws", "role": "primary", "host": "db.example", "username": "u",
            "password": PW}
    for patch, msg in [({"engine": "db2"}, "Engine"), ({"host": "bad host"}, "Host"), ({"port": 70000}, "Port"),
                       ({"tls": "maybe"}, "TLS"), ({"tls_ca_file": "/ca.pem"}, "only used for MySQL"),
                       ({"cloud": "mars"}, "cloud"), ({"role": "dr", "dr_of": "missing"}, "missing")]:
        with pytest.raises((ConnectError, isettings.SettingsError)) as e:
            svc.save_database("orders", {**base, **patch}, "alice")
        assert msg.lower() in str(e.value).lower() and PW not in str(e.value)


@pytest.mark.skipif(not PG_URL, reason="needs PostgreSQL (OPLIA_TEST_DATABASE_URL)")
def test_database_test_save_edit_and_remove_against_real_postgres(gate, session_factory):
    from urllib.parse import urlsplit

    u = urlsplit(PG_URL.replace("postgresql+psycopg://", "postgresql://"))
    store = MemoryStore()
    _, svc = make(gate, session_factory, store)
    body = {"engine": "postgres", "cloud": "aws", "role": "primary", "host": u.hostname, "port": u.port or 5432,
            "database": u.path.lstrip("/"), "username": u.username, "password": u.password}
    bad = svc.test_database({**body, "name": "orders-pg", "password": PW}, "alice")
    assert bad["ok"] is False and PW not in bad["error"]
    r = svc.test_database({**body, "name": "orders-pg"}, "alice")
    assert r["ok"] is True, r["error"]
    assert r["detail"]["version"].startswith("PostgreSQL")
    out = svc.save_database("orders-pg", body, "alice")
    assert out["secrets"][0]["name"] == "db_orders_pg_dsn" and "password" not in json.dumps(out["database"])
    spec = DatabaseSettings().databases[0]
    assert spec.name == "orders-pg" and spec.dsn_secret == "db_orders_pg_dsn"
    assert spec.connection is not None and spec.connection.username == u.username
    # a DR copy of it, then an edit without the password keeps the saved password
    svc.save_database("orders-pg-dr", {**body, "role": "dr", "dr_of": "orders-pg", "cloud": "azure"}, "alice")
    edited = svc.save_database("orders-pg", {**{k: v for k, v in body.items() if k != "password"},
                                             "description": "edited"}, "alice")
    assert edited["secrets"][0]["version"] == "2"
    assert u.password in store.get("db_orders_pg_dsn")
    st = svc.status()
    assert {d["name"] for d in st["databases"]} == {"orders-pg", "orders-pg-dr"}
    assert all(d["secret_present"] and "dsn_secret" not in d for d in st["databases"])
    with pytest.raises(ConnectError, match="source of DR copies orders-pg-dr"):
        svc.delete_database("orders-pg", "alice")
    assert svc.delete_database("orders-pg-dr", "alice")["secret_deleted"] is True
    assert "db_orders_pg_dr_dsn" not in store.data
    with pytest.raises(LookupError):
        svc.delete_database("orders-pg-dr", "alice")
    no_secret_anywhere(session_factory, f":{u.password}@", PW)  # the DSN with its password
    events = [e for e in audits(session_factory) if e[1].startswith("connect_")]
    assert [e[1] for e in events] == ["connect_test", "connect_test", "connect_saved", "connect_saved",
                                      "connect_saved", "connect_removed"]
    assert all(f":{u.password}@" not in json.dumps(e[2]) for e in events)


@pytest.mark.skipif(not MYSQL_PORT, reason="needs MySQL (scripts/test-mysql.sh)")
def test_database_test_against_real_mysql(gate, session_factory):
    _, svc = make(gate, session_factory, MemoryStore())
    body = {"name": "app-my", "engine": "mysql", "cloud": "azure", "role": "primary", "host": "127.0.0.1",
            "port": int(MYSQL_PORT),
            "username": "oplia_dr", "password": os.environ["OPLIA_TEST_MYSQL_PW"]}  # the read-only health user
    r = svc.test_database(body, "alice")
    assert r["ok"] is True, r["error"]
    assert r["detail"]["version"].startswith("8.")
    wrong = svc.test_database({**body, "password": PW}, "alice")
    assert wrong["ok"] is False and PW not in wrong["error"]


# -------------------------------------------------------------------------------------- API
def test_api_roles_and_no_secret_in_responses(gate, session_factory):
    store = MemoryStore()
    _, svc = make(gate, session_factory, store,
                  aws_session=lambda *_: (_ for _ in ()).throw(RuntimeError("no network in tests")))
    c = client_for(gate, svc)
    assert c.get("/connect", headers=BOB).status_code == 200          # operators can view
    body = {"auth": "access_key", "access_key_id": "AKIAEXAMPLEEXAMPLE01", "secret_access_key": AWS_SECRET,
            "regions": ["us-east-1"]}
    assert c.put("/connect/aws", headers=BOB, json=body).status_code == 403
    assert c.post("/connect/aws/test", headers=BOB, json=body).status_code == 403
    r = c.put("/connect/aws", headers=ALICE, json=body)
    assert r.status_code == 200 and AWS_SECRET not in r.text
    assert store.get("aws_secret_access_key") == AWS_SECRET
    bad = c.put("/connect/aws", headers=ALICE, json={**body, "regions": ["east-us"]})
    assert bad.status_code == 422 and AWS_SECRET not in bad.text
    assert c.put("/connect/gcp", headers=ALICE, json={}).status_code == 404
    assert c.delete("/connect/databases/none", headers=ALICE).status_code == 404
    got = c.get("/connect", headers=ALICE)
    assert AWS_SECRET not in got.text and got.json()["aws"]["auth"] == "access_key"
    no_secret_anywhere(session_factory, AWS_SECRET)


def test_api_without_connect_service_is_503(gate):
    c = TestClient(create_app(
        gate=gate, secrets=SECRETS,
        verifier=OIDCVerifier(issuer=ISS, audience=AUD, jwks_url="", key_resolver=lambda _t: KEY.public_key()),
        executors={}, webhook_secret_name="webhook_hmac_secret", webhook_max_skew_seconds=300,
        allowed_blueprints=["control-tower-standard"], approver_role="oplia-approver",
        operator_role="oplia-operator"))
    assert c.get("/connect", headers=ALICE).status_code == 503


# ------------------------------------------------------------------------------ real Vault (OpenBao)
@needs_vault
def test_real_vault_connect_save_and_remove_with_the_api_policy(bao, gate, session_factory, tmp_path):  # noqa: F811
    for p in ("oplia-control-plane", "oplia-settings-writer"):
        root("PUT", f"sys/policies/acl/{p}", json={"policy": (POLICY_DIR / f"{p}.hcl").read_text()})
    s = approle(tmp_path, "oplia-api-connect", ["oplia-control-plane", "oplia-settings-writer"])
    provider = VaultSecretProvider(VaultClient(s), s)
    _, svc = make(gate, session_factory, provider)
    assert svc.status()["secret_store"]["writable"] is True
    body = {"engine": "postgres", "cloud": "aws", "role": "primary", "host": "db.example", "database": "app",
            "username": "oplia", "password": PW}
    out = svc.save_database("orders-vault", body, "alice")
    assert out["secrets"][0]["location"] == "secret/data/coc/db_orders_vault_dsn"
    assert PW in root("GET", "secret/data/coc/db_orders_vault_dsn")["data"]["data"]["value"]
    assert svc.delete_database("orders-vault", "alice")["secret_deleted"] is True
    with pytest.raises(AssertionError, match="404"):
        root("GET", "secret/data/coc/db_orders_vault_dsn")
    # the API policy cannot delete other secrets; workers cannot write at all
    with pytest.raises(VaultError) as ei:
        provider.client.request("DELETE", "/v1/secret/metadata/coc/siem_token")
    assert ei.value.status == 403
    w = approle(tmp_path, "oplia-worker-connect", ["oplia-control-plane"])
    with pytest.raises(VaultError) as ei:
        VaultClient(w).write_kv("coc/db_orders_vault_dsn", {"value": "x"})
    assert ei.value.status == 403
    no_secret_anywhere(session_factory, PW)


def test_editing_keeps_fields_the_form_does_not_show(gate, session_factory, monkeypatch):
    store = MemoryStore()
    store.put("orders_dsn", "postgresql://u:p@db:5432/app")
    monkeypatch.setenv("OPLIA_DATABASES", json.dumps([
        {"name": "orders", "engine": "postgres", "cloud": "aws", "role": "primary", "dsn_secret": "orders_dsn"},
        {"name": "orders-dr", "engine": "postgres", "cloud": "azure", "role": "dr", "dr_of": "orders",
         "dsn_secret": "orders_dsn", "pause_connectors": ["sink-orders"]}]))
    _, svc = make(gate, session_factory, store)
    svc.save_database("orders-dr", {"engine": "postgres", "cloud": "azure", "role": "dr", "dr_of": "orders",
                                    "host": "db", "database": "app", "username": "u", "password": "p2"}, "alice")
    dr = {d.name: d for d in DatabaseSettings().databases}["orders-dr"]
    assert dr.pause_connectors == ["sink-orders"]
    # the secret was shared with "orders": the new password goes to the DR copy's own secret, orders is untouched
    assert dr.dsn_secret == "db_orders_dr_dsn" and "p2" in store.get("db_orders_dr_dsn")
    assert store.get("orders_dsn") == "postgresql://u:p@db:5432/app"
