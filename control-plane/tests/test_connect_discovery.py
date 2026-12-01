"""Connect → "Discovered in your clouds": AWS through moto, Azure through the real ARM model classes."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from oplia_ctl.api import create_app
from oplia_ctl.assessment.collect import AwsDbCollector, AzureDbCollector
from oplia_ctl.assessment.service import AssessmentService
from oplia_ctl.auth import OIDCVerifier
from oplia_ctl.connect import ConnectService, discovered_row
from oplia_ctl.integration_settings import IntegrationSettingsService
from oplia_ctl.secrets import StaticSecretProvider
from tests.test_api import AUD, ISS, KEY, SECRETS, bearer
from tests.test_assessment import REGION, SUB, FakeArm, aws  # noqa: F401 - aws is a fixture
from tests.test_integration_settings import _clean_env  # noqa: F401 - autouse fixture

ALICE, BOB = bearer("alice", "oplia-approver"), bearer("bob", "oplia-operator")


def client(gate, session_factory, monkeypatch, *, regions=None, subs=None, secrets=None, collectors=None):
    if regions:
        monkeypatch.setenv("OPLIA_FINOPS_AWS_REGIONS", f'["{regions}"]')
    if subs:
        monkeypatch.setenv("OPLIA_FINOPS_AZURE_SUBSCRIPTIONS", f'["{subs}"]')
    secrets = secrets or StaticSecretProvider({})
    settings = IntegrationSettingsService(session_factory, environment="dev", secrets=secrets, clock=gate.clock)
    assessment = AssessmentService(session_factory, collectors or [])
    svc = ConnectService(settings, secrets, lambda a, e, d: gate.record_event(actor=a, event=e, detail=d),
                         discover=assessment.discover)
    return TestClient(create_app(
        gate=gate, secrets=SECRETS,
        verifier=OIDCVerifier(issuer=ISS, audience=AUD, jwks_url="", key_resolver=lambda _t: KEY.public_key()),
        executors={}, webhook_secret_name="webhook_hmac_secret", webhook_max_skew_seconds=300,
        allowed_blueprints=["control-tower-standard"], approver_role="oplia-approver",
        operator_role="oplia-operator", integration_settings=settings, connect=svc))


def test_no_cloud_connected_says_how(gate, session_factory, monkeypatch):
    body = client(gate, session_factory, monkeypatch).get("/connect/discovered", headers=BOB).json()
    assert body["connected"] is False and body["rows"] == []
    assert "aws configure" in body["how"] and "az login" in body["how"]


def test_aws_rds_and_aurora_are_listed_with_endpoint_port_and_prefill(gate, session_factory, monkeypatch, aws):  # noqa: F811
    c = client(gate, session_factory, monkeypatch, regions=REGION, collectors=[AwsDbCollector([REGION])])
    body = c.get("/connect/discovered", headers=BOB).json()
    assert body["connected"] is True and body["errors"] == []
    rows = {r["name"]: r for r in body["rows"]}
    pg = rows["orders-pg"]
    assert pg["connectable"] and pg["cloud_engine"] == "postgres" and pg["host"] and pg["port"] == 5432
    assert pg["port_source"] == "api"
    assert pg["prefill"] == pg["prefill"] | {"engine": "postgres", "cloud": "aws", "host": pg["host"], "port": 5432,
                                             "tls": "require", "name": "orders-pg"}
    assert rows["shop-mysql"]["prefill"]["engine"] == "mysql" and rows["shop-mysql"]["port"] == 3306
    assert rows["ledger"]["prefill"]["engine"] == "postgres"          # aurora-postgresql cluster endpoint
    for t in ("carts", "events"):                                       # DynamoDB: listed, not connectable
        assert rows[t]["connectable"] is False and "DynamoDB" in rows[t]["reason"] and "prefill" not in rows[t]
    # connectable rows first
    assert [r["connectable"] for r in body["rows"]] == sorted((r["connectable"] for r in body["rows"]), reverse=True)
    (ev,) = [e for e in gate.list_audit(limit=10) if e["event"] == "connect_discovery"]
    assert ev["actor"] == "bob" and ev["detail"]["found"] == len(rows)


def test_azure_databases_are_listed_with_default_ports_and_unsupported_ones_explained(gate, session_factory,
                                                                                    monkeypatch):
    fake = FakeArm()
    c = client(gate, session_factory, monkeypatch, subs=SUB,
               collectors=[AzureDbCollector([SUB], client_factory=lambda s: fake)])
    rows = {r["name"]: r for r in c.get("/connect/discovered", headers=ALICE).json()["rows"]}
    assert rows["pg1"]["prefill"] == rows["pg1"]["prefill"] | {
        "engine": "postgres", "host": "pg1.postgres.database.azure.com", "port": 5432, "cloud": "azure"}
    assert rows["pg1"]["port_source"] == "default"
    app = rows["sql1/app"]
    assert app["prefill"]["engine"] == "sqlserver" and app["host"] == "sql1.database.windows.net"
    assert rows["sql1/app"]["prefill"]["name"] == "sql1-app"
    assert rows["mi1"]["prefill"]["port"] == 1433
    # my1 has no FQDN in the fake body: listed, explained, not connectable
    assert rows["my1"]["connectable"] is False and "no endpoint" in rows["my1"]["reason"]
    assert rows["cos1"]["connectable"] is False and "Cosmos DB" in rows["cos1"]["reason"]
    assert rows["cache1"]["connectable"] is False and "Redis" in rows["cache1"]["reason"]


def test_already_registered_rows_are_marked(gate, session_factory, monkeypatch):
    secrets = StaticSecretProvider({"db_pg1_dsn": "postgresql://u:p@pg1.postgres.database.azure.com:5432/app"})
    monkeypatch.setenv("OPLIA_DATABASES", '[{"name":"pg1","engine":"postgres","cloud":"azure","role":"primary",'
                                          '"dsn_secret":"db_pg1_dsn","database":"app"}]')
    fake = FakeArm()
    c = client(gate, session_factory, monkeypatch, subs=SUB, secrets=secrets,
               collectors=[AzureDbCollector([SUB], client_factory=lambda s: fake)])
    rows = {r["name"]: r for r in c.get("/connect/discovered", headers=ALICE).json()["rows"]}
    assert rows["pg1"]["registered_as"] == "pg1" and rows["mi1"]["registered_as"] is None


def test_a_failing_cloud_is_reported_not_fatal(gate, session_factory, monkeypatch):
    class Broken:
        name = "aws"

        def list_databases(self):
            raise PermissionError("rds:DescribeDBInstances denied")

    c = client(gate, session_factory, monkeypatch, regions=REGION, collectors=[Broken()])
    body = c.get("/connect/discovered", headers=ALICE).json()
    assert body["connected"] is True and body["rows"] == []
    assert body["errors"][0]["source"] == "aws" and "denied" in body["errors"][0]["error"]


@pytest.mark.parametrize(("engine", "expected"), [
    ("aurora-mysql", "mysql"), ("oracle-se2", "oracle"), ("sqlserver-se", "sqlserver"), ("mariadb", None)])
def test_engine_mapping(engine, expected):
    row = discovered_row({"cloud": "aws", "engine": engine, "endpoint": "h.example", "port": 1, "name": "x",
                          "region": REGION}, {})
    assert (row.get("prefill") or {}).get("engine") == expected
