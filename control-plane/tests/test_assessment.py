"""Database discovery and assessment: AWS through moto (real boto3 calls against moto's RDS / DynamoDB),
Azure through the real azure-mgmt-resource model classes, in-database detail against real servers."""

from __future__ import annotations

import csv
import io
import json
import os
from datetime import UTC, datetime
from typing import Any

import boto3
import pytest
from azure.mgmt.resource.resources import models as arm
from moto import mock_aws

from oplia_ctl.assessment.collect import API_VERSIONS, AwsDbCollector, AzureDbCollector, DbAsset
from oplia_ctl.assessment.rules import evaluate, max_severity
from oplia_ctl.assessment.service import AssessmentService
from oplia_ctl.databases.registry import DatabaseRegistry, DatabaseSpec
from oplia_ctl.secrets import StaticSecretProvider

REGION = "eu-west-1"
NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
PG_URL = os.environ.get("OPLIA_TEST_DATABASE_URL", "")
MYSQL_PORT = os.environ.get("OPLIA_TEST_MYSQL_PORT", "")


def rules(findings: list[dict[str, Any]]) -> set[str]:
    return {f["rule"] for f in findings}


# ------------------------------------------------------------------------------------------------ AWS
@pytest.fixture
def aws():
    with mock_aws():
        rds = boto3.client("rds", region_name=REGION)
        rds.create_db_parameter_group(DBParameterGroupName="mysql-mixed", DBParameterGroupFamily="mysql8.0",
                                      Description="binlog mixed")
        rds.modify_db_parameter_group(DBParameterGroupName="mysql-mixed", Parameters=[
            {"ParameterName": "binlog_format", "ParameterValue": "MIXED", "ApplyMethod": "immediate"}])
        rds.create_db_instance(DBInstanceIdentifier="orders-pg", Engine="postgres", EngineVersion="13.4",
                               DBInstanceClass="db.t3.medium", AllocatedStorage=50, MasterUsername="admin",
                               MasterUserPassword="not-a-real-pw-1", MultiAZ=False, PubliclyAccessible=True,
                               StorageEncrypted=False, BackupRetentionPeriod=0, DeletionProtection=False)
        rds.create_db_instance(DBInstanceIdentifier="shop-mysql", Engine="mysql", EngineVersion="8.0.35",
                               DBInstanceClass="db.m5.large", AllocatedStorage=100, MasterUsername="admin",
                               MasterUserPassword="not-a-real-pw-2", MultiAZ=True, PubliclyAccessible=False,
                               StorageEncrypted=True, BackupRetentionPeriod=14, DeletionProtection=True,
                               DBParameterGroupName="mysql-mixed")
        rds.create_db_cluster(DBClusterIdentifier="ledger", Engine="aurora-postgresql", EngineVersion="16.4",
                              MasterUsername="admin", MasterUserPassword="not-a-real-pw-3", StorageEncrypted=True,
                              BackupRetentionPeriod=7, DeletionProtection=True)
        rds.create_db_instance(DBInstanceIdentifier="ledger-1", DBClusterIdentifier="ledger",
                               Engine="aurora-postgresql", DBInstanceClass="db.r6g.large", PubliclyAccessible=False)
        ddb = boto3.client("dynamodb", region_name=REGION)
        for name in ("carts", "events"):
            ddb.create_table(TableName=name, KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
                             AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
                             BillingMode="PAY_PER_REQUEST",
                             StreamSpecification={"StreamEnabled": name == "events",
                                                  **({"StreamViewType": "NEW_AND_OLD_IMAGES"}
                                                     if name == "events" else {})})
        ddb.update_continuous_backups(TableName="events",
                                      PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True})
        yield


def by_name(assets: list[DbAsset]) -> dict[str, DbAsset]:
    return {a.name: a for a in assets}


def test_aws_discovery_reads_rds_aurora_and_dynamodb(aws):
    assets = by_name(list(AwsDbCollector([REGION], clock=lambda: NOW).list_databases()))
    assert set(assets) == {"orders-pg", "shop-mysql", "ledger", "carts", "events"}   # cluster member not listed
    pg = assets["orders-pg"]
    assert (pg.kind, pg.engine, pg.engine_version, pg.size, pg.storage_gb) == (
        "rds:db", "postgres", "13.4", "db.t3.medium", 50)
    assert pg.security["encrypted"] is False and pg.security["public_access"] is True
    assert pg.backup["retention_days"] == 0 and pg.cross_region_copy is False
    assert pg.cdc["rds.logical_replication"] is None   # not set in the default group = default 0
    # moto does not implement DescribeDBMajorEngineVersions: reported as unknown, never guessed
    assert pg.support["status"] == "unknown"
    my = assets["shop-mysql"]
    assert my.cdc == {"parameter_group": "mysql-mixed", "binlog_format": "MIXED"}
    ledger = assets["ledger"]
    assert ledger.kind == "rds:cluster" and ledger.ha["instances"] == 1 and ledger.storage_gb is None
    assert ledger.security["public_access"] is False      # taken from its member instance
    assert assets["events"].backup["pitr"] is True and assets["events"].cdc["stream_enabled"] is True
    assert assets["carts"].backup["pitr"] is False and assets["carts"].cdc["stream_enabled"] is False


def test_aws_rules(aws):
    assets = by_name(list(AwsDbCollector([REGION], clock=lambda: NOW).list_databases()))
    pg = evaluate(assets["orders-pg"].to_dict())
    assert {"backup.disabled", "ha.single_az", "dr.no_cross_region_copy", "security.unencrypted",
            "security.public", "security.no_deletion_protection", "cdc.logical_replication_off",
            "support.unknown"} <= rules(pg)
    assert max_severity(pg) == "high"
    every = {f["rule"]: f for f in pg}
    assert every["security.public"]["evidence"] == "security.public_access"
    assert every["security.unencrypted"]["doc"].startswith("https://docs.aws.amazon.com/AmazonRDS/")
    my = rules(evaluate(assets["shop-mysql"].to_dict()))
    assert "cdc.binlog_not_row" in my and "cdc.binlog_retention_unknown" in my
    assert not {"backup.disabled", "backup.short", "ha.single_az", "security.public"} & my
    assert "ha.single_instance" in rules(evaluate(assets["ledger"].to_dict()))
    carts = rules(evaluate(assets["carts"].to_dict()))
    assert {"backup.pitr_off", "cdc.stream_off", "dr.no_cross_region_copy"} <= carts
    assert "support.unknown" not in carts   # DynamoDB has no engine versions


class LifecycleRds:
    """Delegates to moto's RDS client; answers DescribeDBMajorEngineVersions (not in moto) with the shape
    of the botocore model (DBMajorEngineVersions[].SupportedEngineLifecycles[])."""

    def __init__(self, inner: Any, end: datetime) -> None:
        self._inner, self._end = inner, end

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def describe_db_major_engine_versions(self, Engine: str) -> dict[str, Any]:
        return {"DBMajorEngineVersions": [
            {"Engine": Engine, "MajorEngineVersion": "13", "SupportedEngineLifecycles": [
                {"LifecycleSupportName": "open-source-rds-standard-support",
                 "LifecycleSupportStartDate": datetime(2021, 1, 1, tzinfo=UTC), "LifecycleSupportEndDate": self._end},
                {"LifecycleSupportName": "open-source-rds-extended-support",
                 "LifecycleSupportStartDate": self._end, "LifecycleSupportEndDate": datetime(2029, 1, 1, tzinfo=UTC)}]},
            {"Engine": Engine, "MajorEngineVersion": "16", "SupportedEngineLifecycles": []}]}


@pytest.mark.parametrize(("end", "status", "rule"), [
    (datetime(2026, 2, 28, tzinfo=UTC), "past_standard_support", "support.ended"),
    (datetime(2027, 3, 1, tzinfo=UTC), "ends_within_180_days", "support.ending"),
    (datetime(2028, 3, 1, tzinfo=UTC), "supported", None),
])
def test_support_status_from_engine_lifecycle(aws, end, status, rule):
    def factory(service: str, region: str) -> Any:
        c = boto3.client(service, region_name=region)
        return LifecycleRds(c, end) if service == "rds" else c

    assets = by_name(list(AwsDbCollector([REGION], client_factory=factory, clock=lambda: NOW).list_databases()))
    sup = assets["orders-pg"].support
    assert sup["status"] == status and sup["major_version"] == "13"
    found = {f["rule"] for f in evaluate(assets["orders-pg"].to_dict()) if f["rule"].startswith("support.")}
    assert found == ({rule} if rule else set())
    # 16 has no standard-support entry: unknown, not "supported"
    assert assets["ledger"].support["status"] == "unknown"


def test_cross_region_replica_counts_as_dr_copy():
    a = DbAsset(cloud="aws", scope="1", region=REGION, kind="rds:db", resource_id="arn", name="x",
                engine="postgres", cross_region_copy=True, ha={"multi_az": True},
                backup={"retention_days": 7}, security={"encrypted": True, "public_access": False,
                                                        "deletion_protection": True})
    assert "dr.no_cross_region_copy" not in rules(evaluate(a.to_dict()))


# ---------------------------------------------------------------------------------------------- Azure
SUB = "11111111-2222-3333-4444-555555555555"
RG = f"/subscriptions/{SUB}/resourceGroups/rg/providers"


def res(rid: str, rtype: str, name: str, location: str = "westeurope") -> arm.GenericResourceExpanded:
    return arm.GenericResourceExpanded({"id": rid, "type": rtype, "name": name, "location": location})


AZURE_BODIES: dict[str, dict[str, Any]] = {
    f"{RG}/Microsoft.DBforPostgreSQL/flexibleServers/pg1": {"location": "westeurope", "sku": {"name": "Standard_D2s_v3",
        "tier": "GeneralPurpose"}, "properties": {
        "version": "14", "fullyQualifiedDomainName": "pg1.postgres.database.azure.com", "state": "Ready",
        "storage": {"storageSizeGB": 128}, "backup": {"backupRetentionDays": 3, "geoRedundantBackup": "Disabled"},
        "highAvailability": {"mode": "Disabled"}, "network": {"publicNetworkAccess": "Enabled"},
        "replicationRole": "Primary", "dataEncryption": {"type": "SystemManaged"}}},
    f"{RG}/Microsoft.DBforPostgreSQL/flexibleServers/pg1/configurations/wal_level": {
        "properties": {"value": "replica"}},
    f"{RG}/Microsoft.DBforMySQL/flexibleServers/my1": {"location": "westeurope", "properties": {
        "version": "8.0.21", "storage": {"storageSizeGB": 64},
        "backup": {"backupRetentionDays": 14, "geoRedundantBackup": "Enabled"},
        "highAvailability": {"mode": "ZoneRedundant"}, "network": {"publicNetworkAccess": "Disabled"},
        "replicationRole": "None", "dataEncryption": {"type": "AzureKeyVault"}}},
    f"{RG}/Microsoft.Sql/servers/sql1": {"location": "westeurope", "properties": {
        "version": "12.0", "minimalTlsVersion": "1.0", "publicNetworkAccess": "Enabled",
        "fullyQualifiedDomainName": "sql1.database.windows.net"}},
    f"{RG}/Microsoft.Sql/servers/sql1/databases/app": {"location": "westeurope",
        "sku": {"name": "GP_Gen5_2", "tier": "GeneralPurpose"}, "properties": {
        "zoneRedundant": False, "currentBackupStorageRedundancy": "Geo", "currentServiceObjectiveName": "GP_Gen5_2",
        "maxSizeBytes": 34359738368, "status": "Online"}},
    f"{RG}/Microsoft.Sql/managedInstances/mi1": {"location": "westeurope", "properties": {
        "vCores": 8, "storageSizeInGB": 1024, "zoneRedundant": True, "currentBackupStorageRedundancy": "Local",
        "publicDataEndpointEnabled": False, "minimalTlsVersion": "1.2",
        "fullyQualifiedDomainName": "mi1.abc.database.windows.net", "state": "Ready"}},
    f"{RG}/Microsoft.DocumentDB/databaseAccounts/cos1": {"location": "westeurope", "properties": {
        "locations": [{"locationName": "West Europe", "failoverPriority": 0, "isZoneRedundant": False}],
        "enableMultipleWriteLocations": False, "enableAutomaticFailover": False,
        "backupPolicy": {"type": "Periodic", "periodicModeProperties": {
            "backupIntervalInMinutes": 240, "backupRetentionIntervalInHours": 8, "backupStorageRedundancy": "Geo"}},
        "publicNetworkAccess": "Enabled", "minimalTlsVersion": "Tls12", "capabilities": [{"name": "EnableMongo"}]}},
    f"{RG}/Microsoft.Cache/redis/cache1": {"location": "westeurope", "properties": {
        "redisVersion": "6.0", "sku": {"name": "Basic", "family": "C", "capacity": 1}, "enableNonSslPort": True,
        "minimumTlsVersion": "1.2", "publicNetworkAccess": "Enabled", "hostName": "cache1.redis.cache.windows.net"}},
}


class FakeResources:
    def __init__(self) -> None:
        self.versions: dict[str, str] = {}

    def list(self) -> list[arm.GenericResourceExpanded]:
        return [
            res(f"{RG}/Microsoft.DBforPostgreSQL/flexibleServers/pg1", "Microsoft.DBforPostgreSQL/flexibleServers",
                "pg1"),
            res(f"{RG}/Microsoft.DBforMySQL/flexibleServers/my1", "Microsoft.DBforMySQL/flexibleServers", "my1"),
            res(f"{RG}/Microsoft.Sql/servers/sql1", "Microsoft.Sql/servers", "sql1"),
            res(f"{RG}/Microsoft.Sql/servers/sql1/databases/app", "Microsoft.Sql/servers/databases", "sql1/app"),
            res(f"{RG}/Microsoft.Sql/servers/sql1/databases/master", "Microsoft.Sql/servers/databases", "sql1/master"),
            res(f"{RG}/Microsoft.Sql/managedInstances/mi1", "Microsoft.Sql/managedInstances", "mi1"),
            res(f"{RG}/Microsoft.DocumentDB/databaseAccounts/cos1", "Microsoft.DocumentDB/databaseAccounts", "cos1"),
            res(f"{RG}/Microsoft.Cache/redis/cache1", "Microsoft.Cache/redis", "cache1"),
            res(f"{RG}/Microsoft.Compute/virtualMachines/vm1", "Microsoft.Compute/virtualMachines", "vm1"),
        ]

    def get_by_id(self, resource_id: str, *, api_version: str) -> arm.GenericResource:
        self.versions[resource_id] = api_version
        return arm.GenericResource(AZURE_BODIES[resource_id])


class FakeArm:
    def __init__(self) -> None:
        self.resources = FakeResources()


def test_azure_discovery_and_rules():
    fake = FakeArm()
    assets = by_name(list(AzureDbCollector([SUB], client_factory=lambda s: fake).list_databases()))
    assert set(assets) == {"pg1", "my1", "sql1/app", "mi1", "cos1", "cache1"}   # master, servers, VMs skipped
    # every read used the stable API version for its type
    assert fake.resources.versions[f"{RG}/Microsoft.DBforPostgreSQL/flexibleServers/pg1"] == "2022-12-01"
    assert fake.resources.versions[f"{RG}/Microsoft.Sql/servers/sql1"] == API_VERSIONS["microsoft.sql/servers"]
    pg = assets["pg1"]
    assert (pg.engine, pg.engine_version, pg.storage_gb, pg.endpoint) == (
        "postgresql", "14", 128, "pg1.postgres.database.azure.com")
    assert pg.cdc == {"wal_level": "replica"} and pg.cross_region_copy is None
    assert {"backup.short", "ha.disabled", "security.public", "cdc.wal_level", "dr.cross_region_unknown"} <= rules(
        evaluate(pg.to_dict()))
    my = assets["my1"]
    assert my.cross_region_copy is True and my.security["cmk"] is True
    assert not {"backup.short", "ha.disabled", "security.public", "dr.cross_region_unknown"} & rules(
        evaluate(my.to_dict()))
    app = assets["sql1/app"]
    assert app.security["tls_min"] == "1.0" and app.cross_region_copy is True and app.storage_gb == 32.0
    assert {"security.old_tls", "security.public", "ha.not_zone_redundant"} <= rules(evaluate(app.to_dict()))
    assert assets["mi1"].cross_region_copy is None
    cos = assets["cos1"]
    assert cos.engine == "cosmosdb-mongo" and cos.backup["retention_days"] == 0.33
    assert {"ha.single_region", "dr.no_cross_region_copy"} <= rules(evaluate(cos.to_dict()))
    cache = assets["cache1"]
    assert cache.ha["sku"] == "Basic" and cache.size == "Basic C 1"
    found = {f["rule"]: f["severity"] for f in evaluate(cache.to_dict())}
    assert found["security.non_tls_port"] == "high" and found["ha.basic_tier"] == "medium"


# -------------------------------------------------------------------------------------------- service
class ListCollector:
    def __init__(self, name: str, assets: list[DbAsset] | Exception) -> None:
        self.name, self._assets = name, assets

    def list_databases(self) -> list[DbAsset]:
        if isinstance(self._assets, Exception):
            raise self._assets
        return self._assets


def test_service_stores_filters_exports_and_survives_a_failing_cloud(session_factory):
    fake = FakeArm()
    azure = list(AzureDbCollector([SUB], client_factory=lambda s: fake).list_databases())
    svc = AssessmentService(session_factory, [ListCollector("azure", azure),
                                              ListCollector("aws", RuntimeError("ExpiredToken"))])
    report = svc.run(triggered_by="bob")
    assert report["databases_found"] == 6 and report["source_errors"][0]["source"] == "aws"
    assert report["findings_high"] >= 1
    runs = svc.list_runs()
    assert runs[0]["id"] == report["id"] and runs[0]["triggered_by"] == "bob"
    every = svc.list_assets()
    assert len(every) == 6 and every[0]["max_severity"] == "high"   # worst first
    assert {a["name"] for a in svc.list_assets(severity="high")} == {
        a["name"] for a in every if a["max_severity"] == "high"} == {"cos1", "cache1"}
    assert all(a["max_severity"] in ("high", "medium") for a in svc.list_assets(severity="medium"))
    assert svc.list_assets(cloud="aws") == []
    detail = svc.get_asset(every[0]["id"])
    assert detail is not None and detail["findings"] and "asset" in detail
    rows = list(csv.reader(io.StringIO(svc.export_csv())))
    assert rows[0][0] == "cloud" and len(rows) == 7
    with pytest.raises(ValueError):
        svc.list_assets(severity="critical")


def test_csv_cells_cannot_become_formulas(session_factory):
    a = DbAsset(cloud="aws", scope="1", region=REGION, kind="dynamodb:table", resource_id="arn",
                name="=HYPERLINK(\"http://x\")", engine="dynamodb", backup={"pitr": True},
                cdc={"stream_enabled": True}, security={"encrypted": True, "deletion_protection": True},
                cross_region_copy=True, support={"status": "not_applicable"})
    svc = AssessmentService(session_factory, [ListCollector("aws", [a])])
    svc.run(triggered_by="bob")
    row = list(csv.reader(io.StringIO(svc.export_csv())))[1]
    assert row[4].startswith("'=")


def test_unregistered_database_is_never_connected(session_factory):
    calls: list[str] = []

    def connector(dsn: str) -> Any:
        calls.append(dsn)
        raise AssertionError("must not connect")

    svc = AssessmentService(session_factory, [ListCollector("azure", [
        DbAsset(cloud="azure", scope=SUB, region="westeurope", kind="microsoft.dbforpostgresql/flexibleservers",
                resource_id="x", name="pg1", engine="postgresql", endpoint="pg1.postgres.database.azure.com")])])
    svc.run(triggered_by="bob")
    assert calls == []
    assert svc.get_asset(svc.list_assets()[0]["id"])["asset"]["in_database"] is None


def test_registered_database_errors_are_scrubbed(session_factory):
    dsn = "postgresql://app:Sup3r-S3cret@pg1.postgres.database.azure.com:5432/app"

    def boom(d: str) -> Any:
        raise RuntimeError(f"could not connect to {d}")

    reg = DatabaseRegistry([DatabaseSpec(name="pg1", engine="postgres", cloud="azure", role="primary",
                                         dsn_secret="pg1_dsn", database="app")],
                           StaticSecretProvider({"pg1_dsn": dsn}), session_factory, connectors={"postgres": boom})
    asset = DbAsset(cloud="azure", scope=SUB, region="westeurope", kind="microsoft.dbforpostgresql/flexibleservers",
                    resource_id="x", name="pg1", engine="postgresql", endpoint="PG1.postgres.database.azure.com")
    svc = AssessmentService(session_factory, [ListCollector("azure", [asset])], registry=reg)
    svc.run(triggered_by="bob")
    stored = svc.get_asset(svc.list_assets()[0]["id"])
    indb = stored["asset"]["in_database"]          # matched to the discovered server by host
    assert indb["collected"] is False and indb["registered_name"] == "pg1"
    assert "Sup3r-S3cret" not in json.dumps(stored)


@pytest.mark.skipif(not PG_URL, reason="needs PostgreSQL (OPLIA_TEST_DATABASE_URL)")
def test_in_database_detail_postgres(session_factory):
    import psycopg

    dsn = PG_URL.replace("postgresql+psycopg://", "postgresql://")
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute("CREATE SCHEMA IF NOT EXISTS assess_demo")
        c.execute("CREATE TABLE IF NOT EXISTS assess_demo.items (id int PRIMARY KEY, v text)")
        c.execute("CREATE OR REPLACE FUNCTION assess_demo.f() RETURNS int LANGUAGE sql AS 'SELECT 1'")
    try:
        reg = DatabaseRegistry([DatabaseSpec(name="local-pg", engine="postgres", cloud="aws", role="primary",
                                             dsn_secret="dsn")], StaticSecretProvider({"dsn": dsn}), session_factory)
        svc = AssessmentService(session_factory, [], registry=reg)
        svc.run(triggered_by="bob")
        a = svc.get_asset(svc.list_assets()[0]["id"])
        indb = a["asset"]["in_database"]
        assert a["kind"] == "registered" and indb["collected"] is True, indb
        assert indb["schemas"] >= 2 and indb["tables"] >= 1 and indb["routines"] >= 1 and indb["size_bytes"] > 0
        assert "discovery.unmatched" in {f["rule"] for f in a["findings"]}
    finally:
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute("DROP SCHEMA assess_demo CASCADE")


@pytest.mark.skipif(not MYSQL_PORT, reason="needs MySQL (scripts/test-mysql.sh)")
def test_in_database_detail_mysql(session_factory):
    import pymysql

    pw = os.environ["OPLIA_TEST_MYSQL_PW"]
    conn = pymysql.connect(host="127.0.0.1", port=int(MYSQL_PORT), user="app", password=pw, database="app",
                           autocommit=True)
    with conn.cursor() as cur:
        cur.execute("CREATE TABLE IF NOT EXISTS assess_items (id INT PRIMARY KEY, v VARCHAR(20))")
    try:
        reg = DatabaseRegistry([DatabaseSpec(name="local-my", engine="mysql", cloud="azure", role="primary",
                                             dsn_secret="dsn", database="app")],
                               StaticSecretProvider({"dsn": f"mysql://app:{pw}@127.0.0.1:{MYSQL_PORT}/app"}),
                               session_factory)
        svc = AssessmentService(session_factory, [], registry=reg)
        svc.run(triggered_by="bob")
        indb = svc.get_asset(svc.list_assets()[0]["id"])["asset"]["in_database"]
        assert indb["collected"] is True, indb
        assert indb["schemas"] == 1 and indb["tables"] >= 1
        assert any(t["table"] == "app.assess_items" for t in indb["largest_tables"])
    finally:
        with conn.cursor() as cur:
            cur.execute("DROP TABLE assess_items")
        conn.close()


# ------------------------------------------------------------------------------------------------ API
def _client(gate, svc):
    from fastapi.testclient import TestClient

    from oplia_ctl.api import create_app
    from oplia_ctl.auth import OIDCVerifier
    from tests.test_api import AUD, ISS, KEY, SECRETS

    return TestClient(create_app(
        gate=gate, secrets=SECRETS,
        verifier=OIDCVerifier(issuer=ISS, audience=AUD, jwks_url="", key_resolver=lambda _t: KEY.public_key()),
        executors={}, webhook_secret_name="webhook_hmac_secret", webhook_max_skew_seconds=300,
        allowed_blueprints=["control-tower-standard"], approver_role="oplia-approver",
        operator_role="oplia-operator", assessment=svc))


def test_api_run_list_detail_csv_and_audit(gate, session_factory):
    from tests.test_api import bearer

    fake = FakeArm()
    svc = AssessmentService(session_factory, [AzureDbCollector([SUB], client_factory=lambda s: fake)])
    client = _client(gate, svc)
    op, nobody = bearer("bob", "oplia-operator"), bearer("dave")
    assert client.post("/assessment/runs").status_code == 401
    assert client.post("/assessment/runs", headers=nobody).status_code == 403
    assert client.get("/me", headers=op).json()["features"]["assessment"] is True
    r = client.post("/assessment/runs", headers=op)
    assert r.status_code == 201 and r.json()["databases_found"] == 6
    runs = client.get("/assessment/runs", headers=op).json()
    assert runs["sources"] == ["azure"] and runs["runs"][0]["triggered_by"] == "bob"
    rows = client.get("/assessment/assets", params={"severity": "high"}, headers=op).json()
    assert {a["name"] for a in rows} == {"cos1", "cache1"}
    assert client.get("/assessment/assets", params={"severity": "critical"}, headers=op).status_code == 422
    assert client.get("/assessment/assets", params={"cloud": "gcp"}, headers=op).status_code == 422
    one = client.get(f"/assessment/assets/{rows[0]['id']}", headers=op).json()
    assert one["findings"] and all({"rule", "severity", "evidence", "doc"} <= set(f) for f in one["findings"])
    assert client.get("/assessment/assets/nope", headers=op).status_code == 404
    csv_r = client.get("/assessment/export.csv", headers=op)
    assert csv_r.status_code == 200 and csv_r.headers["content-type"].startswith("text/csv")
    assert csv_r.text.splitlines()[0].startswith("cloud,scope,region")
    events = client.get("/audit/events", headers=bearer("alice", "oplia-approver")).json()
    run_event = next(e for e in events if e["event"] == "db_assessment_run")
    assert run_event["actor"] == "bob" and run_event["detail"]["databases_found"] == 6


def test_api_not_configured_is_503(gate, session_factory):
    from tests.test_api import bearer

    client = _client(gate, AssessmentService(session_factory, []))
    op = bearer("bob", "oplia-operator")
    assert client.get("/assessment/assets", headers=op).status_code == 503
    assert client.post("/assessment/runs", headers=op).status_code == 503
    assert client.get("/me", headers=op).json()["features"]["assessment"] is False
