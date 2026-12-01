"""Read-only discovery of databases in AWS and Azure, with the facts the assessment rules need.

Every value comes from an official read-only API; a value that API does not return is ``None`` (shown
as "unknown"), never guessed.

AWS (boto3; field names checked against the botocore service models):
  RDS DescribeDBInstances / DescribeDBClusters / DescribeGlobalClusters / DescribeDBParameters /
  DescribeDBClusterParameters / DescribeDBMajorEngineVersions; DynamoDB ListTables / DescribeTable /
  DescribeContinuousBackups.
Azure (azure-mgmt-resource generic ``resources.list`` + ``resources.get_by_id``, so every resource type
is read through its documented ARM REST shape; ``API_VERSIONS`` lists the stable version used per type).
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

log = logging.getLogger("oplia.assessment")

# Stable ARM API versions per resource type (each listed as non-preview in the type's ARM reference)
API_VERSIONS: dict[str, str] = {
    "microsoft.sql/servers": "2023-08-01",
    "microsoft.sql/servers/databases": "2023-08-01",
    "microsoft.sql/managedinstances": "2023-08-01",
    "microsoft.dbforpostgresql/flexibleservers": "2022-12-01",
    "microsoft.dbformysql/flexibleservers": "2023-12-30",
    "microsoft.documentdb/databaseaccounts": "2023-09-15",
    "microsoft.cache/redis": "2024-11-01",
}
AZURE_DB_TYPES = tuple(t for t in API_VERSIONS if t != "microsoft.sql/servers")

SUPPORT_WARN_DAYS = 180


@dataclass
class DbAsset:
    cloud: str
    scope: str
    region: str
    kind: str
    resource_id: str
    name: str
    engine: str
    engine_version: str | None = None
    size: str | None = None
    storage_gb: float | None = None
    endpoint: str | None = None
    port: int | None = None
    # port_source: "api" when the cloud API returned it, "default" when it is the service's documented default
    port_source: str | None = None
    # high availability
    ha: dict[str, Any] = field(default_factory=dict)
    # DR: copies outside the region (True / False / None = unknown) and what was found
    cross_region_copy: bool | None = None
    dr_detail: dict[str, Any] = field(default_factory=dict)
    backup: dict[str, Any] = field(default_factory=dict)
    security: dict[str, Any] = field(default_factory=dict)
    cdc: dict[str, Any] = field(default_factory=dict)
    support: dict[str, Any] = field(default_factory=lambda: {"status": "unknown"})
    notes: list[str] = field(default_factory=list)
    in_database: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ------------------------------------------------------------------------------------------------ AWS
def _boto_client(service: str, region: str) -> Any:
    import boto3

    return boto3.client(service, region_name=region)


def _arn_region(identifier: str) -> str | None:
    # arn:aws:rds:<region>:<account>:db:<name> - a bare identifier means the same region
    parts = identifier.split(":")
    return parts[3] if identifier.startswith("arn:") and len(parts) > 3 else None


def _major_matches(version: str, majors: list[str]) -> str | None:
    best = None
    for mv in majors:
        if (version == mv or version.startswith(mv + ".")) and (best is None or len(mv) > len(best)):
            best = mv
    return best


class AwsDbCollector:
    name = "aws"

    def __init__(self, regions: list[str], client_factory: Callable[[str, str], Any] = _boto_client,
                 clock: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
        if not regions:
            raise ValueError("at least one AWS region is required")
        self._regions = regions
        self._client = client_factory
        self._clock = clock
        self._lifecycle: dict[tuple[str, str], list[dict[str, Any]] | None] = {}
        self._params: dict[tuple[str, str, str], dict[str, str | None]] = {}

    # --- helpers
    def _parameters(self, region: str, group: str, cluster: bool, names: set[str]) -> dict[str, str | None]:
        key = (region, group, "cluster" if cluster else "instance")
        if key not in self._params:
            rds = self._client("rds", region)
            op = "describe_db_cluster_parameters" if cluster else "describe_db_parameters"
            arg = "DBClusterParameterGroupName" if cluster else "DBParameterGroupName"
            found: dict[str, str | None] = {}
            for page in rds.get_paginator(op).paginate(**{arg: group}):
                for p in page.get("Parameters", []):
                    if p.get("ParameterName") in names:
                        found[p["ParameterName"]] = p.get("ParameterValue")
            self._params[key] = found
        return self._params[key]

    def _support(self, region: str, engine: str, version: str) -> dict[str, Any]:
        key = (region, engine)
        if key not in self._lifecycle:
            try:
                out = self._client("rds", region).describe_db_major_engine_versions(Engine=engine)
                self._lifecycle[key] = out.get("DBMajorEngineVersions", [])
            except Exception as exc:  # not offered for every engine/partition, or not permitted
                log.info("DescribeDBMajorEngineVersions %s: %s", engine, type(exc).__name__)
                self._lifecycle[key] = None
        majors = self._lifecycle[key]
        if not majors:
            return {"status": "unknown", "source": "DescribeDBMajorEngineVersions returned no dates"}
        mv = _major_matches(version, [m["MajorEngineVersion"] for m in majors])
        if mv is None:
            return {"status": "unknown", "source": f"no lifecycle entry for {engine} {version}"}
        entry = next(m for m in majors if m["MajorEngineVersion"] == mv)
        std = next((c for c in entry.get("SupportedEngineLifecycles", [])
                    if c.get("LifecycleSupportName") == "open-source-rds-standard-support"), None)
        if std is None or not std.get("LifecycleSupportEndDate"):
            return {"status": "unknown", "major_version": mv, "source": "no standard-support end date"}
        end = std["LifecycleSupportEndDate"]
        end = end if isinstance(end, datetime) else datetime.fromisoformat(str(end))
        end = end.replace(tzinfo=UTC) if end.tzinfo is None else end
        now = self._clock()
        status = ("past_standard_support" if end <= now else
                  "ends_within_180_days" if end <= now + timedelta(days=SUPPORT_WARN_DAYS) else "supported")
        return {"status": status, "major_version": mv, "standard_support_end": end.date().isoformat(),
                "source": "DescribeDBMajorEngineVersions"}

    def _cdc(self, region: str, engine: str, group: str | None, cluster: bool) -> dict[str, Any]:
        if not group:
            return {}
        if "postgres" in engine:
            names = {"rds.logical_replication"}
        elif "mysql" in engine or engine == "mariadb":
            names = {"binlog_format"}
        else:
            return {}
        try:
            vals = self._parameters(region, group, cluster, names)
        except Exception as exc:
            return {"parameter_group": group, "error": f"{type(exc).__name__}"}
        out: dict[str, Any] = {"parameter_group": group}
        for n in sorted(names):
            out[n] = vals.get(n)   # None = engine default / not returned
        return out

    # --- listing
    def list_databases(self) -> Iterator[DbAsset]:
        acct = str(self._client("sts", self._regions[0]).get_caller_identity()["Account"])
        global_members: dict[str, tuple[str, int]] = {}
        try:
            for page in self._client("rds", self._regions[0]).get_paginator(
                    "describe_global_clusters").paginate():
                for g in page.get("GlobalClusters", []):
                    members = g.get("GlobalClusterMembers", [])
                    for m in members:
                        global_members[m["DBClusterArn"]] = (g["GlobalClusterIdentifier"], len(members))
        except Exception as exc:
            log.info("DescribeGlobalClusters: %s", type(exc).__name__)
        for region in self._regions:
            yield from self._rds(region, acct, global_members)
            yield from self._dynamodb(region, acct)

    def _rds(self, region: str, acct: str, global_members: dict[str, tuple[str, int]]) -> Iterator[DbAsset]:
        rds = self._client("rds", region)
        members_public: dict[str, bool] = {}
        instances: list[dict[str, Any]] = []
        for page in rds.get_paginator("describe_db_instances").paginate():
            for d in page["DBInstances"]:
                if d.get("DBClusterIdentifier"):
                    cid = d["DBClusterIdentifier"]
                    members_public[cid] = members_public.get(cid, False) or bool(d.get("PubliclyAccessible"))
                else:
                    instances.append(d)
        for page in rds.get_paginator("describe_db_clusters").paginate():
            for c in page["DBClusters"]:
                cid = c["DBClusterIdentifier"]
                replicas = list(c.get("ReadReplicaIdentifiers", []))
                remote = [r for r in replicas if (_arn_region(r) or region) != region]
                glob = global_members.get(c["DBClusterArn"])
                members = c.get("DBClusterMembers", [])
                public = c.get("PubliclyAccessible")
                if public is None:
                    public = members_public.get(cid)
                backup_days = c.get("BackupRetentionPeriod")
                yield DbAsset(
                    cloud="aws", scope=acct, region=region, kind="rds:cluster", resource_id=c["DBClusterArn"],
                    name=cid, engine=c["Engine"], engine_version=c.get("EngineVersion"),
                    storage_gb=None if c["Engine"].startswith("aurora") else c.get("AllocatedStorage"),
                    endpoint=c.get("Endpoint"), port=c.get("Port"), port_source="api" if c.get("Port") else None,
                    ha={"instances": len(members), "multi_az": c.get("MultiAZ")},
                    cross_region_copy=bool(remote or (glob and glob[1] > 1)),
                    dr_detail={"cross_region_replicas": remote, "global_cluster": glob[0] if glob else None,
                               "global_members": glob[1] if glob else 0,
                               "replication_source": c.get("ReplicationSourceIdentifier")},
                    backup={"retention_days": backup_days, "pitr": bool(backup_days)},
                    security={"encrypted": c.get("StorageEncrypted"), "kms_key": c.get("KmsKeyId"),
                              "public_access": public, "deletion_protection": c.get("DeletionProtection")},
                    cdc=self._cdc(region, c["Engine"], c.get("DBClusterParameterGroup"), cluster=True),
                    support=self._support(region, c["Engine"], c.get("EngineVersion") or ""),
                )
        for d in instances:
            replicas = list(d.get("ReadReplicaDBInstanceIdentifiers", []))
            remote = [r for r in replicas if (_arn_region(r) or region) != region]
            backup_repl = [b.get("DBInstanceAutomatedBackupsArn") for b in
                           d.get("DBInstanceAutomatedBackupsReplications", [])]
            groups = d.get("DBParameterGroups") or [{}]
            source = d.get("ReadReplicaSourceDBInstanceIdentifier")
            source_remote = bool(source and (_arn_region(source) or region) != region)
            backup_days = d.get("BackupRetentionPeriod")
            yield DbAsset(
                cloud="aws", scope=acct, region=region, kind="rds:db", resource_id=d["DBInstanceArn"],
                name=d["DBInstanceIdentifier"], engine=d["Engine"], engine_version=d.get("EngineVersion"),
                size=d.get("DBInstanceClass"), storage_gb=d.get("AllocatedStorage"),
                endpoint=(d.get("Endpoint") or {}).get("Address"), port=(d.get("Endpoint") or {}).get("Port"),
                port_source="api" if (d.get("Endpoint") or {}).get("Port") else None,
                ha={"multi_az": d.get("MultiAZ"),
                    "read_replica_of": d.get("ReadReplicaSourceDBInstanceIdentifier")},
                cross_region_copy=bool(remote or backup_repl or source_remote),
                dr_detail={"cross_region_replicas": remote, "replica_of_other_region": source_remote,
                           "in_region_replicas":
                           [r for r in replicas if r not in remote], "backup_replications": backup_repl},
                backup={"retention_days": backup_days, "pitr": bool(backup_days),
                        "cross_region": bool(backup_repl)},
                security={"encrypted": d.get("StorageEncrypted"), "kms_key": d.get("KmsKeyId"),
                          "public_access": d.get("PubliclyAccessible"),
                          "deletion_protection": d.get("DeletionProtection")},
                cdc=self._cdc(region, d["Engine"], groups[0].get("DBParameterGroupName"), cluster=False),
                support=self._support(region, d["Engine"], d.get("EngineVersion") or ""),
            )

    def _dynamodb(self, region: str, acct: str) -> Iterator[DbAsset]:
        ddb = self._client("dynamodb", region)
        for page in ddb.get_paginator("list_tables").paginate():
            for name in page["TableNames"]:
                t = ddb.describe_table(TableName=name)["Table"]
                cb = ddb.describe_continuous_backups(TableName=name)["ContinuousBackupsDescription"]
                pitr = (cb.get("PointInTimeRecoveryDescription") or {}).get("PointInTimeRecoveryStatus")
                replicas = [r.get("RegionName") for r in t.get("Replicas", []) if r.get("RegionName") != region]
                stream = t.get("StreamSpecification") or {}
                sse = t.get("SSEDescription") or {}
                yield DbAsset(
                    cloud="aws", scope=acct, region=region, kind="dynamodb:table", resource_id=t["TableArn"],
                    name=name, engine="dynamodb",
                    size=(t.get("BillingModeSummary") or {}).get("BillingMode", "PROVISIONED"),
                    storage_gb=round(t.get("TableSizeBytes", 0) / 1024**3, 3),
                    ha={"multi_az": True},   # DynamoDB stores data across AZs in a region (service design)
                    cross_region_copy=bool(replicas),
                    dr_detail={"global_table_replicas": replicas, "global_table_version": t.get("GlobalTableVersion")},
                    backup={"pitr": pitr == "ENABLED", "pitr_status": pitr,
                            "retention_days": (cb.get("PointInTimeRecoveryDescription") or {}).get(
                                "RecoveryPeriodInDays")},
                    security={"encrypted": True, "sse_type": sse.get("SSEType") or "AWS_OWNED_KEY",
                              "kms_key": sse.get("KMSMasterKeyArn"), "public_access": False,
                              "deletion_protection": t.get("DeletionProtectionEnabled")},
                    cdc={"stream_enabled": bool(stream.get("StreamEnabled")),
                         "stream_view_type": stream.get("StreamViewType")},
                    support={"status": "not_applicable", "source": "managed service without engine versions"},
                )


# ---------------------------------------------------------------------------------------------- Azure
def _azure_client(subscription: str) -> Any:
    from azure.mgmt.resource.resources import ResourceManagementClient

    from oplia_ctl.cloud.credentials import azure_credential

    return ResourceManagementClient(azure_credential(), subscription)


def _get(d: Any, path: str) -> Any:
    cur = d
    for k in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
    return cur


def _props(res: Any) -> dict[str, Any]:
    p = getattr(res, "properties", None)
    return dict(p) if isinstance(p, dict) else {}


class AzureDbCollector:
    name = "azure"

    def __init__(self, subscriptions: list[str], client_factory: Callable[[str], Any] = _azure_client) -> None:
        if not subscriptions:
            raise ValueError("at least one Azure subscription is required")
        self._subs = subscriptions
        self._client = client_factory

    def list_databases(self) -> Iterator[DbAsset]:
        for sub in self._subs:
            client = self._client(sub)
            servers: dict[str, dict[str, Any]] = {}
            for r in client.resources.list():
                rtype = str(r.type).lower()
                if rtype not in AZURE_DB_TYPES:
                    continue
                if rtype == "microsoft.sql/servers/databases" and str(r.name).lower().endswith("/master"):
                    continue
                full = client.resources.get_by_id(str(r.id), api_version=API_VERSIONS[rtype])
                yield self._asset(client, sub, rtype, r, full, servers)

    def _asset(self, client: Any, sub: str, rtype: str, r: Any, full: Any,
               servers: dict[str, dict[str, Any]]) -> DbAsset:
        p = _props(full)
        rid, name, loc = str(r.id), str(r.name), str(full.location or r.location or "")
        sku = getattr(full, "sku", None)
        sku_name = getattr(sku, "name", None) if sku is not None else None
        tier = getattr(sku, "tier", None) if sku is not None else None
        base: dict[str, Any] = {"cloud": "azure", "scope": sub, "region": loc, "kind": rtype, "resource_id": rid,
                                "name": name}
        if rtype in ("microsoft.dbforpostgresql/flexibleservers", "microsoft.dbformysql/flexibleservers"):
            pg = rtype.startswith("microsoft.dbforpostgresql")
            ha_mode = _get(p, "highAvailability.mode")
            geo = _get(p, "backup.geoRedundantBackup")
            role = p.get("replicationRole")
            cdc: dict[str, Any] = {}
            if pg:
                try:
                    cfg = client.resources.get_by_id(f"{rid}/configurations/wal_level",
                                                     api_version=API_VERSIONS[rtype])
                    cdc = {"wal_level": _props(cfg).get("value")}
                except Exception as exc:
                    cdc = {"wal_level": None, "error": type(exc).__name__}
            return DbAsset(
                **base, engine="postgresql" if pg else "mysql", engine_version=p.get("version"),
                size=sku_name, storage_gb=_get(p, "storage.storageSizeGB"),
                endpoint=p.get("fullyQualifiedDomainName"), port=5432 if pg else 3306, port_source="default",
                ha={"mode": ha_mode, "zone_redundant": ha_mode == "ZoneRedundant" if ha_mode else None},
                # a server's own cross-region read replicas are separate servers; they are not linked here
                cross_region_copy=True if geo == "Enabled" or role == "GeoAsyncReplica" else None,
                dr_detail={"geo_redundant_backup": geo, "replication_role": role,
                           "why_unknown": None if geo == "Enabled" else
                           "cross-region read replicas are separate servers and are not linked here"},
                backup={"retention_days": _get(p, "backup.backupRetentionDays"),
                        "cross_region": geo == "Enabled" if geo else None, "pitr": True},
                security={"encrypted": True, "cmk": _get(p, "dataEncryption.type") == "AzureKeyVault",
                          "public_access": (_get(p, "network.publicNetworkAccess") == "Enabled"
                                            if _get(p, "network.publicNetworkAccess") else None)},
                cdc=cdc, support={"status": "unknown",
                                  "source": "the ARM API returns no end-of-support date"})
        if rtype == "microsoft.sql/servers/databases":
            server_id = rid.rsplit("/databases/", 1)[0]
            if server_id not in servers:
                try:
                    srv = client.resources.get_by_id(server_id, api_version=API_VERSIONS["microsoft.sql/servers"])
                    servers[server_id] = _props(srv)
                except Exception as exc:
                    servers[server_id] = {"_error": type(exc).__name__}
            sp = servers[server_id]
            redundancy = p.get("currentBackupStorageRedundancy")
            secondary = p.get("secondaryType")
            pna = sp.get("publicNetworkAccess")
            return DbAsset(
                **base, engine="azure-sql", engine_version=sp.get("version"),
                size=p.get("currentServiceObjectiveName") or sku_name,
                storage_gb=round(p["maxSizeBytes"] / 1024**3, 1) if p.get("maxSizeBytes") else None,
                endpoint=sp.get("fullyQualifiedDomainName"), port=1433, port_source="default",
                ha={"zone_redundant": p.get("zoneRedundant"), "tier": tier},
                cross_region_copy=(True if redundancy in ("Geo", "GeoZone") or secondary == "Geo" else None),
                dr_detail={"backup_storage_redundancy": redundancy, "secondary_type": secondary,
                           "why_unknown": "geo-replication links are not read; backup redundancy is"},
                backup={"retention_days": None, "pitr": True,
                        "cross_region": redundancy in ("Geo", "GeoZone") if redundancy else None},
                security={"encrypted": True, "public_access": pna == "Enabled" if pna else None,
                          "tls_min": sp.get("minimalTlsVersion")},
                support={"status": "not_applicable", "source": "evergreen managed service"})
        if rtype == "microsoft.sql/managedinstances":
            redundancy = p.get("currentBackupStorageRedundancy")
            return DbAsset(
                **base, engine="sql-managed-instance", size=f"{sku_name or ''} {p.get('vCores') or ''} vCores".strip(),
                storage_gb=p.get("storageSizeInGB"), endpoint=p.get("fullyQualifiedDomainName"),
                port=1433, port_source="default",
                ha={"zone_redundant": p.get("zoneRedundant"), "tier": tier},
                cross_region_copy=True if redundancy in ("Geo", "GeoZone") else None,
                dr_detail={"backup_storage_redundancy": redundancy,
                           "why_unknown": "failover groups are not read; backup redundancy is"},
                backup={"retention_days": None, "pitr": True,
                        "cross_region": redundancy in ("Geo", "GeoZone") if redundancy else None},
                security={"encrypted": True, "public_access": p.get("publicDataEndpointEnabled"),
                          "tls_min": p.get("minimalTlsVersion")},
                support={"status": "not_applicable", "source": "evergreen managed service"})
        if rtype == "microsoft.documentdb/databaseaccounts":
            caps = [str(c.get("name")) for c in p.get("capabilities", []) if isinstance(c, dict)]
            api = next((c.replace("Enable", "").lower() for c in caps
                        if c in ("EnableMongo", "EnableCassandra", "EnableGremlin", "EnableTable")), "nosql")
            locs = [x for x in (p.get("locations") or []) if isinstance(x, dict)]
            btype = _get(p, "backupPolicy.type")
            bred = _get(p, "backupPolicy.periodicModeProperties.backupStorageRedundancy")
            hours = _get(p, "backupPolicy.periodicModeProperties.backupRetentionIntervalInHours")
            pna = p.get("publicNetworkAccess")
            return DbAsset(
                **base, engine=f"cosmosdb-{api}",
                ha={"regions": len(locs), "multi_region_writes": p.get("enableMultipleWriteLocations"),
                    "automatic_failover": p.get("enableAutomaticFailover"),
                    "zone_redundant": any(bool(x.get("isZoneRedundant")) for x in locs) if locs else None},
                cross_region_copy=(len(locs) > 1) if locs else None,
                dr_detail={"regions": [x.get("locationName") for x in locs]},
                backup={"type": btype,
                        "retention_days": round(hours / 24, 2) if isinstance(hours, int | float) else None,
                        "cross_region": bred == "Geo" if bred else None, "pitr": btype == "Continuous"},
                security={"encrypted": True, "cmk": bool(p.get("keyVaultKeyUri")),
                          "public_access": pna == "Enabled" if pna else None, "tls_min": p.get("minimalTlsVersion")},
                support={"status": "not_applicable", "source": "evergreen managed service"})
        # microsoft.cache/redis
        pna = p.get("publicNetworkAccess")
        # GenericResource has no zones attribute; the model keeps the raw ARM body, so read it from there
        raw_zones = full.get("zones") if hasattr(full, "get") else None
        zones = list(getattr(full, "zones", None) or raw_zones or [])
        return DbAsset(
            **base, engine="redis", engine_version=p.get("redisVersion"),
            size=" ".join(str(x) for x in (_get(p, "sku.name"), _get(p, "sku.family"), _get(p, "sku.capacity"))
                          if x is not None) or sku_name,
            endpoint=p.get("hostName"),
            ha={"sku": _get(p, "sku.name"), "replicas_per_primary": p.get("replicasPerMaster"), "zones": zones},
            cross_region_copy=None,
            dr_detail={"why_unknown": "geo-replication (linked servers) is not read"},
            backup={"applicable": False},
            security={"public_access": pna == "Enabled" if pna else None, "tls_min": p.get("minimumTlsVersion"),
                      "non_tls_port": p.get("enableNonSslPort")},
            support={"status": "unknown", "source": "the ARM API returns no end-of-support date"})


__all__ = ["API_VERSIONS", "AwsDbCollector", "AzureDbCollector", "DbAsset"]
