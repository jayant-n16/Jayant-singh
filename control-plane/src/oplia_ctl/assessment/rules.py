"""Deterministic assessment rules (no AI). Each finding names the rule, its severity, the evidence field it
was read from, and the vendor documentation it rests on. A value the cloud API did not return is
"unknown" and never turns into a pass or a fail.

Severity: high > medium > low > info. Thresholds that are OPLIA policy rather than vendor rules are
marked ``policy`` (e.g. the 7-day backup retention).
"""

from __future__ import annotations

from typing import Any

SEVERITIES = ("high", "medium", "low", "info")
MIN_BACKUP_DAYS = 7   # policy

DOCS = {
    "rds_instances": "https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBInstances.html",
    "rds_clusters": "https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBClusters.html",
    "rds_global": "https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeGlobalClusters.html",
    "rds_lifecycle": "https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBMajorEngineVersions.html",
    "rds_params": "https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBParameters.html",
    "aurora_pg_logical": "https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/AuroraPostgreSQL.Replication.Logical.Configure.html",
    "rds_mysql_binlog": "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_LogAccess.MySQL.BinaryFormat.html",
    "rds_mysql_binlog_retention": "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/mysql-stored-proc-configuring.html",
    "ddb_table": "https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DescribeTable.html",
    "ddb_backups": "https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DescribeContinuousBackups.html",
    "ddb_streams": "https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Streams.html",
    "az_pg_flex": "https://learn.microsoft.com/en-us/rest/api/postgresql/flexibleserver/servers/get",
    "az_mysql_flex": "https://learn.microsoft.com/en-us/azure/templates/microsoft.dbformysql/flexibleservers",
    "az_sql_db": "https://learn.microsoft.com/rest/api/sql/databases/get",
    "az_sql_server": "https://learn.microsoft.com/azure/templates/microsoft.sql/servers",
    "az_sql_mi": "https://learn.microsoft.com/rest/api/sql/managed-instances/get",
    "az_cosmos": "https://learn.microsoft.com/en-us/azure/templates/microsoft.documentdb/databaseaccounts",
    "az_redis": "https://learn.microsoft.com/en-us/azure/templates/microsoft.cache/redis",
}

_KIND_DOC = {
    "rds:db": "rds_instances", "rds:cluster": "rds_clusters", "dynamodb:table": "ddb_table",
    "microsoft.dbforpostgresql/flexibleservers": "az_pg_flex", "microsoft.dbformysql/flexibleservers": "az_mysql_flex",
    "microsoft.sql/servers/databases": "az_sql_db", "microsoft.sql/managedinstances": "az_sql_mi",
    "microsoft.documentdb/databaseaccounts": "az_cosmos", "microsoft.cache/redis": "az_redis",
}
_OLD_TLS = {"1.0", "1.1", "Tls", "Tls11", "None"}


def _f(rule: str, severity: str, title: str, evidence: str, value: Any, doc: str, advice: str) -> dict[str, Any]:
    return {"rule": rule, "severity": severity, "title": title, "evidence": evidence, "value": value,
            "doc": DOCS.get(doc, doc), "advice": advice}


def evaluate(a: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    kind, engine = a["kind"], a["engine"]
    doc = _KIND_DOC.get(kind, "")
    sec, bk, ha, cdc, sup = a.get("security", {}), a.get("backup", {}), a.get("ha", {}), a.get("cdc", {}), a.get(
        "support", {})

    if kind == "registered":
        out.append(_f("discovery.unmatched", "info", "Registered in OPLIA but not matched to a discovered "
                      "cloud resource", "endpoint", a.get("endpoint"), "", "Check the DSN host and the regions "
                      "or subscriptions OPLIA reads; cloud findings need the cloud resource."))
        return out

    # --- engine support
    st = sup.get("status")
    if st == "past_standard_support":
        out.append(_f("support.ended", "high", "Engine major version is past standard support",
                      "support.standard_support_end", sup.get("standard_support_end"), "rds_lifecycle",
                      "Upgrade the major version; past this date RDS bills Extended Support or upgrades it."))
    elif st == "ends_within_180_days":
        out.append(_f("support.ending", "medium", "Standard support ends within 180 days",
                      "support.standard_support_end", sup.get("standard_support_end"), "rds_lifecycle",
                      "Plan the major-version upgrade."))
    elif st == "unknown":
        out.append(_f("support.unknown", "info", "End-of-support date not available from the API",
                      "support.source", sup.get("source"), doc, "Check the vendor's version policy page."))

    # --- backups
    days = bk.get("retention_days")
    if kind in ("rds:db", "rds:cluster"):
        if days == 0:
            out.append(_f("backup.disabled", "high", "Automated backups are disabled", "backup.retention_days",
                          days, doc, "Set a backup retention period (1-35 days)."))
        elif isinstance(days, int) and days < MIN_BACKUP_DAYS:
            out.append(_f("backup.short", "medium", f"Backup retention below {MIN_BACKUP_DAYS} days (policy)",
                          "backup.retention_days", days, doc, "Increase the retention period."))
    elif kind in ("microsoft.dbforpostgresql/flexibleservers", "microsoft.dbformysql/flexibleservers"):
        if isinstance(days, int) and days < MIN_BACKUP_DAYS:
            out.append(_f("backup.short", "medium", f"Backup retention below {MIN_BACKUP_DAYS} days (policy)",
                          "backup.retention_days", days, doc, "Increase backup.backupRetentionDays."))
    elif kind == "dynamodb:table" and bk.get("pitr") is False:
        out.append(_f("backup.pitr_off", "medium", "Point-in-time recovery is off", "backup.pitr_status",
                      bk.get("pitr_status"), "ddb_backups", "Enable point-in-time recovery."))

    # --- high availability
    if kind == "rds:db" and ha.get("multi_az") is False and not ha.get("read_replica_of"):
        out.append(_f("ha.single_az", "medium", "Single-AZ instance", "ha.multi_az", False, doc,
                      "Use a Multi-AZ deployment for production."))
    elif kind == "rds:cluster" and engine.startswith("aurora") and ha.get("instances") == 1:
        out.append(_f("ha.single_instance", "medium", "Aurora cluster has no replica instance", "ha.instances", 1,
                      doc, "Add an Aurora replica in another AZ so a failure fails over."))
    elif kind in ("microsoft.dbforpostgresql/flexibleservers", "microsoft.dbformysql/flexibleservers") and \
            ha.get("mode") == "Disabled":
        out.append(_f("ha.disabled", "medium", "High availability is disabled", "ha.mode", "Disabled", doc,
                      "Enable zone-redundant or same-zone high availability."))
    elif kind in ("microsoft.sql/servers/databases", "microsoft.sql/managedinstances") and \
            ha.get("zone_redundant") is False:
        out.append(_f("ha.not_zone_redundant", "low", "Not zone redundant", "ha.zone_redundant", False, doc,
                      "Enable zone redundancy where the tier supports it."))
    elif kind == "microsoft.documentdb/databaseaccounts" and ha.get("regions") == 1:
        out.append(_f("ha.single_region", "medium", "Cosmos DB account in a single region", "ha.regions", 1, doc,
                      "Add a second region (and service-managed failover) for DR."))
    elif kind == "microsoft.cache/redis" and ha.get("sku") == "Basic":
        out.append(_f("ha.basic_tier", "medium", "Basic tier: a single node with no replica", "ha.sku", "Basic",
                      doc, "Use Standard or Premium for a replica."))

    # --- DR: a copy outside the region
    crc = a.get("cross_region_copy")
    if crc is False:
        out.append(_f("dr.no_cross_region_copy", "high", "No copy of the data outside its region",
                      "cross_region_copy", False, doc,
                      "Add a cross-region replica / global database / cross-region backup copy."))
    elif crc is None:
        why = (a.get("dr_detail") or {}).get("why_unknown") or "not returned by the API"
        out.append(_f("dr.cross_region_unknown", "info", "Cross-region copy not confirmed", "dr_detail.why_unknown",
                      why, doc, "Confirm the DR copy and register it in OPLIA (dr_of) to check its consistency."))

    # --- security
    if sec.get("encrypted") is False:
        out.append(_f("security.unencrypted", "high", "Storage is not encrypted", "security.encrypted", False, doc,
                      "Encryption can only be set at creation: restore a snapshot into an encrypted copy."))
    if sec.get("public_access") is True:
        sev = "high" if a["cloud"] == "aws" else "medium"
        out.append(_f("security.public", sev, "Reachable from the public network", "security.public_access", True,
                      doc, "Disable public access and use private networking."))
    if sec.get("non_tls_port") is True:
        out.append(_f("security.non_tls_port", "high", "Non-TLS port 6379 is enabled", "security.non_tls_port",
                      True, doc, "Disable the non-SSL port."))
    if sec.get("tls_min") in _OLD_TLS:
        out.append(_f("security.old_tls", "medium", "Minimum TLS version below 1.2", "security.tls_min",
                      sec.get("tls_min"), doc, "Require TLS 1.2 or later."))
    if kind in ("rds:db", "rds:cluster", "dynamodb:table") and sec.get("deletion_protection") is False:
        out.append(_f("security.no_deletion_protection", "low", "Deletion protection is off",
                      "security.deletion_protection", False, doc, "Turn on deletion protection."))

    # --- migration / change-capture readiness
    # rds.logical_replication: AWS documents the default as 0, so "not set" in the group means off
    if "rds.logical_replication" in cdc and cdc.get("rds.logical_replication") != "1":
        out.append(_f("cdc.logical_replication_off", "info", "Change capture needs rds.logical_replication=1",
                      "cdc.rds.logical_replication", cdc.get("rds.logical_replication") or "0 (default)",
                      "aurora_pg_logical", "Set it in a custom parameter group; it is static, so the database "
                      "must reboot."))
    if "binlog_format" in cdc:
        fmt = cdc.get("binlog_format")
        if fmt is None:
            out.append(_f("cdc.binlog_format_unknown", "info", "binlog_format is not set in the parameter group",
                          "cdc.binlog_format", None, "rds_mysql_binlog",
                          "Set binlog_format=ROW explicitly for change capture."))
        elif fmt != "ROW":
            out.append(_f("cdc.binlog_not_row", "info", "Change capture needs binlog_format=ROW",
                          "cdc.binlog_format", fmt, "rds_mysql_binlog",
                          "Set binlog_format=ROW in the parameter group."))
        if kind == "rds:db" and days == 0:
            out.append(_f("cdc.binlog_off", "medium", "Binary logging is off because backups are disabled",
                          "backup.retention_days", 0, "rds_mysql_binlog",
                          "RDS for MySQL writes binlogs only while backup retention is above 0."))
        out.append(_f("cdc.binlog_retention_unknown", "info", "Binlog retention is not readable through the API",
                      "cdc.binlog_format", cdc.get("binlog_format"), "rds_mysql_binlog_retention",
                      "Check with CALL mysql.rds_show_configuration; RDS keeps no binlogs by default."))
    if "wal_level" in cdc and cdc.get("wal_level") != "logical":
        out.append(_f("cdc.wal_level", "info", "Change capture needs wal_level=logical", "cdc.wal_level",
                      cdc.get("wal_level"), "az_pg_flex", "Set the wal_level server parameter to logical (restart)."))
    if kind == "dynamodb:table" and not cdc.get("stream_enabled"):
        out.append(_f("cdc.stream_off", "info", "DynamoDB Streams is off", "cdc.stream_enabled", False,
                      "ddb_streams", "Enable a stream for change capture; stream records are kept 24 hours."))
    return out


def max_severity(findings: list[dict[str, Any]]) -> str:
    for s in SEVERITIES:
        if any(f["severity"] == s for f in findings):
            return s
    return "none"


__all__ = ["DOCS", "MIN_BACKUP_DAYS", "SEVERITIES", "evaluate", "max_severity"]
