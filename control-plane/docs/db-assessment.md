# Database discovery and assessment (AWS and Azure)

OPLIA finds the databases in the AWS regions and Azure subscriptions it is configured for, reads their
settings through the clouds' official **read-only** APIs, and checks them against fixed, documented rules.
Nothing in AWS or Azure is created, changed or deleted. GCP is not included.

Where to see it: console → **DB assessment** (operators and approvers). **Run assessment** runs it now;
the `oplia-db-assess` CronJob runs it daily at 02:17 UTC. Each run is recorded in the audit log
(`db_assessment_run`). **Export CSV** downloads the filtered list.

## What is discovered

| Cloud | Resource | API used (read-only) | Facts collected |
|---|---|---|---|
| AWS | RDS DB instances | [DescribeDBInstances](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBInstances.html) | engine, version, class, storage, endpoint, Multi-AZ, read replicas (same / other region), automated-backup replication, backup retention, encryption + KMS key, public access, deletion protection, parameter group |
| AWS | Aurora / Multi-AZ DB clusters | [DescribeDBClusters](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBClusters.html), [DescribeGlobalClusters](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeGlobalClusters.html) | as above, plus number of instances and Global Database membership |
| AWS | Change-capture settings | [DescribeDBParameters](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBParameters.html) / DescribeDBClusterParameters | `rds.logical_replication` (PostgreSQL), `binlog_format` (MySQL) |
| AWS | Engine support dates | [DescribeDBMajorEngineVersions](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBMajorEngineVersions.html) | end of RDS standard support for the major version |
| AWS | DynamoDB tables | [DescribeTable](https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DescribeTable.html), [DescribeContinuousBackups](https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DescribeContinuousBackups.html) | size, billing mode, global-table replicas, point-in-time recovery, stream, encryption type, deletion protection |
| Azure | Database for PostgreSQL flexible server | [Servers - Get](https://learn.microsoft.com/en-us/rest/api/postgresql/flexibleserver/servers/get) (2022-12-01) + `configurations/wal_level` | version, SKU, storage, HA mode, backup retention, geo-redundant backup, replication role, public access, key type |
| Azure | Database for MySQL flexible server | [flexibleServers](https://learn.microsoft.com/en-us/azure/templates/microsoft.dbformysql/flexibleservers) (2023-12-30) | as above, without `wal_level` |
| Azure | SQL Database + its logical server | [Databases - Get](https://learn.microsoft.com/rest/api/sql/databases/get), [servers](https://learn.microsoft.com/azure/templates/microsoft.sql/servers) (2023-08-01) | service objective, max size, zone redundancy, backup storage redundancy, secondary type, server TLS minimum and public access |
| Azure | SQL Managed Instance | [Managed Instances - Get](https://learn.microsoft.com/rest/api/sql/managed-instances/get) (2023-08-01) | vCores, storage, zone redundancy, backup storage redundancy, public data endpoint, TLS minimum |
| Azure | Cosmos DB account | [databaseAccounts](https://learn.microsoft.com/en-us/azure/templates/microsoft.documentdb/databaseaccounts) (2023-09-15) | API, regions, multi-region writes, automatic failover, backup policy and redundancy, public access, TLS minimum, customer-managed key |
| Azure | Azure Cache for Redis | [redis](https://learn.microsoft.com/en-us/azure/templates/microsoft.cache/redis) (2024-11-01) | SKU, version, replicas, zones, non-TLS port, TLS minimum, public access |

Azure resources are read with the generic ARM `resources.get_by_id` call at the stable API version listed
above for each type (the table is `API_VERSIONS` in `src/oplia_ctl/assessment/collect.py`).

**Not collected, shown as "unknown":** SQL Database short-term backup retention and geo-replication links,
Managed Instance failover groups, separate cross-region read replicas of Azure flexible servers, Redis
geo-replication, MySQL binlog retention (an RDS procedure setting, not readable through the API), and
end-of-support dates for Azure engines (the ARM API returns none). "Unknown" never counts as a pass or a fail.

## Inside the database

Only for databases **registered in `OPLIA_DATABASES`** (PostgreSQL and MySQL): number of schemas, tables,
routines and triggers, database size and the five largest tables, read from the catalog over the
registry's existing read-only login. OPLIA never connects to a database that is not registered. A
registered database is matched to a discovered cloud resource when its DSN host equals the resource's
endpoint; otherwise it is listed on its own with the finding `discovery.unmatched`.

## Rules

Each finding has a rule id, a severity, the evidence field and value it was read from, a documentation
link and what to do. Severity: high > medium > low > info.

| Rule | Severity | When |
|---|---|---|
| `support.ended` / `support.ending` / `support.unknown` | high / medium / info | RDS standard support for the major version has ended / ends within 180 days / no date from the API |
| `backup.disabled` | high | RDS backup retention 0 |
| `backup.short` | medium | backup retention below 7 days (**OPLIA policy**, not a vendor rule) |
| `backup.pitr_off` | medium | DynamoDB point-in-time recovery off |
| `ha.single_az`, `ha.single_instance`, `ha.disabled`, `ha.single_region`, `ha.basic_tier` | medium | no standby / replica in the service's HA model |
| `ha.not_zone_redundant` | low | Azure SQL / Managed Instance not zone redundant |
| `dr.no_cross_region_copy` | high | the API shows no copy outside the region (replica, global database, backup replication, geo backup, second Cosmos region) |
| `dr.cross_region_unknown` | info | the API cannot confirm a copy outside the region |
| `security.unencrypted` | high | RDS storage not encrypted |
| `security.public` | high (AWS) / medium (Azure) | publicly accessible / public network access enabled |
| `security.non_tls_port` | high | Redis non-TLS port enabled |
| `security.old_tls` | medium | minimum TLS below 1.2 |
| `security.no_deletion_protection` | low | RDS / DynamoDB deletion protection off |
| `cdc.*` | info (`cdc.binlog_off` medium) | change capture not ready: `rds.logical_replication` not 1 (AWS default 0), `binlog_format` not ROW or not set, binary logging off because backups are off, Azure `wal_level` not logical, DynamoDB stream off |

The rules are deterministic code (`src/oplia_ctl/assessment/rules.py`); no AI is used.

## Permissions (least privilege)

**AWS** — an IAM policy allowing only these actions (`Resource: "*"`; the Describe/List calls do not
support narrower resources for listing):

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "sts:GetCallerIdentity",
      "rds:DescribeDBInstances", "rds:DescribeDBClusters", "rds:DescribeGlobalClusters",
      "rds:DescribeDBParameters", "rds:DescribeDBClusterParameters", "rds:DescribeDBMajorEngineVersions",
      "dynamodb:ListTables", "dynamodb:DescribeTable", "dynamodb:DescribeContinuousBackups"
    ],
    "Resource": "*"
  }]
}
```

The AWS-managed `ReadOnlyAccess` policy also covers these. If `DescribeDBMajorEngineVersions` is denied
or not offered for an engine, support is reported as unknown and the run continues.

**Azure** — the built-in **Reader** role on each subscription (it allows `*/read`, which includes the
server `configurations/read` used for `wal_level`). No data-plane access is used.

## Running it on a laptop (WSL)

1. Log in to the clouds with read-only identities (see the AWS and Azure steps already given:
   `aws configure` with a read-only user, `az login`).
2. Set the scope in `~/oplia-env.sh` (or in the console: Integrations → Settings… for aws / azure):

   ```bash
   export OPLIA_FINOPS_AWS_REGIONS='["us-east-1"]'
   export OPLIA_FINOPS_AZURE_SUBSCRIPTIONS='["<subscription-id>"]'
   ```

3. Restart the API so it reads the settings:

   ```bash
   . ~/oplia-env.sh && cd ~/Jayant-singh/control-plane && . .venv/bin/activate
   CASS_DRIVER_NO_CYTHON=1 pip install -e ".[dev,postgres,gcp,ad,dr,targets]"   # the same extras as CI
   pkill -f "uvicorn oplia_ctl"; nohup uvicorn oplia_ctl.main:app --host 127.0.0.1 --port 8080 > ~/api.log 2>&1 &
   ```

4. Console → **DB assessment** → **Run assessment**, or from WSL: `oplia-db-assess`.

With only `OPLIA_DATABASES` set (no cloud scope), the screen still works and shows the in-database detail
for the registered AWS/Azure-labelled databases.

## What was tested, and what was not

Tested: AWS with moto (real boto3 calls against moto's RDS and DynamoDB; DescribeDBMajorEngineVersions,
which moto does not implement, through a stub shaped like the botocore model); Azure with the real
`azure-mgmt-resource` model classes and ARM bodies shaped like the documented responses; in-database
detail against real PostgreSQL 16 and MySQL 8; the API, the audit entry and the console screen.

**Not tested against a real AWS account or Azure subscription.** The first run against your accounts is
the first real test.
