# Connect screen: AWS, Azure and databases

The console's **Connect** screen is where an approver connects OPLIA to AWS, Azure and the databases it watches.
Each form has **Test** (read-only) and **Save**.

* **No proposal.** An approver saves directly. Every test and every save is written to the hash-chained audit log
  (`connect_test`, `connect_saved`, `connect_removed`) with who, what and when. Secrets appear there by **name and
  store version only**, never by value.
* **Secrets go only to a secret store**: AWS Secrets Manager, Azure Key Vault or Vault/OpenBao. They are never
  written to the OPLIA database, never returned by the API and never logged. A password field is write-only: leave it
  empty on a later save to keep the saved value.
* **Non-secret values** (regions, subscription, tenant and client IDs, the database list) are validated with the
  same rules as Integrations → Settings and stored as console-applied settings.
  Precedence: **console > environment variable > built-in default**.

Operators can open the screen and see what is connected; only approvers can test and save.

## What each form saves

| Form | Non-secret settings | Secrets (names) | Test (read-only) |
|---|---|---|---|
| AWS | `OPLIA_AWS_AUTH` (`default` or `access_key`), `OPLIA_FINOPS_AWS_REGIONS` | `aws_access_key_id`, `aws_secret_access_key` (only for `access_key`) | `sts:GetCallerIdentity` |
| Azure | `OPLIA_AZURE_AUTH` (`default` or `service_principal`), `OPLIA_AZURE_TENANT_ID`, `OPLIA_AZURE_CLIENT_ID`, `OPLIA_FINOPS_AZURE_SUBSCRIPTIONS` | `azure_client_secret` (only for `service_principal`) | a Resource Manager token, then `GET /subscriptions/{id}` for each subscription |
| Database | an entry in `OPLIA_DATABASES` (name, engine, where, role, DR source, database, and host/port/user/TLS for display) | `db_<name>_dsn`: the full connection string, password included | the same read-only health check as Databases → Health |

* With `access_key`, the saved key becomes the default AWS session of each OPLIA process, so inventory, assessment
  and every AWS action use it. With `default`, the standard chain is used (IRSA, instance role, `aws configure`).
* With `service_principal`, every Azure call in OPLIA uses `ClientSecretCredential`. With `default`,
  `DefaultAzureCredential` (workload or managed identity, `az login`).
* A database's DSN is built in the format its connector reads: `postgresql://`, `mysql://` (`?ssl_ca=`),
  `sqlserver://` (`?encrypt=`), `oracle://host:port/<service>`, `mongodb://…/?authSource=admin`.
* Removing a database deletes the `db_<name>_dsn` secret the screen created (AWS Secrets Manager keeps it
  recoverable for its 30-day default window; Key Vault for its soft-delete retention). A secret named by hand in
  `OPLIA_DATABASES` is left in place. A database that is the source of DR copies cannot be removed until those
  copies are removed or re-pointed.

## The one credential that cannot be saved here (bootstrap)

OPLIA reaches the secret store with **its own identity**, never with a credential kept in that store:

| Where OPLIA runs | AWS Secrets Manager | Azure Key Vault |
|---|---|---|
| Kubernetes | IRSA (the pod's IAM role) | workload identity / managed identity |
| A laptop (WSL) | `aws configure` (or `aws login`) once | `az login` once |

After that one step, everything else can be saved from the screen.

## Choosing the secret store

Set these for the API **and** the workers (in Kubernetes: the ConfigMap/env of every Deployment and CronJob):

**AWS Secrets Manager**
```
OPLIA_SECRET_PROVIDER=aws-secrets-manager
OPLIA_AWS_SM_REGION=ap-south-1          # required
OPLIA_AWS_SM_PREFIX=coc/                # optional; secret names become coc/<name>
OPLIA_AWS_SM_KMS_KEY_ID=alias/oplia     # optional customer managed key for new secrets
```
IAM for the **API** (it writes), scoped to `arn:aws:secretsmanager:<region>:<account>:secret:coc/*`:
`secretsmanager:DescribeSecret`, `GetSecretValue`, `CreateSecret`, `PutSecretValue`, `RestoreSecret`, `DeleteSecret`
(plus `kms:Encrypt`, `kms:Decrypt`, `kms:GenerateDataKey` on the key if you set one).
IAM for **workers and CronJobs** (they only read): `secretsmanager:GetSecretValue` (plus `kms:Decrypt`).
API references: [CreateSecret](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_CreateSecret.html),
[PutSecretValue](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_PutSecretValue.html).

**Azure Key Vault** (RBAC permission model)
```
OPLIA_SECRET_PROVIDER=azure-key-vault
OPLIA_AZURE_KV_URL=https://<vault-name>.vault.azure.net/   # required
OPLIA_AZURE_KV_PREFIX=coc-                                # optional; coc-<name with '-' for '_'>
```
Roles on the vault: the **API**'s identity needs **Key Vault Secrets Officer** (set, delete and recover secrets);
workers need **Key Vault Secrets User** (read). Key Vault names allow only letters, digits and `-`, so
`db_orders_dsn` is stored as `coc-db-orders-dsn`. Saving a name that is soft-deleted recovers it first.
See [Key Vault RBAC](https://learn.microsoft.com/azure/key-vault/general/rbac-guide) and
[recovery](https://learn.microsoft.com/azure/key-vault/general/key-vault-recovery).

**Vault / OpenBao** (`OPLIA_SECRET_PROVIDER=vault`): the API's role already has `oplia-settings-writer`
(write `secret/data/coc/*`; delete `secret/metadata/coc/db_*` for removed database entries). Workers keep the
read-only `oplia-control-plane` policy.

**`env`** (development only, refused in prod): secrets cannot be saved from the screen. The screen tells you the
exact variable to set, e.g. `OPLIA_SECRET_DB_ORDERS_DSN`, and the entry can be saved once it exists.

## Databases discovered in your clouds

Under **Databases**, press **Discover**. OPLIA lists the databases in the AWS regions and Azure subscriptions saved
in the AWS and Azure forms (`GET /connect/discovered`; the same read-only collectors as **DB assessment**, nothing
is stored; each discovery is audited as `connect_discovery`). Each row shows cloud, region, engine, endpoint and
port, and one of:

* **Connect** (approvers): pre-fills engine, host, port, cloud, a name and TLS (`require` for PostgreSQL and
  SQL Server). Enter the database name, a read-only user and its password, press **Test**, then **Save**. The entry
  then appears in **Databases**, **DR consistency** and **DB assessment** (matched to the cloud resource by host).
* **Connected as <name>**: an entry with this host is already saved.
* **Not connectable**, with the reason: DynamoDB (no SQL connection; assessed through the AWS API), Cosmos DB and
  Redis (no OPLIA driver; assessed through the Azure API), MariaDB and other engines OPLIA has not tested, or a
  database the cloud API returned no endpoint for.

| Cloud resource | OPLIA engine | Port |
|---|---|---|
| RDS / Aurora PostgreSQL | postgres | from the RDS API |
| RDS / Aurora MySQL | mysql | from the RDS API |
| RDS for SQL Server (ee/se/ex/web) | sqlserver | from the RDS API |
| RDS for Oracle (ee/se2, incl. CDB) | oracle | from the RDS API |
| Azure Database for PostgreSQL flexible server | postgres | 5432 (service default) |
| Azure Database for MySQL flexible server | mysql | 3306 (service default) |
| Azure SQL Database (server FQDN) | sqlserver | 1433 (service default) |
| Azure SQL Managed Instance (VNet-local FQDN) | sqlserver | 1433; the optional public endpoint uses 3342 ([Microsoft Learn](https://learn.microsoft.com/azure/azure-sql/managed-instance/public-endpoint-overview)) |

Azure's resource API returns the host name but no port, so the Azure ports are the services' documented defaults;
the screen says so, and you can change the port before testing. With no AWS region or Azure subscription saved,
**Discover** explains how to connect one. Network: OPLIA must be able to reach the endpoint (VPC peering /
private endpoint / firewall rule); a failed **Test** shows the driver's error.

## When a save takes effect

* **The API** uses it at once: Integrations, Databases (health and DR consistency) and DB assessment.
* **Workers, CronJobs and other API replicas** load console-applied settings when they start
  (`get_settings()`), so they use it from their next run or restart. `OPLIA_IGNORE_APPLIED_SETTINGS=true` makes a
  process ignore them (break-glass).

## On a laptop (WSL)

0. Install the control plane with the same extras as CI (the `ad` extra needs `libldap-dev libsasl2-dev`):
   ```bash
   cd ~/Jayant-singh/control-plane && . .venv/bin/activate
   CASS_DRIVER_NO_CYTHON=1 pip install -e ".[dev,postgres,gcp,ad,dr,targets]"
   ```
1. Pick a store and log in once, e.g. AWS:
   ```bash
   aws configure            # a test user allowed the API actions above on coc/*
   ```
2. Add to `~/oplia-env.sh` and restart the API:
   ```bash
   export OPLIA_SECRET_PROVIDER=aws-secrets-manager
   export OPLIA_AWS_SM_REGION=ap-south-1
   ```
3. In the console: **Connect** → fill a form → **Test** → **Save**. Check **Audit log** for `connect_test` /
   `connect_saved`.

With `OPLIA_SECRET_PROVIDER=env` (the default on a laptop) the screen still tests connections, but saving a
password asks you to set the `OPLIA_SECRET_…` variable instead.

## Integrations → Settings…

The **Settings…** dialogs on the Integrations screen save through the same path (`PUT /settings/integrations/{name}`):
an approver saves directly, every save is audited as `settings_saved`, secrets go only to the configured store. There
is no settings proposal any more; proposals remain for infrastructure actions.

## What is and is not tested

* Tested: AWS Secrets Manager with moto; Key Vault with a fake client that models soft delete; Vault with a real
  OpenBao 2.5.3 and the real policies; database tests against real PostgreSQL 16 and MySQL 8; the console with unit
  tests and a Playwright run against the API and dev login. Discovery: RDS / Aurora / DynamoDB through moto, Azure
  through the real ARM model classes; a Playwright flow with discovery mocked (an RDS row whose endpoint is the CI
  PostgreSQL): Connect → Test (a real connection) → Save → the database is CONNECTED on the Databases screen.
* Not tested: a real AWS account, a real Azure subscription or a real Key Vault; discovery against real clouds.
