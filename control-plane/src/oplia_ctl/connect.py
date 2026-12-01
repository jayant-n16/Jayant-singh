"""The console's Connect screen: test and save AWS, Azure and database connections.

Decisions (from the requester)
    * An approver SAVES DIRECTLY - no proposal. Every save and every test is recorded in the hash-chained audit log
      with who, what and when; secrets appear there by NAME and store version only, never by value.
    * Secret values go only to the configured secret store (AWS Secrets Manager, Azure Key Vault or Vault). They are
      never written to the OPLIA database, never returned by the API and never logged. With the ``env`` provider (a
      laptop) secrets cannot be saved: the screen says which ``OPLIA_SECRET_<NAME>`` variable to set instead, and an
      entry can be saved once that variable exists.
    * Non-secret values (regions, subscription and tenant IDs, the database list) are stored as console-applied
      settings (:mod:`oplia_ctl.integration_settings`, precedence: console > environment > default) and validated
      with exactly the same rules as the Settings screen.

Bootstrap (stated on the screen)
    OPLIA reaches the secret store with its OWN identity: IRSA / managed identity in a cluster, ``aws configure`` or
    ``az login`` on a laptop. That one credential cannot be saved from the console.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from pydantic import ValidationError

from oplia_ctl.cloud.credentials import (
    AWS_KEY_ID_SECRET,
    AWS_SECRET_KEY_SECRET,
    AZURE_CLIENT_SECRET,
    CloudCredentialSettings,
    activate_cloud_credentials,
)
from oplia_ctl.databases.registry import (
    DatabaseSpec,
    probe,
    validate_registry,
)
from oplia_ctl.integration_settings import IntegrationSettingsService, SettingsError
from oplia_ctl.secret_stores import writable_store
from oplia_ctl.secrets import SecretNotFoundError

ENGINES = ("postgres", "mysql", "sqlserver", "oracle", "mongodb", "cockroachdb")
DEFAULT_PORTS = {"postgres": 5432, "cockroachdb": 26257, "mysql": 3306, "sqlserver": 1433, "oracle": 1521,
                 "mongodb": 27017}
# TLS option per engine, as the connector understands it (databases/registry.py)
TLS_OPTIONS: dict[str, tuple[str, ...]] = {
    "postgres": ("", "disable", "prefer", "require", "verify-ca", "verify-full"),        # libpq sslmode
    "cockroachdb": ("", "disable", "prefer", "require", "verify-ca", "verify-full"),
    "mysql": ("",),                                       # TLS via tls_ca_file (PyMySQL ssl={"ca": ...})
    "sqlserver": ("", "off", "request", "require"),       # FreeTDS encryption
    "oracle": ("",),                                      # thin mode TCP; TCPS is not offered by the connector
    "mongodb": ("", "true", "false"),                     # MongoDB URI tls=
}
BOOTSTRAP_NOTE = ("OPLIA reaches the secret store with its own identity: IRSA or managed identity in a cluster, "
                  "`aws configure` or `az login` on a laptop. That one credential cannot be saved here.")
_AWS_KEY_ID = re.compile(r"^\w{16,128}$")
_HOST = re.compile(r"^[A-Za-z0-9.\-:]{1,253}$")
_USER = re.compile(r"^[^\x00-\x1f\x7f]{1,128}$")
MAX_PASSWORD = 1024


class ConnectError(ValueError):
    """Refused input. The message never contains a secret value."""


def _scrub(text: str, *secrets: str | None) -> str:
    out = text
    for s in secrets:
        if s:
            out = out.replace(s, "<redacted>")
    return out[:400]


def _spec_error(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        return "; ".join(f"{'.'.join(str(p) for p in e['loc']) or 'entry'}: {e['msg']}" for e in exc.errors())[:400]
    return str(exc)[:400]


def db_secret_name(name: str) -> str:
    out = f"db_{name.replace('-', '_')}_dsn"
    if len(out) > 64:
        raise ConnectError("Name: at most 57 characters for a database saved from the Connect screen")
    return out


def build_dsn(engine: str, *, host: str, port: int, database: str | None, username: str, password: str,
              tls: str = "", tls_ca_file: str = "") -> str:
    """The DSN the registry's connector for ``engine`` accepts (databases/registry.py)."""
    u, p = quote(username, safe=""), quote(password, safe="")
    h = f"[{host}]" if ":" in host and not host.startswith("[") else host
    db = quote(database or "", safe="")
    if engine in ("postgres", "cockroachdb"):
        q = f"?sslmode={tls}" if tls else ""
        return f"postgresql://{u}:{p}@{h}:{port}/{db or ('defaultdb' if engine == 'cockroachdb' else 'postgres')}{q}"
    if engine == "mysql":
        q = f"?ssl_ca={quote(tls_ca_file, safe='/')}" if tls_ca_file else ""
        return f"mysql://{u}:{p}@{h}:{port}/{db}{q}"
    if engine == "sqlserver":
        q = f"?encrypt={tls}" if tls else ""
        return f"sqlserver://{u}:{p}@{h}:{port}/{db or 'master'}{q}"
    if engine == "oracle":
        if not db:
            raise ConnectError("Database: the Oracle service name is required")
        return f"oracle://{u}:{p}@{h}:{port}/{db}"
    if engine == "mongodb":
        # users are authenticated against the "admin" database, stated explicitly (authSource)
        return f"mongodb://{u}:{p}@{h}:{port}/?authSource=admin" + (f"&tls={tls}" if tls else "")
    raise ConnectError(f"Engine: one of {', '.join(ENGINES)}")


def password_of(dsn: str) -> str:
    try:
        return unquote(urlsplit(dsn).password or "")
    except ValueError:
        return ""


def _text(body: dict[str, Any], key: str, label: str, *, required: bool = False, pattern: re.Pattern[str] | None
          = None, max_len: int = 256) -> str:
    v = body.get(key, "")
    if v is None:
        v = ""
    if not isinstance(v, str):
        raise ConnectError(f"{label}: must be text")
    v = v.strip()
    if required and not v:
        raise ConnectError(f"{label}: required")
    if len(v) > max_len or re.search(r"[\x00-\x1f\x7f]", v):
        raise ConnectError(f"{label}: at most {max_len} characters, no control characters")
    if v and pattern is not None and not pattern.fullmatch(v):
        raise ConnectError(f"{label}: not a valid value")
    return v


def _secret_in(body: dict[str, Any], key: str, label: str) -> str:
    v = body.get(key, "")
    if v is None or v == "":
        return ""
    if not isinstance(v, str) or len(v) > MAX_PASSWORD or "\x00" in v or v != v.strip():
        raise ConnectError(f"{label}: up to {MAX_PASSWORD} characters, no leading or trailing spaces")
    return v


def _list(body: dict[str, Any], key: str, label: str) -> list[str]:
    v = body.get(key, [])
    if v is None:
        return []
    if not isinstance(v, list) or not all(isinstance(i, str) for i in v):
        raise ConnectError(f"{label}: must be a list of text values")
    return [i.strip() for i in v if i.strip()]


def _only(body: Any, allowed: set[str] | frozenset[str]) -> dict[str, Any]:
    if not isinstance(body, dict):
        raise ConnectError("body must be a JSON object")
    unknown = set(body) - allowed
    if unknown:
        raise ConnectError(f"unknown field(s): {', '.join(sorted(unknown))}")
    return body


def _aws_session(key_id: str | None, key: str | None) -> Any:
    import boto3

    if key_id and key:
        return boto3.session.Session(aws_access_key_id=key_id, aws_secret_access_key=key)
    return boto3.session.Session()


def _azure_get_subscription(credential: Any, subscription: str, http: Any | None) -> dict[str, Any]:
    """GET /subscriptions/{id}?api-version=2022-12-01 (https://learn.microsoft.com/rest/api/resources/subscriptions/get)."""
    import httpx

    token = credential.get_token("https://management.azure.com/.default").token
    client = http or httpx.Client(timeout=15)
    try:
        r = client.get(f"https://management.azure.com/subscriptions/{quote(subscription, safe='')}",
                       params={"api-version": "2022-12-01"}, headers={"Authorization": f"Bearer {token}"})
    finally:
        if http is None:
            client.close()
    if r.status_code != 200:
        code = ""
        try:
            code = str((r.json().get("error") or {}).get("code", ""))
        except ValueError:
            pass
        raise RuntimeError(f"HTTP {r.status_code} {code}".strip())
    body = r.json()
    return {"subscription": subscription, "display_name": body.get("displayName"), "state": body.get("state")}


class ConnectService:
    def __init__(self, settings: IntegrationSettingsService, secrets: Any,
                 audit: Callable[[str, str, dict[str, Any]], None], *,
                 aws_session: Callable[[str | None, str | None], Any] = _aws_session,
                 azure_credential_factory: Callable[[str, str, str], Any] | None = None,
                 azure_http: Any | None = None, db_connectors: dict[str, Any] | None = None,
                 discover: Callable[[], dict[str, Any]] | None = None) -> None:
        self._settings = settings
        self._secrets = secrets
        self._audit = audit
        self._aws_session = aws_session
        self._azure_factory = azure_credential_factory
        self._azure_http = azure_http
        self._db_connectors = db_connectors
        self._discover = discover

    # ---------------------------------------------------------------- helpers
    @property
    def store(self) -> Any | None:
        return writable_store(self._secrets)

    def _present(self, name: str) -> bool:
        try:
            return bool(self._secrets.get(name))
        except Exception:
            return False

    def _stored(self, name: str) -> str | None:
        try:
            return self._secrets.get(name) or None
        except SecretNotFoundError:
            return None

    def _env(self) -> dict[str, str]:
        return self._settings.effective_env()

    def _save_with_secrets(self, values: dict[str, str], apply: Callable[[], object], *, actor: str,
                           connection: str) -> list[dict[str, str]]:
        """Write ``values`` to the secret store, then run ``apply`` (the settings save) - all or nothing.

        If a secret write or ``apply`` fails, every secret written by this call is put back: a secret that
        existed gets its previous value again (as a new version), a new one is deleted. The failure is
        audited with secret NAMES only, then re-raised. Without this a failed settings save left a secret in
        the store that nothing referenced and no audit entry said why."""
        if not values:
            apply()
            return []
        store = self.store
        if store is None:
            raise ConnectError(self.store_note())
        previous = {n: self._stored(n) for n in values}
        written: list[dict[str, str]] = []
        try:
            for n, v in values.items():
                written.append({"name": n, "version": store.put(n, v), "location": store.location_of(n)})
            apply()
        except Exception as exc:
            restored: list[str] = []
            deleted: list[str] = []
            rollback_failed: list[dict[str, str]] = []
            for w in reversed(written):
                name = w["name"]
                try:
                    old_value = previous[name]
                    if old_value is not None:
                        store.put(name, old_value)
                        restored.append(name)
                    else:
                        store.delete(name)
                        deleted.append(name)
                except Exception as rexc:  # report it; the original error is the one raised
                    rollback_failed.append({"name": name, "error": type(rexc).__name__})
            with contextlib.suppress(Exception):  # the audit store may be what failed: never mask the original error
                self._audit(actor, "connect_save_failed", {
                    "connection": connection, "error": type(exc).__name__,
                    "secrets_written": [w["name"] for w in written], "secrets_restored": restored,
                    "secrets_deleted": deleted, "rollback_failed": rollback_failed})
            raise
        finally:
            previous.clear()
        return written

    def store_note(self) -> str:
        store = self.store
        if store is not None:
            return ""
        return ("Secrets cannot be saved from the console on this control plane: OPLIA_SECRET_PROVIDER=env. "
                "Set the secret as an environment variable OPLIA_SECRET_<NAME> (upper case) for the API and "
                "workers and restart them, then save here without the secret; or switch to AWS Secrets Manager, "
                "Azure Key Vault or Vault (see docs/connect.md).")

    def _databases(self, env: dict[str, str] | None = None) -> list[dict[str, Any]]:
        import json

        raw = (env or self._env()).get("OPLIA_DATABASES") or "[]"
        try:
            entries = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ConnectError("OPLIA_DATABASES is not valid JSON; fix it before saving here") from exc
        if not isinstance(entries, list):
            raise ConnectError("OPLIA_DATABASES must be a JSON list")
        return entries

    # ---------------------------------------------------------------- status
    def status(self) -> dict[str, Any]:
        import json

        env = self._env()
        store = self.store
        try:
            cfg = CloudCredentialSettings.model_validate({
                "aws_auth": env.get("OPLIA_AWS_AUTH") or "default",
                "azure_auth": env.get("OPLIA_AZURE_AUTH") or "default",
                "azure_tenant_id": env.get("OPLIA_AZURE_TENANT_ID", ""),
                "azure_client_id": env.get("OPLIA_AZURE_CLIENT_ID", "")})
        except ValidationError:
            cfg = CloudCredentialSettings.model_validate({})

        def lst(key: str) -> list[str]:
            try:
                v = json.loads(env.get(key) or "[]")
            except json.JSONDecodeError:
                return [p.strip() for p in (env.get(key) or "").split(",") if p.strip()]
            return [str(i) for i in v] if isinstance(v, list) else []

        dbs = []
        for e in self._databases(env):
            if not isinstance(e, dict):
                continue
            secret = str(e.get("dsn_secret"))
            dbs.append({k: v for k, v in e.items() if k != "dsn_secret"}
                       | {"secret_name": secret, "secret_present": self._present(secret)})
        return {
            "secret_store": {"kind": getattr(self._secrets, "kind", "env"), "writable": store is not None,
                             "where": store.describe() if store is not None else "process environment (OPLIA_SECRET_*)",
                             "note": self.store_note(), "bootstrap": BOOTSTRAP_NOTE},
            "aws": {"auth": cfg.aws_auth, "regions": lst("OPLIA_FINOPS_AWS_REGIONS"),
                    "secrets": [{"name": n, "present": self._present(n)}
                                for n in (AWS_KEY_ID_SECRET, AWS_SECRET_KEY_SECRET)]},
            "azure": {"auth": cfg.azure_auth, "tenant_id": cfg.azure_tenant_id, "client_id": cfg.azure_client_id,
                      "subscriptions": lst("OPLIA_FINOPS_AZURE_SUBSCRIPTIONS"),
                      "secrets": [{"name": AZURE_CLIENT_SECRET, "present": self._present(AZURE_CLIENT_SECRET)}]},
            "databases": dbs,
            "engines": [{"engine": e, "default_port": DEFAULT_PORTS[e], "tls_options": list(TLS_OPTIONS[e])}
                        for e in ENGINES],
            "applies": ("Saved at once in this API (Integrations, Databases and DB assessment use it). Workers, "
                        "CronJobs and other API replicas load it at their next start."),
        }

    # ------------------------------------------------------------- discovery
    def discovered(self, actor: str) -> dict[str, Any]:
        """Databases in the connected AWS accounts and Azure subscriptions (read-only cloud API calls; nothing is
        stored). Each row says whether OPLIA can connect to it and, if so, pre-fills the database form."""
        env = self._env()
        scope = {"aws_regions": _json_list(env.get("OPLIA_FINOPS_AWS_REGIONS")),
                 "azure_subscriptions": _json_list(env.get("OPLIA_FINOPS_AZURE_SUBSCRIPTIONS"))}
        if self._discover is None or not (scope["aws_regions"] or scope["azure_subscriptions"]):
            return {"connected": False, **scope, "rows": [], "errors": [],
                    "how": ("No cloud is connected for discovery. Save AWS regions or Azure subscriptions in the AWS / "
                            "Azure forms above (OPLIA uses its own identity: IRSA / managed identity in a cluster, "
                            "`aws configure` / `az login` on a laptop), then press Discover.")}
        out = self._discover()
        registered = {}
        for e in self._databases(env):
            if isinstance(e, dict) and e.get("dsn_secret"):
                try:
                    host = urlsplit(self._secrets.get(str(e["dsn_secret"]))).hostname
                except Exception:
                    host = None
                if host:
                    registered[host.lower()] = str(e.get("name"))
        rows = [discovered_row(a, registered) for a in out.get("assets", [])]
        rows.sort(key=lambda r: (not r["connectable"], r["cloud"], r["region"], r["name"]))
        self._audit(actor, "connect_discovery", {"sources": out.get("sources", []), "found": len(rows),
                                                 "errors": [e.get("source") for e in out.get("errors", [])]})
        return {"connected": True, **scope, "rows": rows, "errors": out.get("errors", [])}

    # ------------------------------------------------------ integration settings
    def save_integration(self, name: str, body: Any, actor: str) -> dict[str, Any]:
        """Integrations → Settings…: an approver saves directly (no proposal), the same path as the forms below.

        Values are validated with every Settings rule; secrets go only to the configured secret store; the save is
        audited with the changed setting keys and the secret NAMES and store versions, never values."""
        try:
            change = self._settings.parse_direct(name, body)
        except SettingsError as exc:
            raise ConnectError(str(exc)) from None
        def apply() -> None:
            if change.values:
                self._settings.apply_direct(name, change.values, actor=actor)

        try:
            written = self._save_with_secrets(change.secrets, apply, actor=actor, connection=f"settings:{name}")
        finally:
            change.secrets.clear()
        self._audit(actor, "settings_saved", {
            "integration": name, "set": sorted(k for k, v in change.values.items() if v is not None),
            "unset": sorted(k for k, v in change.values.items() if v is None),
            "secrets": [{"name": w["name"], "version": w["version"]} for w in written],
            "reason": change.reason or None})
        return {"integration": name, "saved": sorted(change.values), "secrets": written,
                "status": self._settings.recheck(name)}

    # -------------------------------------------------------------------- AWS
    def _aws_input(self, body: Any) -> tuple[str, list[str], str, str]:
        body = _only(body, {"auth", "regions", "access_key_id", "secret_access_key"})
        auth = _text(body, "auth", "Credentials") or "default"
        if auth not in ("default", "access_key"):
            raise ConnectError("Credentials: default or access_key")
        regions = _list(body, "regions", "AWS regions")
        key_id = _text(body, "access_key_id", "Access key ID", pattern=_AWS_KEY_ID, max_len=128)
        key = _secret_in(body, "secret_access_key", "Secret access key")
        if auth == "default" and (key_id or key):
            raise ConnectError("An access key is only used with Credentials = access_key")
        if bool(key_id) != bool(key):
            raise ConnectError("Enter both the access key ID and the secret access key, "
                               "or neither to keep the saved key")
        return auth, regions, key_id, key

    def test_aws(self, body: Any, actor: str) -> dict[str, Any]:
        auth, regions, key_id, key = self._aws_input(body)
        self._settings.encode_values("aws", {"OPLIA_FINOPS_AWS_REGIONS": regions} if regions else {})
        if auth == "access_key" and not key_id:
            key_id, key = self._stored(AWS_KEY_ID_SECRET) or "", self._stored(AWS_SECRET_KEY_SECRET) or ""
            if not (key_id and key):
                raise ConnectError("No access key is saved yet: enter the access key ID and secret access key")
        result: dict[str, Any]
        try:
            sts = self._aws_session(key_id or None, key or None).client(
                "sts", region_name=(regions[0] if regions else "us-east-1"))
            ident = sts.get_caller_identity()
            result = {"ok": True, "account": ident.get("Account"), "arn": ident.get("Arn"), "error": None}
        except Exception as exc:
            result = {"ok": False, "account": None, "arn": None,
                      "error": _scrub(f"{type(exc).__name__}: {exc}", key, key_id)}
        self._audit(actor, "connect_test", {"connection": "aws", "auth": auth, "ok": result["ok"],
                                            "account": result["account"], "error": result["error"]})
        return result

    def save_aws(self, body: Any, actor: str) -> dict[str, Any]:
        auth, regions, key_id, key = self._aws_input(body)
        encoded = self._settings.encode_values(
            "aws", {"OPLIA_FINOPS_AWS_REGIONS": regions or None, "OPLIA_AWS_AUTH": auth})
        secrets: dict[str, str] = {}
        if auth == "access_key":
            if key_id:
                secrets = {AWS_KEY_ID_SECRET: key_id, AWS_SECRET_KEY_SECRET: key}
            elif not (self._present(AWS_KEY_ID_SECRET) and self._present(AWS_SECRET_KEY_SECRET)):
                raise ConnectError("No access key is saved yet: enter the access key ID and secret access key"
                                   + (f". {self.store_note()}" if self.store is None else ""))
        written = self._save_with_secrets(
            secrets, lambda: self._settings.apply_direct("aws", encoded, actor=actor), actor=actor, connection="aws")
        activate_cloud_credentials(self._secrets)
        self._audit(actor, "connect_saved", {"connection": "aws", "auth": auth, "regions": regions,
                                             "secrets": [{"name": w["name"], "version": w["version"]}
                                                         for w in written]})
        return {"saved": True, "secrets": written, "status": self.status()["aws"]}

    # ------------------------------------------------------------------ Azure
    def _azure_input(self, body: Any) -> tuple[str, str, str, str, list[str]]:
        body = _only(body, {"auth", "tenant_id", "client_id", "client_secret", "subscriptions"})
        auth = _text(body, "auth", "Credentials") or "default"
        if auth not in ("default", "service_principal"):
            raise ConnectError("Credentials: default or service_principal")
        tenant = _text(body, "tenant_id", "Tenant ID", max_len=36)
        client = _text(body, "client_id", "Client ID", max_len=36)
        secret = _secret_in(body, "client_secret", "Client secret")
        subs = _list(body, "subscriptions", "Azure subscription IDs")
        if auth == "default" and secret:
            raise ConnectError("A client secret is only used with Credentials = service_principal")
        return auth, tenant, client, secret, subs

    def _azure_cred(self, tenant: str, client: str, secret: str) -> Any:
        if self._azure_factory is not None:
            return self._azure_factory(tenant, client, secret)
        if tenant:
            from azure.identity import ClientSecretCredential

            return ClientSecretCredential(tenant, client, secret)
        from azure.identity import DefaultAzureCredential

        return DefaultAzureCredential()

    def test_azure(self, body: Any, actor: str) -> dict[str, Any]:
        auth, tenant, client, secret, subs = self._azure_input(body)
        self._settings.encode_values("azure", {
            "OPLIA_AZURE_AUTH": auth, "OPLIA_AZURE_TENANT_ID": tenant or None, "OPLIA_AZURE_CLIENT_ID": client or None,
            **({"OPLIA_FINOPS_AZURE_SUBSCRIPTIONS": subs} if subs else {})})
        if auth == "service_principal" and not secret:
            secret = self._stored(AZURE_CLIENT_SECRET) or ""
            if not secret:
                raise ConnectError("No client secret is saved yet: enter the client secret")
        checked: list[dict[str, Any]] = []
        error = None
        try:
            cred = self._azure_cred(tenant if auth == "service_principal" else "", client, secret)
            if not subs:
                cred.get_token("https://management.azure.com/.default")
            for s in subs:
                checked.append(_azure_get_subscription(cred, s, self._azure_http))
        except Exception as exc:
            error = _scrub(f"{type(exc).__name__}: {exc}", secret)
        ok = error is None
        self._audit(actor, "connect_test", {"connection": "azure", "auth": auth, "ok": ok,
                                            "subscriptions": [c["subscription"] for c in checked], "error": error})
        return {"ok": ok, "subscriptions": checked, "error": error}

    def save_azure(self, body: Any, actor: str) -> dict[str, Any]:
        auth, tenant, client, secret, subs = self._azure_input(body)
        encoded = self._settings.encode_values("azure", {
            "OPLIA_AZURE_AUTH": auth, "OPLIA_FINOPS_AZURE_SUBSCRIPTIONS": subs or None,
            "OPLIA_AZURE_TENANT_ID": tenant or None, "OPLIA_AZURE_CLIENT_ID": client or None})
        secrets: dict[str, str] = {}
        if auth == "service_principal":
            if secret:
                secrets = {AZURE_CLIENT_SECRET: secret}
            elif not self._present(AZURE_CLIENT_SECRET):
                raise ConnectError("No client secret is saved yet: enter the client secret"
                                   + (f". {self.store_note()}" if self.store is None else ""))
        written = self._save_with_secrets(
            secrets, lambda: self._settings.apply_direct("azure", encoded, actor=actor), actor=actor,
            connection="azure")
        activate_cloud_credentials(self._secrets)
        self._audit(actor, "connect_saved", {"connection": "azure", "auth": auth, "tenant_id": tenant or None,
                                             "client_id": client or None, "subscriptions": subs,
                                             "secrets": [{"name": w["name"], "version": w["version"]}
                                                         for w in written]})
        return {"saved": True, "secrets": written, "status": self.status()["azure"]}

    # -------------------------------------------------------------- databases
    _DB_FIELDS = frozenset({"name", "engine", "cloud", "role", "dr_of", "host", "port", "database", "username",
                            "password", "tls", "tls_ca_file", "description"})

    def _db_input(self, body: Any, name: str | None = None) -> tuple[dict[str, Any], str]:
        body = _only(body, self._DB_FIELDS)
        name = name or _text(body, "name", "Name", required=True, max_len=63)
        engine = _text(body, "engine", "Engine", required=True)
        if engine not in ENGINES:
            raise ConnectError(f"Engine: one of {', '.join(ENGINES)}")
        host = _text(body, "host", "Host", required=True, pattern=_HOST, max_len=253)
        port = body.get("port") or DEFAULT_PORTS[engine]
        if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
            raise ConnectError("Port: a number from 1 to 65535")
        tls = _text(body, "tls", "TLS", max_len=32)
        if tls not in TLS_OPTIONS[engine]:
            raise ConnectError(f"TLS: one of {', '.join(o or '(default)' for o in TLS_OPTIONS[engine])} for {engine}")
        tls_ca = _text(body, "tls_ca_file", "TLS CA file", pattern=re.compile(r"^/[A-Za-z0-9_./-]*$"), max_len=512)
        if tls_ca and engine != "mysql":
            raise ConnectError("TLS CA file: only used for MySQL (other engines use the system trust store)")
        entry = {"name": name, "engine": engine, "cloud": _text(body, "cloud", "Cloud", required=True),
                 "role": _text(body, "role", "Role", required=True),
                 "database": _text(body, "database", "Database", max_len=63) or None,
                 "dr_of": _text(body, "dr_of", "DR copy of", max_len=63) or None,
                 "description": _text(body, "description", "Description", max_len=200),
                 "connection": {"host": host, "port": port,
                                "username": _text(body, "username", "User", required=True, pattern=_USER,
                                                  max_len=128),
                                "tls": tls, "tls_ca_file": tls_ca}}
        return entry, _secret_in(body, "password", "Password")

    def _dsn_for(self, entry: dict[str, Any], password: str) -> str:
        c = entry["connection"]
        return build_dsn(entry["engine"], host=c["host"], port=c["port"], database=entry["database"],
                         username=c["username"], password=password, tls=c["tls"], tls_ca_file=c["tls_ca_file"])

    def _existing(self, name: str) -> dict[str, Any] | None:
        return next((e for e in self._databases() if isinstance(e, dict) and e.get("name") == name), None)

    def _password_for(self, entry: dict[str, Any], password: str) -> str:
        if password:
            return password
        old = self._existing(entry["name"])
        stored = self._stored(str(old.get("dsn_secret"))) if old else None
        if not stored:
            raise ConnectError("Password: required (no saved connection for this name yet)")
        return password_of(stored)

    def test_database(self, body: Any, actor: str) -> dict[str, Any]:
        entry, password = self._db_input(body)
        try:
            DatabaseSpec.model_validate({**entry, "dr_of": None, "dsn_secret": "x"})  # nosec B105 - a placeholder name
        except ValidationError as exc:
            raise ConnectError(_spec_error(exc)) from None
        dsn = self._dsn_for(entry, self._password_for(entry, password))
        result = probe(entry["engine"], dsn, self._db_connectors)
        result["error"] = _scrub(result["error"], password) if result["error"] else None
        self._audit(actor, "connect_test", {"connection": "database", "database": entry["name"],
                                            "engine": entry["engine"], "host": entry["connection"]["host"],
                                            "ok": result["ok"], "error": result["error"]})
        return result

    def save_database(self, name: str, body: Any, actor: str) -> dict[str, Any]:
        entry, password = self._db_input(body, name)
        if body.get("name") not in (None, name):
            raise ConnectError("Name: the name in the path and the body differ")
        old = self._existing(name)
        secret = str(old["dsn_secret"]) if old and old.get("dsn_secret") else db_secret_name(name)
        shared = any(isinstance(e, dict) and e.get("name") != name and e.get("dsn_secret") == secret
                     for e in self._databases())
        if shared and password:
            # another entry uses the same secret: writing it would change that database's connection too
            secret = db_secret_name(name)
        entry["dsn_secret"] = secret
        if old and old.get("pause_connectors"):   # not on the form: an edit keeps it
            entry["pause_connectors"] = old["pause_connectors"]
        others = [e for e in self._databases() if not (isinstance(e, dict) and e.get("name") == name)]
        new_list = [*others, {k: v for k, v in entry.items() if v not in (None, "")}]
        try:
            validate_registry([DatabaseSpec.model_validate(e) for e in new_list])
        except ValueError as exc:   # ValidationError is a ValueError
            raise ConnectError(_spec_error(exc)) from None
        encoded = self._settings.encode_values("databases", {"OPLIA_DATABASES": new_list})
        secrets: dict[str, str] = {}
        if password or (old is not None and self.store is not None and self._present(secret)):
            if self.store is None:
                raise ConnectError(f"{self.store_note()} For this database the variable is "
                                   f"OPLIA_SECRET_{secret.upper()} (format: "
                                   f"{self._dsn_for(entry, '<password>')}).")
            secrets = {secret: self._dsn_for(entry, self._password_for(entry, password))}
        elif not self._present(secret):
            raise ConnectError("Password: required" + (
                f". {self.store_note()} For this database the variable is OPLIA_SECRET_{secret.upper()} "
                f"(format: {self._dsn_for(entry, '<password>')})." if self.store is None else ""))
        written = self._save_with_secrets(
            secrets, lambda: self._settings.apply_direct("databases", encoded, actor=actor), actor=actor,
            connection=f"database:{name}")
        secrets.clear()
        self._audit(actor, "connect_saved", {"connection": "database", "database": name,
                                             "engine": entry["engine"], "host": entry["connection"]["host"],
                                             "created": old is None,
                                             "secrets": [{"name": w["name"], "version": w["version"]}
                                                         for w in written]})
        return {"saved": True, "secrets": written, "database": {k: v for k, v in entry.items() if k != "dsn_secret"}}

    def delete_database(self, name: str, actor: str) -> dict[str, Any]:
        old = self._existing(name)
        if old is None:
            raise LookupError(name)
        copies = [str(e.get("name")) for e in self._databases() if isinstance(e, dict) and e.get("dr_of") == name]
        if copies:
            raise ConnectError(f"{name} is the source of DR copies {', '.join(copies)}: remove or re-point them first")
        new_list = [e for e in self._databases() if not (isinstance(e, dict) and e.get("name") == name)]
        encoded = self._settings.encode_values("databases", {"OPLIA_DATABASES": new_list or None})
        self._settings.apply_direct("databases", encoded, actor=actor)
        secret = str(old.get("dsn_secret") or "")
        secret_deleted = False
        note = ""
        try:
            managed = secret == db_secret_name(name)
        except ConnectError:
            managed = False
        if self.store is not None and managed:
            try:
                self.store.delete(secret)
                secret_deleted = True
            except Exception as exc:
                note = f"the entry was removed, but deleting its secret failed ({type(exc).__name__})"
        elif secret:
            note = (f"secret {secret} was left in place (" + ("not created by the Connect screen"
                    if not managed else "the env provider cannot delete it") + ")")
        self._audit(actor, "connect_removed", {"connection": "database", "database": name, "secret": secret,
                                               "secret_deleted": secret_deleted})
        return {"removed": name, "secret_deleted": secret_deleted, "note": note}


def _json_list(raw: str | None) -> list[str]:
    import json

    try:
        v = json.loads(raw or "[]")
    except json.JSONDecodeError:
        return [p.strip() for p in (raw or "").split(",") if p.strip()]
    return [str(i) for i in v] if isinstance(v, list) else []


# Cloud engine names -> the OPLIA engine whose driver and checks are tested against it. Anything else is listed
# but not connectable, with the reason. (RDS engine values: describe_db_instances "Engine".)
_AWS_ENGINES = {"postgres": "postgres", "aurora-postgresql": "postgres", "mysql": "mysql",
                "aurora-mysql": "mysql", "oracle-ee": "oracle", "oracle-ee-cdb": "oracle", "oracle-se2": "oracle",
                "oracle-se2-cdb": "oracle", "sqlserver-ee": "sqlserver", "sqlserver-se": "sqlserver",
                "sqlserver-ex": "sqlserver", "sqlserver-web": "sqlserver"}
_AZURE_ENGINES = {"postgresql": "postgres", "mysql": "mysql", "azure-sql": "sqlserver",
                  "sql-managed-instance": "sqlserver"}
_NOT_CONNECTABLE = {
    "dynamodb": "DynamoDB has no SQL connection; OPLIA reads it through the AWS API only (DB assessment).",
    "mariadb": "MariaDB is not one of OPLIA's tested engines.",
    "redis": "OPLIA has no Redis driver for health or consistency checks; it is assessed through the cloud API.",
}
# TLS pre-filled for cloud databases (the managed services require or offer encrypted connections)
_CLOUD_TLS = {"postgres": "require", "sqlserver": "require"}


def discovered_row(a: dict[str, Any], registered: dict[str, str]) -> dict[str, Any]:
    """One discovered cloud database as the Connect screen shows it."""
    cloud, raw = str(a.get("cloud")), str(a.get("engine") or "")
    engine = (_AWS_ENGINES if cloud == "aws" else _AZURE_ENGINES).get(raw)
    host = a.get("endpoint")
    reason = None
    if engine is None:
        reason = _NOT_CONNECTABLE.get(raw) or (
            "Cosmos DB is not one of OPLIA's tested engines; it is assessed through the cloud API."
            if raw.startswith("cosmosdb") else f"{raw or 'this engine'} is not one of OPLIA's tested engines.")
    elif not host:
        reason = "the cloud API returned no endpoint (the database may still be creating, or stopped)"
    row = {"cloud": cloud, "region": a.get("region") or "", "scope": a.get("scope") or "", "kind": a.get("kind"),
           "name": a.get("name"), "resource_id": a.get("resource_id"), "cloud_engine": raw,
           "engine_version": a.get("engine_version"), "host": host, "port": a.get("port"),
           "port_source": a.get("port_source"), "connectable": reason is None, "reason": reason,
           "registered_as": registered.get(str(host).lower()) if host else None}
    if reason is None and engine is not None:
        row["prefill"] = {"engine": engine, "cloud": cloud, "host": host,
                          "port": a.get("port") or DEFAULT_PORTS[engine],
                          "tls": _CLOUD_TLS.get(engine, ""),
                          "name": re.sub(r"[^a-z0-9-]+", "-", str(a.get("name") or "").lower()).strip("-")[:60]
                          or engine,
                          "description": f"{cloud} {a.get('kind')} {a.get('name')} ({a.get('region') or ''})"[:200]}
    return row


def parse_settings_error(exc: Exception) -> str:
    return str(exc) if isinstance(exc, (ConnectError, SettingsError)) else type(exc).__name__
