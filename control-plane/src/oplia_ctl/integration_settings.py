"""Integration settings edited from the console, through the safety gate.

What can be edited
    Only the NON-secret settings listed in :data:`CATALOG` (regions, repository names, URLs, tenant IDs,
    ...). Bootstrap settings - the control-plane database URL, console sign-in (OIDC), environment,
    dry-run / approval switches, Vault's KV prefix and field - are deliberately not editable here:
    a wrong value could lock everyone out or redirect where secrets are read from.

Precedence (highest first)
    1. a setting applied from the console (stored in ``integration_settings``, non-secret values only);
    2. the process environment (``OPLIA_*`` variables, the ConfigMap in Kubernetes);
    3. the built-in default.
    Applied settings are written into the process environment at API start-up, before any settings
    object is built, so every module sees the same effective value. ``OPLIA_IGNORE_APPLIED_SETTINGS=true``
    is the break-glass switch: start without them.

When a change takes effect
    Immediately in the API process that executed it (the integration status check is re-run with the
    new values and returned). Workers, CronJobs and other API replicas read settings at start-up, so
    ``restart_required`` is always true and the console says so.

Secrets (write-only, Vault only)
    A secret value is never stored in the control-plane database, never returned by the API, never
    logged and never audited by value. When the change is proposed, each value is written to Vault at
    ``<kv_mount>/data/<kv_prefix>/_pending/<change-id>/<name>``; the proposal carries only the secret
    *names* and the change id. When the approved proposal executes, the value is copied to the normal
    path ``<kv_mount>/data/<kv_prefix>/<name>`` (the existing ``secret/data/coc/<name>`` paths) and the
    staged copy is destroyed; the audit log records the name and the new Vault version. Staged values
    of proposals that were rejected, expired, failed or only dry-run are destroyed by the next listing.
    Without Vault (``OPLIA_SECRET_PROVIDER=env``, e.g. a laptop) secrets cannot be saved: the API refuses
    and explains how to set ``OPLIA_SECRET_<NAME>`` instead. There is no other fallback.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import threading
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import DateTime, String, Text, delete, inspect, select
from sqlalchemy.orm import Mapped, Session, mapped_column, sessionmaker

from oplia_ctl.db import Base, make_engine, session_scope
from oplia_ctl.safety.models import ProposalRow, ProposalStatus
from oplia_ctl.secrets import _NAME_RE

ACTION_INTEGRATION_SETTINGS = "settings.integration"
IGNORE_ENV = "OPLIA_IGNORE_APPLIED_SETTINGS"
PENDING_DIR = "_pending"
MAX_BODY_BYTES = 128 * 1024
MAX_SECRET_LEN = 16 * 1024
_CTRL = re.compile(r"[\x00-\x1f\x7f]")

Kind = Literal["text", "url", "list", "bool", "choice", "json"]


class SettingsError(ValueError):
    """A change was refused. The message never contains a secret value."""


# ------------------------------------------------------------------------------------------ validators
# Each check receives one value (a list field: one entry) and whether this is a dev control plane, and raises
# SettingsError with a message that names what is wrong. The rules match the drivers that use the values, so
# a value accepted here is one the integration can actually start with.
Check = Callable[[str, bool], None]
_GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
# Google Cloud project ID: 6-30 characters, lowercase letters, digits and hyphens, starting with a letter and not
# ending with a hyphen (https://cloud.google.com/resource-manager/docs/creating-managing-projects)
_GCP_PROJECT_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_GCP_SCOPE_RE = re.compile(r"^(projects/[a-z][a-z0-9-]{4,28}[a-z0-9]|folders/\d{1,32}|organizations/\d{1,32})$")
# IBM account IDs go into API paths; letters, digits, '_' and '-' only (no format beyond that is enforced)
_IBM_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
# Vault paths, mounts, roles and namespaces: path segments of letters, digits, '_', '-', '.'
_VAULT_PATH_RE = re.compile(r"^(?!\.{1,2}(/|$))(?!.*/\.{1,2}(/|$))[A-Za-z0-9_.-]{1,128}(/[A-Za-z0-9_.-]{1,128}){0,7}$")
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def _fail(label: str, msg: str) -> None:
    raise SettingsError(f"{label}: {msg}")


def _aws_regions() -> frozenset[str]:
    """Every region in the installed botocore partition data (no hard-coded list).

    Pseudo-regions such as ``aws-global`` are excluded: only names matching their partition's region pattern."""
    from botocore.loaders import create_loader

    data = create_loader().load_data("partitions")
    out: set[str] = set()
    for p in data.get("partitions", []):
        pattern = re.compile(p.get("regionRegex", "^$"))
        out.update(r for r in p.get("regions", {}) if pattern.match(r))
    return frozenset(out)


def check_aws_region(v: str, dev: bool) -> None:
    regions = _aws_regions()
    if v not in regions:
        _fail("AWS regions", f"{v!r} is not an AWS region (e.g. us-east-1, ap-south-1; "
                             f"{len(regions)} regions are known to the installed AWS SDK)")


def check_guid(label: str) -> Check:
    def check(v: str, dev: bool) -> None:
        if not _GUID_RE.fullmatch(v):
            _fail(label, f"{v!r} is not a GUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)")
    return check


def check_regex(label: str, pattern: re.Pattern[str], expected: str) -> Check:
    def check(v: str, dev: bool) -> None:
        if not pattern.fullmatch(v):
            _fail(label, f"{v!r} is not valid: {expected}")
    return check


def check_url(label: str, *, schemes: tuple[str, ...] = ("https",), dev_http_loopback: bool = False,
              path_allowed: bool = True) -> Check:
    """An absolute URL with one of ``schemes`` and a host; no credentials in it.

    ``dev_http_loopback``: plain http is also accepted on a dev control plane, for localhost only."""
    def check(v: str, dev: bool) -> None:
        from urllib.parse import urlsplit

        try:
            u = urlsplit(v)
            host, _ = u.hostname, u.port  # .port raises ValueError for a bad port
        except ValueError:
            _fail(label, f"{v!r} is not a valid URL")
        allowed = list(schemes)
        if dev_http_loopback and dev and u.scheme == "http" and host in _LOOPBACK:
            allowed.append("http")
        if u.scheme not in allowed:
            extra = " (http only for localhost on a dev control plane)" if dev_http_loopback else ""
            _fail(label, f"must start with {' or '.join(s + '://' for s in schemes)}{extra}")
        if not host:
            _fail(label, "has no host name")
        if u.username or u.password:
            _fail(label, "must not contain a user name or password")
        if u.fragment:
            _fail(label, "must not contain a '#' fragment")
        if not path_allowed and (u.path not in ("", "/") or u.query):
            _fail(label, "must be the base URL only, without a path or query")
    return check


def check_choice_list(label: str, options: tuple[str, ...]) -> Check:
    def check(v: str, dev: bool) -> None:
        if v not in options:
            _fail(label, f"{v!r} must be one of {', '.join(options)}")
    return check


def _check_gitlab_project(v: str, dev: bool) -> None:
    from oplia_ctl.drivers.cicd.gitlab import _PROJECT_RE

    if not _PROJECT_RE.fullmatch(v):
        _fail("Project ID", "must be numeric or 'group/project'")


def _check_gitlab_ref(v: str, dev: bool) -> None:
    from oplia_ctl.drivers.cicd.gitlab import _REF_RE

    if not _REF_RE.fullmatch(v) or ".." in v:
        _fail("Branch (ref)", "letters, digits, '_', '.', '/' and '-' only, without '..'")


def _check_github_repo(v: str, dev: bool) -> None:
    from oplia_ctl.drivers.cicd.github import _REPO_RE

    if not _REPO_RE.fullmatch(v):
        _fail("Repository (owner/repo)", "must be 'owner/repo'")


def _check_github_event(label: str) -> Check:
    def check(v: str, dev: bool) -> None:
        from oplia_ctl.drivers.cicd.github import _EVENT_RE

        if not _EVENT_RE.fullmatch(v):
            _fail(label, "1-100 letters, digits, '_', '.' or '-'")
    return check


def _check_jenkins_job(v: str, dev: bool) -> None:
    from oplia_ctl.drivers.cicd.jenkins import job_path

    try:
        job_path(v)
    except ValueError as exc:
        _fail("Job path", str(exc))


def _check_dn(label: str) -> Check:
    def check(v: str, dev: bool) -> None:
        from oplia_ctl.identity.providers.ad import _DN

        if not _DN.fullmatch(v):
            _fail(label, "must be a distinguished name, e.g. CN=svc-oplia,OU=Service,DC=example,DC=com")
    return check


def _cross_github(env: dict[str, str], dev: bool) -> None:
    remediate = env.get("OPLIA_CICD__GITHUB_EVENT_TYPE") or "oplia-drift-remediation"
    destroy = env.get("OPLIA_CICD__GITHUB_DESTROY_EVENT_TYPE") or "oplia-ttl-destroy"
    if remediate == destroy:
        raise SettingsError("Remediation and TTL destroy event types must differ")


def _cross_ad(env: dict[str, str], dev: bool) -> None:
    url = env.get("OPLIA_IDENTITY_AD_URL", "")
    start_tls = env.get("OPLIA_IDENTITY_AD_START_TLS", "").strip().lower() in ("1", "true", "yes", "on")
    if url.startswith("ldap://") and not start_tls:
        raise SettingsError("LDAP URL: a plaintext ldap:// bind is refused; use ldaps:// or turn on StartTLS")


def _cross_azure(env: dict[str, str], dev: bool) -> None:
    if env.get("OPLIA_AZURE_AUTH") == "service_principal" and not (
            env.get("OPLIA_AZURE_TENANT_ID") and env.get("OPLIA_AZURE_CLIENT_ID")):
        raise SettingsError("Azure service principal: Tenant ID and Client ID are required")


def _cross_vault(env: dict[str, str], dev: bool) -> None:
    addr = env.get("OPLIA_VAULT_ADDR", "")
    insecure = env.get("OPLIA_VAULT_ALLOW_INSECURE_HTTP", "").strip().lower() in ("1", "true", "yes", "on")
    if addr.startswith("http://") and not insecure:
        raise SettingsError("Vault address: http:// also needs OPLIA_VAULT_ALLOW_INSECURE_HTTP=true "
                            "(local development only); use https://")


# ---------------------------------------------------------------------------------------------- catalog
@dataclass(frozen=True)
class FieldSpec:
    env: str
    label: str
    kind: Kind = "text"
    options: tuple[str, ...] = ()
    help: str = ""
    check: Check | None = None    # per value (per entry of a list); None = only the kind's own rules


@dataclass(frozen=True)
class IntegrationSpec:
    name: str
    category: str
    fields: tuple[FieldSpec, ...]
    # (env var holding the secret NAME - "" when the name is fixed -, default name). Not editable here.
    secret_names: tuple[tuple[str, str], ...] = ()
    note: str = ""
    # rules across fields, on the candidate effective environment
    cross: Callable[[dict[str, str], bool], None] | None = None


_ALERT_CHANNELS = FieldSpec("OPLIA_AIOPS_CHANNELS", "Alert channels (pagerduty, slack)", "list",
                            help="Which channels alerting sends to. Alerting is active only when OPLIA_AIOPS_"
                                 "CLUSTER_NAME or the DR stream is set.",
                            check=check_choice_list("Alert channels", ("pagerduty", "slack")))
_VAULT_PATH = "1-128 letters, digits, '_', '.' or '-' per path segment, no '.' or '..' segments"

CATALOG: dict[str, IntegrationSpec] = {s.name: s for s in [
    IntegrationSpec("aws", "cloud", (
        FieldSpec("OPLIA_FINOPS_AWS_REGIONS", "AWS regions", "list", help="One per line, e.g. ap-south-1",
                  check=check_aws_region),
        FieldSpec("OPLIA_AWS_AUTH", "Credentials", "choice", ("default", "access_key"),
                  help="default: IRSA / instance role / `aws configure`; access_key: the key in the secret store")),
        (("", "aws_access_key_id"), ("", "aws_secret_access_key")),
        note="Use the Connect screen to test and save AWS credentials."),
    IntegrationSpec("azure", "cloud", (
        FieldSpec("OPLIA_FINOPS_AZURE_SUBSCRIPTIONS", "Azure subscription IDs", "list",
                  help="One subscription ID (GUID) per line", check=check_guid("Azure subscription IDs")),
        FieldSpec("OPLIA_AZURE_AUTH", "Credentials", "choice", ("default", "service_principal"),
                  help="default: workload / managed identity / `az login`; service_principal: the fields below"),
        FieldSpec("OPLIA_AZURE_TENANT_ID", "Tenant ID (service principal)", check=check_guid("Tenant ID")),
        FieldSpec("OPLIA_AZURE_CLIENT_ID", "Client ID (service principal)", check=check_guid("Client ID"))),
        (("", "azure_client_secret"),), cross=_cross_azure,
        note="Use the Connect screen to test and save Azure credentials."),
    IntegrationSpec("gcp", "cloud", (
        FieldSpec("OPLIA_FINOPS_GCP_SCOPES", "GCP inventory scopes", "list",
                  help="projects/<id>, folders/<n> or organizations/<n>",
                  check=check_regex("GCP inventory scopes", _GCP_SCOPE_RE,
                                    "projects/<project-id>, folders/<number> or organizations/<number>")),
        FieldSpec("OPLIA_FINOPS_GCP_PROJECTS", "GCP projects (idle-disk detection)", "list",
                  check=check_regex("GCP projects", _GCP_PROJECT_RE,
                                    "a project ID: 6-30 lowercase letters, digits or hyphens, starting with a "
                                    "letter"))),
        note="Credentials come from workload identity / Application Default Credentials."),
    IntegrationSpec("ibm", "cloud", (FieldSpec(
        "OPLIA_FINOPS_IBM_ACCOUNT_ID", "IBM Cloud account ID",
        check=check_regex("IBM Cloud account ID", _IBM_ACCOUNT_RE, "letters, digits, '_' and '-' only")),),
                    (("OPLIA_FINOPS_IBM_API_KEY_SECRET", "ibm_cloud_api_key"),)),
    IntegrationSpec("github", "cicd", (
        FieldSpec("OPLIA_CICD__GITHUB_API_URL", "GitHub API URL", "url", check=check_url("GitHub API URL")),
        FieldSpec("OPLIA_CICD__GITHUB_REPOSITORY", "Repository (owner/repo)", check=_check_github_repo),
        FieldSpec("OPLIA_CICD__GITHUB_EVENT_TYPE", "Remediation event type",
                  check=_check_github_event("Remediation event type")),
        FieldSpec("OPLIA_CICD__GITHUB_DESTROY_EVENT_TYPE", "TTL destroy event type",
                  check=_check_github_event("TTL destroy event type"))),
        (("OPLIA_CICD__GITHUB_TOKEN_SECRET", "github_dispatch_token"),), cross=_cross_github),
    IntegrationSpec("gitlab", "cicd", (
        FieldSpec("OPLIA_CICD__GITLAB_URL", "GitLab URL", "url", check=check_url("GitLab URL")),
        FieldSpec("OPLIA_CICD__GITLAB_PROJECT_ID", "Project ID", check=_check_gitlab_project),
        FieldSpec("OPLIA_CICD__GITLAB_REF", "Branch (ref)", check=_check_gitlab_ref)),
        (("OPLIA_CICD__GITLAB_TRIGGER_TOKEN_SECRET", "gitlab_trigger_token"),)),
    IntegrationSpec("jenkins", "cicd", (
        FieldSpec("OPLIA_CICD__JENKINS_URL", "Jenkins URL", "url", check=check_url("Jenkins URL")),
        FieldSpec("OPLIA_CICD__JENKINS_JOB", "Job path", help="Folder path allowed, e.g. infra/force-remediate",
                  check=_check_jenkins_job)),
        (("OPLIA_CICD__JENKINS_USER_SECRET", "jenkins_user"),
         ("OPLIA_CICD__JENKINS_API_TOKEN_SECRET", "jenkins_api_token"))),
    IntegrationSpec("entra-id", "identity", (
        FieldSpec("OPLIA_IDENTITY_ENTRA_TENANT_ID", "Tenant ID", check=check_guid("Tenant ID")),
        FieldSpec("OPLIA_IDENTITY_ENTRA_CLIENT_ID", "Client (application) ID",
                  check=check_guid("Client (application) ID"))),
        (("OPLIA_IDENTITY_ENTRA_CLIENT_SECRET_NAME", "entra_client_secret"),)),
    IntegrationSpec("okta", "identity", (FieldSpec(
        "OPLIA_IDENTITY_OKTA_ORG_URL", "Okta org URL", "url",
        check=check_url("Okta org URL", path_allowed=False)),),
                    (("OPLIA_IDENTITY_OKTA_TOKEN_SECRET_NAME", "okta_api_token"),)),
    IntegrationSpec("active-directory", "identity", (
        FieldSpec("OPLIA_IDENTITY_AD_URL", "LDAP URL", "url", help="ldaps://dc.example.com:636",
                  check=check_url("LDAP URL", schemes=("ldaps", "ldap"), path_allowed=False)),
        FieldSpec("OPLIA_IDENTITY_AD_BIND_DN", "Bind DN", check=_check_dn("Bind DN")),
        FieldSpec("OPLIA_IDENTITY_AD_BASE_DN", "Base DN", check=_check_dn("Base DN")),
        FieldSpec("OPLIA_IDENTITY_AD_START_TLS", "Use StartTLS (for ldap://)", "bool")),
        (("OPLIA_IDENTITY_AD_PASSWORD_SECRET_NAME", "ad_bind_password"),), cross=_cross_ad),
    IntegrationSpec("slack", "alerting", (_ALERT_CHANNELS,),
                    (("OPLIA_AIOPS_SLACK_WEBHOOK_SECRET", "slack_webhook_url"),)),
    IntegrationSpec("pagerduty", "alerting", (
        _ALERT_CHANNELS, FieldSpec("OPLIA_AIOPS_PAGERDUTY_EVENTS_URL", "Events API URL", "url",
                                   check=check_url("Events API URL"))),
        (("OPLIA_AIOPS_PAGERDUTY_ROUTING_KEY_SECRET", "pagerduty_routing_key"),)),
    IntegrationSpec("siem", "alerting", (
        FieldSpec("OPLIA_SOAR_SIEM_ENDPOINT", "SIEM endpoint", "url", check=check_url("SIEM endpoint")),
        FieldSpec("OPLIA_SOAR_SIEM_FORMAT", "Format", "choice", ("generic", "splunk_hec"))),
        (("OPLIA_SOAR_SIEM_TOKEN_SECRET", "siem_token"),)),
    IntegrationSpec("vault", "secrets", (
        FieldSpec("OPLIA_SECRET_PROVIDER", "Secret provider", "choice",
                  ("env", "vault", "aws-secrets-manager", "azure-key-vault"),
                  help="prod refuses env; the cloud stores are set up with OPLIA_AWS_SM_* / OPLIA_AZURE_KV_*"),
        FieldSpec("OPLIA_VAULT_ADDR", "Vault address", "url",
                  check=check_url("Vault address", dev_http_loopback=True, path_allowed=False)),
        FieldSpec("OPLIA_VAULT_NAMESPACE", "Namespace (Enterprise / HCP)",
                  check=check_regex("Namespace", _VAULT_PATH_RE, _VAULT_PATH)),
        FieldSpec("OPLIA_VAULT_AUTH_METHOD", "Auth method", "choice", ("kubernetes", "approle")),
        FieldSpec("OPLIA_VAULT_KUBERNETES_MOUNT", "Kubernetes auth mount",
                  check=check_regex("Kubernetes auth mount", _VAULT_PATH_RE, _VAULT_PATH)),
        FieldSpec("OPLIA_VAULT_KUBERNETES_ROLE", "Kubernetes auth role",
                  check=check_regex("Kubernetes auth role", _VAULT_PATH_RE, _VAULT_PATH)),
        FieldSpec("OPLIA_VAULT_APPROLE_MOUNT", "AppRole mount",
                  check=check_regex("AppRole mount", _VAULT_PATH_RE, _VAULT_PATH)),
        FieldSpec("OPLIA_VAULT_KV_MOUNT", "KV v2 mount",
                  check=check_regex("KV v2 mount", _VAULT_PATH_RE, _VAULT_PATH))),
        note="The KV prefix (coc) and field are fixed: changing them would move every secret path.",
        cross=_cross_vault),
    IntegrationSpec("databases", "databases", (
        FieldSpec("OPLIA_DATABASES", "Databases (JSON list)", "json",
                  help="Same format as OPLIA_DATABASES; each entry names its DSN secret in dsn_secret"),),
        note="DSN secrets are the dsn_secret names of the entries."),
]}

_ALL_KEYS = {f.env for s in CATALOG.values() for f in s.fields}


# ---------------------------------------------------------------------------------------------- storage
class IntegrationSettingRow(Base):
    """One applied, non-secret setting. Never holds a secret value."""

    __tablename__ = "integration_settings"

    env_key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value: Mapped[str] = mapped_column(Text)
    integration: Mapped[str] = mapped_column(String(64), index=True)
    change_id: Mapped[str] = mapped_column(String(36))
    requested_by: Mapped[str] = mapped_column(String(256))
    applied_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


_ENV_LOCK = threading.RLock()
# The environment as the process started, before applied settings were written into it.
_BASE_ENV: dict[str, str] | None = None


def base_environment() -> dict[str, str]:
    return dict(_BASE_ENV) if _BASE_ENV is not None else dict(os.environ)


def load_applied(sf: sessionmaker[Session]) -> dict[str, str]:
    with session_scope(sf) as s:
        bind = s.get_bind()
        if not inspect(bind).has_table(IntegrationSettingRow.__tablename__):
            return {}
        return {r.env_key: r.value for r in s.execute(select(IntegrationSettingRow)).scalars()
                if r.env_key in _ALL_KEYS}


def apply_persisted_overrides(database_url: str) -> int:
    """Called once at API start-up, before settings are built. Returns how many settings were applied."""
    global _BASE_ENV
    with _ENV_LOCK:
        if _BASE_ENV is None:
            _BASE_ENV = dict(os.environ)
        if os.environ.get(IGNORE_ENV, "").lower() in ("1", "true", "yes"):
            return 0
        if database_url.startswith("sqlite:///") and not database_url.startswith("sqlite:///:memory:"):
            if not os.path.exists(database_url[len("sqlite:///"):].split("?", 1)[0]):
                return 0  # no control-plane database yet (nothing applied); never create one here
        engine = make_engine(database_url)
        try:
            applied = load_applied(sessionmaker(bind=engine))
        finally:
            engine.dispose()
        os.environ.update(applied)
        return len(applied)


@contextmanager
def _environment(env: dict[str, str]) -> Iterator[None]:
    """Temporarily replace the process environment (under a lock) to validate a candidate configuration."""
    with _ENV_LOCK:
        saved = dict(os.environ)
        try:
            os.environ.clear()
            os.environ.update(env)
            yield
        finally:
            os.environ.clear()
            os.environ.update(saved)


# ------------------------------------------------------------------------------------- value handling
def _encode(spec: FieldSpec, value: Any, *, dev: bool) -> str:
    """Validate a submitted value and encode it as the environment string pydantic-settings parses."""
    def text(v: Any, what: str) -> str:
        if not isinstance(v, str):
            raise SettingsError(f"{what}: must be text")
        out = str(v).strip()
        if len(out) > 512 or _CTRL.search(out):
            raise SettingsError(f"{what}: at most 512 characters, no line breaks or control characters")
        return out

    if spec.kind == "bool":
        if not isinstance(value, bool):
            raise SettingsError(f"{spec.label}: must be true or false")
        return "true" if value else "false"
    if spec.kind == "list":
        if not isinstance(value, list) or len(value) > 100:
            raise SettingsError(f"{spec.label}: must be a list of at most 100 entries")
        items = [text(v, spec.label) for v in value]
        if any(not i for i in items):
            raise SettingsError(f"{spec.label}: empty entries are not allowed")
        if len(set(items)) != len(items):
            raise SettingsError(f"{spec.label}: duplicate entries")
        if spec.check is not None:
            for i in items:
                spec.check(i, dev)
        return json.dumps(items)
    if spec.kind == "json":
        encoded = json.dumps(value, separators=(",", ":"))
        if len(encoded) > 64 * 1024:
            raise SettingsError(f"{spec.label}: larger than 64 KiB")
        return encoded
    v = text(value, spec.label)
    if spec.kind == "choice" and v not in spec.options:
        raise SettingsError(f"{spec.label}: must be one of {', '.join(spec.options)}")
    if spec.kind == "url" and spec.check is None:  # every url field has a check; refuse rather than accept
        raise SettingsError(f"{spec.label}: no URL rule is defined for this field")
    if v and spec.check is not None:  # an empty text value means "not set"; the drivers treat it the same way
        spec.check(v, dev)
    return v


def revalidate_encoded(spec: FieldSpec, raw: str, dev: bool) -> None:
    """Check a value as stored in a proposal payload (the encoded environment string) with the same rules.

    Used when an approved proposal executes, so a value accepted before these rules existed, or tampered
    with, is refused and nothing is changed."""
    if spec.kind in ("list", "json"):
        try:
            decoded = json.loads(raw)
        except json.JSONDecodeError:
            raise SettingsError(f"{spec.label}: stored value is not valid JSON") from None
    elif spec.kind == "bool":
        if raw not in ("true", "false"):
            raise SettingsError(f"{spec.label}: stored value must be true or false")
        decoded = raw == "true"
    else:
        decoded = raw
    if _encode(spec, decoded, dev=dev) != raw:
        raise SettingsError(f"{spec.label}: stored value is not in canonical form")


def _decode(spec: FieldSpec, raw: str | None) -> Any:
    if raw is None:
        return None
    if spec.kind == "bool":
        return raw.strip().lower() in ("1", "true", "yes", "on")
    if spec.kind in ("list", "json"):
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return [p.strip() for p in raw.split(",") if p.strip()] if spec.kind == "list" else raw
    return raw


def _validate_configuration(env: dict[str, str]) -> None:
    """Build every settings object from a candidate environment; refuse anything that would not start."""
    from pydantic import ValidationError

    from oplia_ctl.aiops.config import AIOpsSettings
    from oplia_ctl.cloud.credentials import CloudCredentialSettings
    from oplia_ctl.config import Settings
    from oplia_ctl.databases.config import DatabaseSettings
    from oplia_ctl.finops.config import FinOpsSettings
    from oplia_ctl.identity.config import IdentitySettings
    from oplia_ctl.soar.exporter import SOARSettings
    from oplia_ctl.vault import VaultSettings

    with _environment(env):
        try:
            settings = Settings()
            for cls in (FinOpsSettings, IdentitySettings, AIOpsSettings, SOARSettings, DatabaseSettings, VaultSettings,
                        CloudCredentialSettings):
                cls()
            settings.assert_production_safe()
        except ValidationError as exc:
            msgs = [f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()]
            raise SettingsError("the configuration would not load: " + "; ".join(msgs)[:600]) from None
        except RuntimeError as exc:
            raise SettingsError(f"refused: {exc}"[:600]) from None


# --------------------------------------------------------------------------------------------- service
@dataclass
class ParsedChange:
    integration: str
    values: dict[str, str | None]          # env key -> encoded value, None = remove the applied setting
    secrets: dict[str, str] = field(repr=False)  # name -> value (never stored, never logged)
    reason: str = ""


class IntegrationSettingsService:
    def __init__(self, sf: sessionmaker[Session], *, environment: str, secrets: Any,
                 recheck: Callable[[str], dict[str, Any] | None] | None = None,
                 on_applied: Callable[[], None] | None = None,
                 clock: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
        self._sf = sf
        self._clock = clock
        self._dev = environment == "dev"
        self._secrets = secrets
        self._recheck = recheck
        self._on_applied = on_applied

    # ----------------------------------------------------------------- vault
    @property
    def _vault(self) -> Any | None:
        """The Vault client and settings when secrets live in Vault; None otherwise."""
        client = getattr(self._secrets, "client", None)
        s = getattr(self._secrets, "_s", None)
        if client is None or s is None or not hasattr(client, "write_kv"):
            return None
        return client

    def _vs(self) -> Any:
        return self._secrets._s  # VaultSettings of the provider

    def vault_note(self) -> str:
        if self._vault is not None:
            return ""
        store = getattr(self._secrets, "kind", "")
        if store in ("aws-secrets-manager", "azure-key-vault"):
            where = self._secrets.describe()
            return ("This screen stages secrets in Vault while a change waits for approval; this control plane "
                    f"uses {where}. Save AWS, Azure and database credentials on the Connect screen. Store other "
                    "integration secrets in that store under the secret names shown here, then restart the API "
                    "and workers.")
        return ("Secrets cannot be saved from the console: this control plane does not use Vault "
                "(OPLIA_SECRET_PROVIDER=env). Set each secret as an environment variable named "
                "OPLIA_SECRET_<NAME> (upper case, e.g. OPLIA_SECRET_SLACK_WEBHOOK_URL) for the API and "
                "workers, then restart them.")

    # ------------------------------------------------------------- reading
    def _applied(self) -> dict[str, str]:
        return load_applied(self._sf)

    def _effective_env(self, applied: dict[str, str] | None = None) -> dict[str, str]:
        env = base_environment()
        env.update(self._applied() if applied is None else applied)
        return env

    def effective_env(self) -> dict[str, str]:
        """The environment as the API sees it: process environment overlaid with console-applied settings."""
        return self._effective_env()

    def secret_names(self, name: str, env: dict[str, str] | None = None) -> list[str]:
        spec = CATALOG[name]
        env = self._effective_env() if env is None else env
        if name == "databases":
            raw = env.get("OPLIA_DATABASES")
            try:
                entries = json.loads(raw) if raw else []
            except json.JSONDecodeError:
                entries = []
            return sorted({str(e.get("dsn_secret")) for e in entries if isinstance(e, dict) and e.get("dsn_secret")})
        return [(env.get(k) if k else None) or default for k, default in spec.secret_names]

    def _present(self, secret: str) -> bool:
        try:
            return bool(self._secrets.get(secret))
        except Exception:  # missing, invalid name or backend error: not usable
            return False

    def describe_all(self) -> dict[str, Any]:
        self.purge_stale_staging()
        applied = self._applied()
        base = base_environment()
        env = self._effective_env(applied)
        out = []
        for spec in CATALOG.values():
            fields = []
            for f in spec.fields:
                if f.env in applied:
                    raw, source = applied[f.env], "applied"
                elif f.env in base:
                    raw, source = base[f.env], "environment"
                else:
                    raw, source = None, "default"
                fields.append({"key": f.env, "label": f.label, "kind": f.kind, "options": list(f.options),
                               "help": f.help, "value": _decode(f, raw), "source": source})
            present = [{"name": n, "present": self._present(n)} for n in self.secret_names(spec.name, env)]
            out.append({"name": spec.name, "category": spec.category, "note": spec.note, "fields": fields,
                        "secrets": present})
        return {"integrations": out, "secrets_writable": self._vault is not None, "vault_note": self.vault_note(),
                "restart_required": True,
                "precedence": "applied in the console > environment variable > built-in default"}

    # ------------------------------------------------------------- parsing
    def parse(self, name: str, body: Any) -> ParsedChange:
        """Validate a request body. Error messages name fields, never echo secret values."""
        spec = CATALOG.get(name)
        if spec is None:
            raise LookupError(name)
        if not isinstance(body, dict):
            raise SettingsError("body must be a JSON object")
        unknown = set(body) - {"values", "secrets", "reason"}
        if unknown:
            raise SettingsError(f"unknown field(s): {', '.join(sorted(unknown))}")
        reason = body.get("reason")
        if not isinstance(reason, str) or not (10 <= len(reason.strip()) <= 1000):
            raise SettingsError("reason: 10 to 1000 characters")
        values_in = body.get("values") or {}
        secrets_in = body.get("secrets") or {}
        if not isinstance(values_in, dict) or not isinstance(secrets_in, dict):
            raise SettingsError("values and secrets must be objects")
        fields = {f.env: f for f in spec.fields}
        values: dict[str, str | None] = {}
        for key, v in values_in.items():
            if key not in fields:
                raise SettingsError(f"{key} is not an editable setting of {name}")
            values[key] = None if v is None else _encode(fields[key], v, dev=self._dev)
        allowed = set(self.secret_names(name, self._candidate_env(values)))
        secrets: dict[str, str] = {}
        for sname, v in secrets_in.items():
            if not isinstance(sname, str) or not _NAME_RE.fullmatch(sname) or sname not in allowed:
                raise SettingsError(f"secret {sname!r} is not a secret of {name} "
                                    f"(allowed: {', '.join(sorted(allowed)) or 'none'})")
            if not isinstance(v, str) or not v.strip() or len(v) > MAX_SECRET_LEN or "\x00" in v:
                raise SettingsError(f"secret {sname}: must be non-empty text up to {MAX_SECRET_LEN} characters")
            secrets[sname] = v
        if not values and not secrets:
            raise SettingsError("nothing to change")
        if secrets and self._vault is None:
            raise SettingsError(self.vault_note())
        candidate = self._candidate_env(values)
        if spec.cross is not None:
            spec.cross(candidate, self._dev)
        _validate_configuration(candidate)
        return ParsedChange(name, values, secrets, reason.strip())

    def parse_direct(self, name: str, body: Any) -> ParsedChange:
        """Validate a direct save (the Settings and Connect screens: an approver saves, no proposal).

        Same rules as :meth:`parse`, except the reason is optional and secrets are not tied to Vault: the caller
        writes them to the configured secret store (AWS Secrets Manager, Azure Key Vault or Vault)."""
        spec = CATALOG.get(name)
        if spec is None:
            raise LookupError(name)
        if not isinstance(body, dict):
            raise SettingsError("body must be a JSON object")
        unknown = set(body) - {"values", "secrets", "reason"}
        if unknown:
            raise SettingsError(f"unknown field(s): {', '.join(sorted(unknown))}")
        reason = body.get("reason") or ""
        if not isinstance(reason, str) or len(reason) > 1000:
            raise SettingsError("reason: up to 1000 characters")
        values_in = body.get("values") or {}
        secrets_in = body.get("secrets") or {}
        if not isinstance(values_in, dict) or not isinstance(secrets_in, dict):
            raise SettingsError("values and secrets must be objects")
        values = self.encode_values(name, values_in)
        allowed = set(self.secret_names(name, self._candidate_env(values)))
        secrets: dict[str, str] = {}
        for sname, v in secrets_in.items():
            if not isinstance(sname, str) or not _NAME_RE.fullmatch(sname) or sname not in allowed:
                raise SettingsError(f"secret {sname!r} is not a secret of {name} "
                                    f"(allowed: {', '.join(sorted(allowed)) or 'none'})")
            if not isinstance(v, str) or not v.strip() or len(v) > MAX_SECRET_LEN or "\x00" in v:
                raise SettingsError(f"secret {sname}: must be non-empty text up to {MAX_SECRET_LEN} characters")
            secrets[sname] = v
        if not values and not secrets:
            raise SettingsError("nothing to change")
        return ParsedChange(name, values, secrets, reason.strip())

    def _candidate_env(self, values: dict[str, str | None]) -> dict[str, str]:
        applied = self._applied()
        for k, v in values.items():
            if v is None:
                applied.pop(k, None)
            else:
                applied[k] = v
        return self._effective_env(applied)

    # ------------------------------------------------------------- proposing
    def payload(self, change: ParsedChange, change_id: str, requested_by: str) -> dict[str, Any]:
        return {"integration": change.integration, "change_id": change_id, "requested_by": requested_by,
                "set": {k: v for k, v in change.values.items() if v is not None},
                "unset": sorted(k for k, v in change.values.items() if v is None),
                "secret_names": sorted(change.secrets)}

    def _pending_path(self, change_id: str, name: str = "") -> str:
        p = f"{self._vs().kv_prefix}/{PENDING_DIR}/{change_id}"
        return f"{p}/{name}" if name else p

    def stage_secrets(self, change_id: str, secrets: dict[str, str]) -> None:
        client = self._vault
        if client is None:
            raise SettingsError(self.vault_note())
        field_name = self._vs().kv_field
        for name, value in secrets.items():
            client.write_kv(self._pending_path(change_id, name), {field_name: value})

    def destroy_staging(self, change_id: str) -> None:
        client = self._vault
        if client is None:
            return
        from urllib.parse import quote

        from oplia_ctl.vault import VaultError

        mount = self._vs().kv_mount
        try:
            listed = client.request("LIST", f"/v1/{quote(mount)}/metadata/{quote(self._pending_path(change_id))}/")
            names = [k for k in (listed.get("data") or {}).get("keys", []) if not k.endswith("/")]
        except VaultError as exc:
            if exc.status == 404:
                return
            raise
        for n in names:
            client.request("DELETE", f"/v1/{quote(mount)}/metadata/{quote(self._pending_path(change_id, n))}")

    def purge_stale_staging(self) -> int:
        """Destroy staged secrets whose proposal is finished without applying them, or that have no proposal."""
        client = self._vault
        if client is None:
            return 0
        from urllib.parse import quote

        from oplia_ctl.vault import VaultError

        try:
            listed = client.request(
                "LIST", f"/v1/{quote(self._vs().kv_mount)}/metadata/{quote(self._vs().kv_prefix)}/{PENDING_DIR}/")
        except VaultError as exc:
            if exc.status == 404:
                return 0
            raise
        change_ids = [k.rstrip("/") for k in (listed.get("data") or {}).get("keys", []) if k.endswith("/")]
        if not change_ids:
            return 0
        live: set[str] = set()
        now = self._clock()
        with session_scope(self._sf) as s:
            rows = s.execute(select(ProposalRow).where(
                ProposalRow.action_type == ACTION_INTEGRATION_SETTINGS)).scalars()
            for r in rows:
                cid = json.loads(r.payload_json).get("change_id")
                expires = r.expires_at if r.expires_at.tzinfo else r.expires_at.replace(tzinfo=UTC)
                waiting = r.status in (ProposalStatus.PENDING.value, ProposalStatus.APPROVED.value) and expires > now
                if r.status == ProposalStatus.EXECUTING.value or waiting:
                    live.add(cid)
        purged = 0
        for cid in change_ids:
            if cid not in live:
                self.destroy_staging(cid)
                purged += 1
        return purged

    # ------------------------------------------------------------- applying
    def apply(self, payload: dict[str, Any]) -> dict[str, Any]:
        name = payload["integration"]
        if name not in CATALOG:
            raise SettingsError(f"unknown integration {name}")
        keys = {f.env for f in CATALOG[name].fields}
        sets: dict[str, str] = payload.get("set") or {}
        unsets: list[str] = payload.get("unset") or []
        if not set(sets) | set(unsets) <= keys:
            raise SettingsError("payload names a setting that is not editable for this integration")
        values: dict[str, str | None] = {**sets, **{k: None for k in unsets}}
        # validated again before anything is written: the rules may be newer than the proposal, and other
        # settings may have changed since it was made. A refusal here changes nothing.
        fields = {f.env: f for f in CATALOG[name].fields}
        for k, raw in sets.items():
            if not isinstance(raw, str):
                raise SettingsError(f"{fields[k].label}: stored value must be text; nothing was changed")
            try:
                revalidate_encoded(fields[k], raw, self._dev)
            except SettingsError as exc:
                raise SettingsError(f"{exc}; nothing was changed") from None
        candidate = self._candidate_env(values)
        try:
            if CATALOG[name].cross is not None:
                CATALOG[name].cross(candidate, self._dev)  # type: ignore[misc]
            _validate_configuration(candidate)
        except SettingsError as exc:
            raise SettingsError(f"{exc}; nothing was changed") from None
        change_id = payload["change_id"]
        secret_names: list[str] = payload.get("secret_names") or []
        written: list[dict[str, Any]] = []
        if secret_names:
            client = self._vault
            if client is None:
                raise SettingsError(self.vault_note())
            vs = self._vs()
            staged: dict[str, str] = {}
            from oplia_ctl.vault import VaultError

            for n in secret_names:  # read all first: nothing is changed unless every value is staged
                try:
                    v = client.read_kv(self._pending_path(change_id, n)).get(vs.kv_field)
                except VaultError as exc:
                    if exc.status != 404:
                        raise
                    v = None
                if not isinstance(v, str) or not v:
                    raise SettingsError(f"staged value for secret {n} is missing in Vault; nothing was changed")
                staged[n] = v
            for n, v in staged.items():
                version = client.write_kv(f"{vs.kv_prefix}/{n}", {vs.kv_field: v})
                written.append({"secret": n, "vault_version": version})
                invalidate = getattr(self._secrets, "invalidate", None)
                if invalidate is not None:
                    invalidate(n)
            staged.clear()
            self.destroy_staging(change_id)
        self._store_values(name, sets, unsets, change_id, str(payload.get("requested_by", "")))
        status = self._recheck(name) if self._recheck is not None else None
        return {"integration": name, "applied": sorted(sets), "removed": sorted(unsets), "secrets": written,
                "restart_required": True,
                "restart_note": "workers, CronJobs and other API replicas use the new settings after a restart",
                "status": status}

    def _store_values(self, name: str, sets: dict[str, str], unsets: list[str], change_id: str,
                      requested_by: str) -> None:
        """Persist validated, encoded values; this API process uses them at once (then ``on_applied``)."""
        now = datetime.now(UTC)
        with session_scope(self._sf) as s:
            for k in unsets:
                s.execute(delete(IntegrationSettingRow).where(IntegrationSettingRow.env_key == k))
            for k, v in sets.items():
                row = s.get(IntegrationSettingRow, k)
                if row is None:
                    s.add(IntegrationSettingRow(env_key=k, value=v, integration=name, change_id=change_id,
                                                requested_by=requested_by, applied_at=now))
                else:
                    row.value, row.integration, row.change_id = v, name, change_id
                    row.requested_by, row.applied_at = requested_by, now
        global _BASE_ENV
        with _ENV_LOCK:  # this API process uses the new values immediately
            if _BASE_ENV is None:  # first change in a process started without apply_persisted_overrides
                _BASE_ENV = dict(os.environ)
            base = base_environment()
            for k in unsets:
                if k in base:
                    os.environ[k] = base[k]
                else:
                    os.environ.pop(k, None)
            os.environ.update(sets)
        if self._on_applied is not None:
            self._on_applied()

    def encode_values(self, name: str, values: dict[str, Any]) -> dict[str, str | None]:
        """Validate submitted values of one integration (``None`` = remove the applied value) with every rule
        the gated flow uses, including the cross-field rules and a full configuration load."""
        spec = CATALOG.get(name)
        if spec is None:
            raise LookupError(name)
        fields = {f.env: f for f in spec.fields}
        out: dict[str, str | None] = {}
        for key, v in values.items():
            if key not in fields:
                raise SettingsError(f"{key} is not an editable setting of {name}")
            out[key] = None if v is None else _encode(fields[key], v, dev=self._dev)
        candidate = self._candidate_env(out)
        if spec.cross is not None:
            spec.cross(candidate, self._dev)
        _validate_configuration(candidate)
        return out

    def recheck(self, name: str) -> dict[str, Any] | None:
        """The integration's live status after a save (None when no status checker is wired)."""
        try:
            return self._recheck(name) if self._recheck is not None else None
        except Exception as exc:
            return {"status": "error", "detail": type(exc).__name__}

    def apply_direct(self, name: str, encoded: dict[str, str | None], *, actor: str) -> list[str]:
        """Apply already-validated values without a proposal (the Connect screen: an approver saves directly,
        every save is audited by the caller). Returns the keys that changed."""
        sets = {k: v for k, v in encoded.items() if v is not None}
        unsets = sorted(k for k, v in encoded.items() if v is None)
        self._store_values(name, sets, unsets, str(uuid.uuid4()), actor)
        return sorted(encoded)


class IntegrationSettingsExecutor:
    """Safety-gate executor for ``settings.integration`` proposals."""

    def __init__(self, service: IntegrationSettingsService) -> None:
        self._svc = service

    def describe(self, payload: dict[str, Any]) -> str:
        parts = [f"integration {payload.get('integration')}"]
        if payload.get("set"):
            parts.append("set " + ", ".join(f"{k}={v}" for k, v in sorted(payload["set"].items())))
        if payload.get("unset"):
            parts.append("remove applied " + ", ".join(payload["unset"]))
        if payload.get("secret_names"):
            parts.append("write secret(s) to Vault: " + ", ".join(payload["secret_names"]))
        return "would " + "; ".join(parts)

    def __call__(self, payload: dict[str, Any]) -> dict[str, Any]:
        # Settings are now saved directly by an approver (Integrations and Connect screens, audited). A proposal
        # raised before that change ends FAILED here with a clear message; nothing is written and its staged
        # Vault secrets are destroyed.
        change_id = payload.get("change_id")
        if isinstance(change_id, str):
            with contextlib.suppress(Exception):  # best effort; purge_stale_staging retries
                self._svc.destroy_staging(change_id)
        raise SettingsError("integration settings are no longer changed by proposal: an approver saves them "
                            "directly on the Integrations or Connect screen (audited); nothing was changed")


def new_change_id() -> str:
    return str(uuid.uuid4())
