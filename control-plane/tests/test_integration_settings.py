"""Integration settings edited from the console: an approver saves directly (audited, no proposal); non-secret
values in the DB, secrets only in the configured secret store."""

from __future__ import annotations

import json
import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

import oplia_ctl.integration_settings as isettings
from oplia_ctl.api import create_app
from oplia_ctl.auth import OIDCVerifier
from oplia_ctl.connect import ConnectService
from oplia_ctl.integration_settings import (
    ACTION_INTEGRATION_SETTINGS,
    RETIRED_SETTINGS_MESSAGE,
    IntegrationSettingRow,
    IntegrationSettingsService,
    destroy_staged_for,
)
from oplia_ctl.safety.retired import RetiredActionExecutor
from oplia_ctl.secrets import SecretNotFoundError, StaticSecretProvider
from oplia_ctl.vault import VaultClient, VaultError, VaultSecretProvider, VaultSettings
from tests.test_api import AUD, ISS, KEY, SECRETS, bearer
from tests.test_vault import POLICY_DIR, approle, bao, needs_vault, root  # noqa: F401 - bao is a fixture

SECRET = "xoxb-THIS-MUST-NEVER-BE-STORED-0001"  # test value whose absence is asserted


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    saved = dict(os.environ)
    for k in list(os.environ):
        if k.startswith("OPLIA_") and k != "OPLIA_TEST_DATABASE_URL" and not k.startswith("OPLIA_TEST_"):
            monkeypatch.delenv(k)
    monkeypatch.setattr(isettings, "_BASE_ENV", None)
    yield
    os.environ.clear()
    os.environ.update(saved)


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


class FakeKV:
    """In-memory KV v2 with the parts of the Vault API the settings service uses."""

    def __init__(self):
        self.data: dict[str, dict[str, str]] = {}
        self.versions: dict[str, int] = {}

    def write_kv(self, path, values, mount=None, cas=None):
        self.data[path] = dict(values)
        self.versions[path] = self.versions.get(path, 0) + 1
        return self.versions[path]

    def read_kv(self, path, mount=None):
        if path not in self.data:
            raise VaultError("GET", path, 404, [])
        return dict(self.data[path])

    def request(self, method, path, json=None, params=None):
        rel = path.split("/metadata/", 1)[1]
        if method == "LIST":
            prefix = rel.rstrip("/") + "/"
            keys = sorted({p[len(prefix):].split("/")[0] + ("/" if "/" in p[len(prefix):] else "")
                           for p in self.data if p.startswith(prefix)})
            if not keys:
                raise VaultError("LIST", path, 404, [])
            return {"data": {"keys": keys}}
        if method == "DELETE":
            self.data.pop(rel, None)
            return {}
        raise AssertionError(method)


class FakeVaultProvider:
    def __init__(self, kv: FakeKV):
        self.client = kv
        self._s = VaultSettings(addr="https://vault.test:8200")
        self.invalidated: list[str] = []

    def get(self, name):
        try:
            return self.client.read_kv(f"coc/{name}")["value"]
        except VaultError:
            raise SecretNotFoundError(name) from None

    def invalidate(self, name=None):
        self.invalidated.append(name)


def make(gate, session_factory, secrets, rechecked=None):
    svc = IntegrationSettingsService(session_factory, environment="dev", secrets=secrets, clock=gate.clock,
                                     recheck=lambda n: (rechecked.append(n) if rechecked is not None else None)
                                     or {"name": n, "status": "ok"})
    client = TestClient(create_app(
        gate=gate, secrets=SECRETS,
        verifier=OIDCVerifier(issuer=ISS, audience=AUD, jwks_url="", key_resolver=lambda _t: KEY.public_key()),
        executors={ACTION_INTEGRATION_SETTINGS: RetiredActionExecutor(
            ACTION_INTEGRATION_SETTINGS, RETIRED_SETTINGS_MESSAGE, cleanup=destroy_staged_for(svc))},
        webhook_secret_name="webhook_hmac_secret", webhook_max_skew_seconds=300,
        allowed_blueprints=["control-tower-standard"], approver_role="oplia-approver",
        operator_role="oplia-operator", integration_settings=svc,
        connect=ConnectService(svc, secrets, lambda a, e, d: gate.record_event(actor=a, event=e, detail=d))))
    return svc, client


ALICE, DAVE = bearer("alice", "oplia-approver"), bearer("dave", "oplia-approver")
BOB = bearer("bob", "oplia-operator")


def everything_stored(session_factory) -> str:
    """Every row of every table, as text: a secret value must not appear anywhere."""
    with session_factory() as s:
        bind = s.get_bind()
        from sqlalchemy import inspect as sa_inspect

        out = []
        for t in sa_inspect(bind).get_table_names():
            out += [repr(tuple(r)) for r in s.execute(text(f'SELECT * FROM "{t}"'))]  # noqa: S608 - table names
        return "\n".join(out)


def test_listing_shows_sources_and_secret_presence_without_values(gate, session_factory, monkeypatch):
    monkeypatch.setenv("OPLIA_FINOPS_AWS_REGIONS", '["ap-south-1"]')
    _, client = make(gate, session_factory, StaticSecretProvider({"slack_webhook_url": SECRET}))
    assert client.get("/settings/integrations", headers=BOB).status_code == 403  # approvers only
    body = client.get("/settings/integrations", headers=ALICE).json()
    assert SECRET not in json.dumps(body)
    by = {i["name"]: i for i in body["integrations"]}
    aws = by["aws"]["fields"][0]
    assert aws["value"] == ["ap-south-1"] and aws["source"] == "environment"
    assert by["github"]["fields"][1]["source"] == "default"
    assert by["slack"]["secrets"] == [{"name": "slack_webhook_url", "present": True}]
    assert by["github"]["secrets"] == [{"name": "github_dispatch_token", "present": False}]
    assert body["secrets_writable"] is False and "OPLIA_SECRET_<NAME>" in body["vault_note"]
    assert body["restart_required"] is True


def put(client, name, body, who=ALICE):
    return client.put(f"/settings/integrations/{name}", headers=who, json=body)


def test_secrets_are_refused_without_a_secret_store_and_never_echoed(gate, session_factory):
    _, client = make(gate, session_factory, StaticSecretProvider({}))
    r = put(client, "slack", {"secrets": {"slack_webhook_url": SECRET}})
    assert r.status_code == 422 and "OPLIA_SECRET_<NAME>" in r.json()["detail"]
    assert SECRET not in r.text
    bad = put(client, "slack", {"secrets": {"slack_webhook_url": 12345}})
    assert bad.status_code == 422 and "12345" not in bad.text
    other = put(client, "slack", {"secrets": {"github_dispatch_token": SECRET}})
    assert other.status_code == 422 and SECRET not in other.text
    assert gate.list(None, 10) == []
    assert SECRET not in everything_stored(session_factory)


def test_validation_refuses_before_anything_is_saved(gate, session_factory):
    _, client = make(gate, session_factory, StaticSecretProvider({}))
    cases = [
        ("github", {"values": {"OPLIA_CICD__GITHUB_API_URL": "ftp://x"}}, "must start with"),
        ("github", {"values": {"OPLIA_DATABASE_URL": "sqlite://"}}, "not an editable setting"),
        ("github", {"values": {"OPLIA_CICD__GITHUB_REPOSITORY": "a\nb"}}, "control characters"),
        ("siem", {"values": {"OPLIA_SOAR_SIEM_FORMAT": "xml"}}, "must be one of"),
        ("databases", {"values": {"OPLIA_DATABASES": [{"name": "x"}]}}, "would not load"),
        ("aws", {"values": {}}, "nothing to change"),
        ("nope", {"values": {"A": "b"}}, None),
    ]
    for name, body, msg in cases:
        r = put(client, name, body)
        assert r.status_code == (404 if msg is None else 422), (name, r.text)
        if msg:
            assert msg in r.json()["detail"]
    assert put(client, "aws", {"values": {"OPLIA_FINOPS_AWS_REGIONS": ["us-east-1"]}, "reason": "x" * 1001}
               ).status_code == 422
    assert gate.list(None, 10) == []
    with session_factory() as s:
        assert s.execute(select(IntegrationSettingRow)).scalars().all() == []


def test_prod_safety_is_enforced_on_the_effective_configuration(gate, session_factory, monkeypatch):
    for k, v in {"OPLIA_ENVIRONMENT": "prod", "OPLIA_DATABASE_URL": "postgresql://h/db",
                 "OPLIA_OIDC_ISSUER": "https://idp", "OPLIA_OIDC_AUDIENCE": "a",
                 "OPLIA_OIDC_JWKS_URL": "https://idp/jwks", "OPLIA_SECRET_PROVIDER": "vault",
                 "OPLIA_VAULT_ADDR": "https://vault:8200"}.items():
        monkeypatch.setenv(k, v)
    _, client = make(gate, session_factory, StaticSecretProvider({}))
    r = put(client, "vault", {"values": {"OPLIA_SECRET_PROVIDER": "env"}})
    assert r.status_code == 422 and "requires OPLIA_SECRET_PROVIDER=vault" in r.json()["detail"]


def test_approver_saves_directly_audited_no_proposal_and_precedence(gate, session_factory, monkeypatch):
    monkeypatch.setenv("OPLIA_CICD__GITHUB_REPOSITORY", "acme/old")
    rechecked: list[str] = []
    _, client = make(gate, session_factory, StaticSecretProvider({}), rechecked)
    body = {"values": {"OPLIA_CICD__GITHUB_REPOSITORY": "acme/infra"}, "reason": "point remediation at acme/infra"}
    assert put(client, "github", body, who=BOB).status_code == 403          # operators cannot save
    r = put(client, "github", body)
    assert r.status_code == 200, r.text
    assert r.json()["saved"] == ["OPLIA_CICD__GITHUB_REPOSITORY"] and r.json()["status"] == {"name": "github",
                                                                                            "status": "ok"}
    assert rechecked == ["github"]
    assert gate.list(None, 10) == []                                        # no proposal
    assert os.environ["OPLIA_CICD__GITHUB_REPOSITORY"] == "acme/infra"      # applied at once
    (ev,) = [e for e in gate.list_audit(limit=20) if e["event"] == "settings_saved"]
    assert ev["actor"] == "alice" and ev["detail"]["set"] == ["OPLIA_CICD__GITHUB_REPOSITORY"]
    field = next(f for i in client.get("/settings/integrations", headers=ALICE).json()["integrations"]
                 if i["name"] == "github" for f in i["fields"] if f["key"] == "OPLIA_CICD__GITHUB_REPOSITORY")
    assert field == field | {"value": "acme/infra", "source": "applied"}
    # removing the applied value falls back to the environment
    assert put(client, "github", {"values": {"OPLIA_CICD__GITHUB_REPOSITORY": None}}).status_code == 200
    assert os.environ["OPLIA_CICD__GITHUB_REPOSITORY"] == "acme/old"
    with session_factory() as s:
        assert s.execute(select(IntegrationSettingRow)).scalars().all() == []
    # the old proposal endpoint is gone
    assert client.post("/settings/integrations/github", headers=ALICE, json=body).status_code == 410


def test_secret_goes_to_the_secret_store_only_and_is_audited_by_name(gate, session_factory):
    store = MemoryStore()
    _, client = make(gate, session_factory, store)
    listing = client.get("/settings/integrations", headers=ALICE).json()
    assert listing["secrets_writable"] is True and listing["saves_directly"] is True
    r = put(client, "slack", {"secrets": {"slack_webhook_url": SECRET}, "reason": "rotate the Slack webhook"})
    assert r.status_code == 200 and SECRET not in r.text
    assert store.data == {"slack_webhook_url": [SECRET]}
    assert r.json()["secrets"] == [{"name": "slack_webhook_url", "version": "1", "location": "mem/slack_webhook_url"}]
    assert SECRET not in everything_stored(session_factory)
    assert SECRET not in json.dumps(gate.list_audit(limit=50))
    (ev,) = [e for e in gate.list_audit(limit=20) if e["event"] == "settings_saved"]
    assert ev["detail"]["secrets"] == [{"name": "slack_webhook_url", "version": "1"}]


def test_a_pending_settings_proposal_from_before_fails_cleanly(gate, session_factory):
    """Proposals raised by the old gated flow end FAILED at execute; nothing is written; staging is destroyed."""
    kv = FakeKV()
    kv.write_kv("coc/_pending/old-change/okta_api_token", {"value": SECRET})
    _, client = make(gate, session_factory, FakeVaultProvider(kv))
    p = gate.propose(action_type=ACTION_INTEGRATION_SETTINGS, target="integration okta",
                     payload={"integration": "okta", "change_id": "old-change", "requested_by": "carol",
                              "set": {"OPLIA_IDENTITY_OKTA_ORG_URL": "https://acme.okta.com"}, "unset": [],
                              "secret_names": ["okta_api_token"]},
                     reason="old gated change", requested_by="carol")
    assert client.post(f"/proposals/{p.id}/approve", headers=DAVE, json={}).status_code == 200
    done = client.post(f"/proposals/{p.id}/execute", headers=BOB).json()
    assert done["status"] == "FAILED" and "is retired" in json.dumps(done["result"])
    assert "saved directly by an approver" in json.dumps(done["result"])
    assert "OPLIA_IDENTITY_OKTA_ORG_URL" not in os.environ
    assert kv.data == {}
    with session_factory() as s:
        assert s.execute(select(IntegrationSettingRow)).scalars().all() == []
    # rejecting one is fine too
    p2 = gate.propose(action_type=ACTION_INTEGRATION_SETTINGS, target="integration okta",
                      payload={"integration": "okta", "change_id": "c2", "requested_by": "carol", "set": {},
                               "unset": [], "secret_names": []}, reason="old", requested_by="carol")
    assert client.post(f"/proposals/{p2.id}/reject", headers=DAVE, json={"note": "retired"}).status_code == 200


def test_retired_executor_describes_without_payload_values():
    text_ = RetiredActionExecutor(ACTION_INTEGRATION_SETTINGS, RETIRED_SETTINGS_MESSAGE).describe({
        "integration": "okta", "set": {"OPLIA_IDENTITY_OKTA_ORG_URL": "u"}, "secret_names": ["okta_api_token"]})
    assert text_.startswith("would do nothing: settings.integration is retired")
    assert "okta" not in text_ and "OPLIA_IDENTITY" not in text_


def test_without_any_executor_the_api_refuses_and_changes_nothing(gate, session_factory):
    """Why the retired executor stays registered: without one the API answers 501 and the proposal stays
    APPROVED (it never ends FAILED)."""
    svc = IntegrationSettingsService(session_factory, environment="dev", secrets=StaticSecretProvider({}),
                                     clock=gate.clock)
    client = TestClient(create_app(
        gate=gate, secrets=SECRETS,
        verifier=OIDCVerifier(issuer=ISS, audience=AUD, jwks_url="", key_resolver=lambda _t: KEY.public_key()),
        executors={}, webhook_secret_name="webhook_hmac_secret", webhook_max_skew_seconds=300,
        allowed_blueprints=["control-tower-standard"], approver_role="oplia-approver",
        operator_role="oplia-operator", integration_settings=svc))
    p = gate.propose(action_type=ACTION_INTEGRATION_SETTINGS, target="integration okta",
                     payload={"integration": "okta", "change_id": "x", "requested_by": "carol", "set": {},
                              "unset": [], "secret_names": []}, reason="old", requested_by="carol")
    assert client.post(f"/proposals/{p.id}/approve", headers=DAVE, json={}).status_code == 200
    assert client.post(f"/proposals/{p.id}/execute", headers=BOB).status_code == 501
    assert gate.get(p.id).status.value == "APPROVED"


# ============================================================ real OpenBao
@needs_vault
def test_real_vault_direct_save_and_policy(bao, gate, session_factory, tmp_path):  # noqa: F811 - fixture
    root("PUT", "sys/policies/acl/oplia-settings-writer",
         json={"policy": (POLICY_DIR / "oplia-settings-writer.hcl").read_text()})
    s = approle(tmp_path, "oplia-api-test", ["oplia-control-plane", "oplia-settings-writer"])
    provider = VaultSecretProvider(VaultClient(s), s)
    _, client = make(gate, session_factory, provider)
    r = put(client, "siem", {"secrets": {"siem_token": SECRET}, "reason": "rotate the SIEM HEC token"})
    assert r.status_code == 200, r.text
    assert root("GET", "secret/data/coc/siem_token")["data"]["data"] == {"value": SECRET}
    provider.invalidate("siem_token")
    assert provider.get("siem_token") == SECRET
    with pytest.raises(VaultError) as ei:
        provider.client.write_kv("coc/root_token", {"value": "x"})
    assert ei.value.status == 403
    w = approle(tmp_path, "oplia-worker-test", ["oplia-control-plane"])
    with pytest.raises(VaultError) as ei:
        VaultClient(w).write_kv("coc/siem_token", {"value": "x"})
    assert ei.value.status == 403
    assert SECRET not in everything_stored(session_factory)


# ------------------------------------------------------------------ per-field validation (east-us bug)
INVALID = [
    ("aws", "OPLIA_FINOPS_AWS_REGIONS", ["east-us"], "'east-us' is not an AWS region"),
    ("aws", "OPLIA_FINOPS_AWS_REGIONS", ["aws-global"], "is not an AWS region"),
    ("aws", "OPLIA_FINOPS_AWS_REGIONS", ["us-east-1", "us-east-1"], "duplicate entries"),
    ("azure", "OPLIA_FINOPS_AZURE_SUBSCRIPTIONS", ["my-subscription"], "is not a GUID"),
    ("gcp", "OPLIA_FINOPS_GCP_SCOPES", ["project/abc-123"], "projects/<project-id>"),
    ("gcp", "OPLIA_FINOPS_GCP_PROJECTS", ["Bad_Project"], "a project ID"),
    ("ibm", "OPLIA_FINOPS_IBM_ACCOUNT_ID", "acct/../x", "letters, digits"),
    ("github", "OPLIA_CICD__GITHUB_API_URL", "http://api.github.com", "must start with https://"),
    ("github", "OPLIA_CICD__GITHUB_API_URL", "https://user:pw@api.github.com", "user name or password"),
    ("github", "OPLIA_CICD__GITHUB_REPOSITORY", "just-a-name", "must be 'owner/repo'"),
    ("github", "OPLIA_CICD__GITHUB_EVENT_TYPE", "has spaces", "1-100 letters"),
    ("gitlab", "OPLIA_CICD__GITLAB_PROJECT_ID", "proj ect", "numeric or 'group/project'"),
    ("gitlab", "OPLIA_CICD__GITLAB_REF", "main..evil", "without '..'"),
    ("jenkins", "OPLIA_CICD__JENKINS_URL", "jenkins.example.com", "must start with https://"),
    ("jenkins", "OPLIA_CICD__JENKINS_JOB", "infra/../x", "invalid jenkins job segment"),
    ("entra-id", "OPLIA_IDENTITY_ENTRA_TENANT_ID", "contoso.onmicrosoft.com", "is not a GUID"),
    ("okta", "OPLIA_IDENTITY_OKTA_ORG_URL", "https://acme.okta.com/app", "without a path"),
    ("active-directory", "OPLIA_IDENTITY_AD_URL", "https://dc.example.com", "must start with ldaps://"),
    ("active-directory", "OPLIA_IDENTITY_AD_BIND_DN", "svc-oplia", "distinguished name"),
    ("pagerduty", "OPLIA_AIOPS_CHANNELS", ["teams"], "must be one of pagerduty, slack"),
    ("siem", "OPLIA_SOAR_SIEM_ENDPOINT", "https://siem.example.com/#x", "fragment"),
    ("vault", "OPLIA_VAULT_ADDR", "http://vault.corp:8200", "http only for localhost"),
    ("vault", "OPLIA_VAULT_KV_MOUNT", "../secret", "per path segment"),
]


@pytest.mark.parametrize(("name", "key", "value", "msg"), INVALID, ids=[f"{c[0]}-{c[1]}-{c[2]}" for c in INVALID])
def test_each_field_is_validated_before_anything_is_saved(gate, session_factory, name, key, value, msg):
    _, client = make(gate, session_factory, StaticSecretProvider({}))
    r = put(client, name, {"values": {key: value}})
    assert r.status_code == 422, r.text
    assert msg in r.json()["detail"]
    with session_factory() as s:
        assert s.execute(select(IntegrationSettingRow)).scalars().all() == []


VALID = [
    ("aws", {"OPLIA_FINOPS_AWS_REGIONS": ["us-east-1", "ap-south-1", "eu-west-2"]}),
    ("azure", {"OPLIA_FINOPS_AZURE_SUBSCRIPTIONS": ["0b1f6471-1bf0-4dda-aec3-111122223333"]}),
    ("gcp", {"OPLIA_FINOPS_GCP_SCOPES": ["projects/acme-prod-01", "folders/123456", "organizations/987"],
             "OPLIA_FINOPS_GCP_PROJECTS": ["acme-prod-01"]}),
    ("gitlab", {"OPLIA_CICD__GITLAB_URL": "https://gitlab.example.com",
                "OPLIA_CICD__GITLAB_PROJECT_ID": "infra/landing", "OPLIA_CICD__GITLAB_REF": "release/2026.11"}),
    ("jenkins", {"OPLIA_CICD__JENKINS_URL": "https://ci.example.com/jenkins",
                 "OPLIA_CICD__JENKINS_JOB": "infra/force"}),
    ("okta", {"OPLIA_IDENTITY_OKTA_ORG_URL": "https://acme.okta.com"}),
    ("active-directory", {"OPLIA_IDENTITY_AD_URL": "ldap://dc.example.com:389", "OPLIA_IDENTITY_AD_START_TLS": True,
                          "OPLIA_IDENTITY_AD_BIND_DN": "CN=svc,OU=Service,DC=example,DC=com"}),
    ("vault", {"OPLIA_VAULT_KUBERNETES_MOUNT": "kubernetes-aws", "OPLIA_VAULT_KV_MOUNT": "secret"}),
]


@pytest.mark.parametrize(("name", "values"), VALID, ids=[c[0] for c in VALID])
def test_valid_values_are_saved(gate, session_factory, name, values):
    _, client = make(gate, session_factory, StaticSecretProvider({}))
    r = put(client, name, {"values": values})
    assert r.status_code == 200, r.text
    assert sorted(r.json()["saved"]) == sorted(values)


def test_rules_across_fields(gate, session_factory, monkeypatch):
    _, client = make(gate, session_factory, StaticSecretProvider({}))

    def post(name, values):
        return put(client, name, {"values": values})

    r = post("github", {"OPLIA_CICD__GITHUB_EVENT_TYPE": "same", "OPLIA_CICD__GITHUB_DESTROY_EVENT_TYPE": "same"})
    assert r.status_code == 422 and "must differ" in r.json()["detail"]
    r = post("active-directory", {"OPLIA_IDENTITY_AD_URL": "ldap://dc.example.com"})
    assert r.status_code == 422 and "plaintext ldap:// bind is refused" in r.json()["detail"]
    r = post("vault", {"OPLIA_VAULT_ADDR": "http://127.0.0.1:8200"})
    assert r.status_code == 422 and "OPLIA_VAULT_ALLOW_INSECURE_HTTP" in r.json()["detail"]
    monkeypatch.setenv("OPLIA_VAULT_ALLOW_INSECURE_HTTP", "true")
    assert post("vault", {"OPLIA_VAULT_ADDR": "http://127.0.0.1:8200"}).status_code == 200
    assert gate.list(None, 10) == []


def test_plain_http_is_only_for_localhost_on_dev():
    vault_addr = isettings.CATALOG["vault"].fields[1]
    assert isettings._encode(vault_addr, "http://localhost:8200", dev=True) == "http://localhost:8200"
    with pytest.raises(isettings.SettingsError, match="http only for localhost"):
        isettings._encode(vault_addr, "http://localhost:8200", dev=False)
    with pytest.raises(isettings.SettingsError, match="http only for localhost"):
        isettings._encode(vault_addr, "http://10.0.0.5:8200", dev=True)
    github = isettings.CATALOG["github"].fields[0]  # the GitHub driver refuses http on every environment
    with pytest.raises(isettings.SettingsError, match="must start with https://"):
        isettings._encode(github, "http://localhost:8080", dev=True)


def test_aws_regions_come_from_the_installed_sdk():
    from botocore.loaders import create_loader

    regions = isettings._aws_regions()
    data = create_loader().load_data("partitions")
    assert {"us-east-1", "ap-south-1"} <= regions
    assert regions <= {r for p in data["partitions"] for r in p["regions"]}
    assert not any(r.endswith("-global") for r in regions)


def test_already_pending_bad_proposal_fails_at_execute_and_changes_nothing(gate, session_factory, monkeypatch):
    """A proposal made before the field rules existed (like the real one with "east-us") is refused at execute."""
    monkeypatch.setenv("OPLIA_FINOPS_AWS_REGIONS", '["ap-south-1"]')
    _, client = make(gate, session_factory, StaticSecretProvider({}))
    p = gate.propose(action_type=ACTION_INTEGRATION_SETTINGS, target="integration aws",
                     payload={"integration": "aws", "change_id": "12ef312e-5073-41a2-ab4a-3a97ecc96ab4",
                              "requested_by": "carol", "set": {"OPLIA_FINOPS_AWS_REGIONS": '["east-us"]'},
                              "unset": [], "secret_names": []},
                     reason="Integration settings (aws): region change", requested_by="carol")
    assert client.post(f"/proposals/{p.id}/approve", headers=DAVE, json={}).status_code == 200
    done = client.post(f"/proposals/{p.id}/execute", headers=BOB).json()
    assert done["status"] == "FAILED", done
    err = json.dumps(done["result"])
    assert "nothing was changed" in err
    assert os.environ["OPLIA_FINOPS_AWS_REGIONS"] == '["ap-south-1"]'
    with session_factory() as s:
        assert s.execute(select(IntegrationSettingRow)).scalars().all() == []
    # a tampered, non-canonical value is refused too
    p2 = gate.propose(action_type=ACTION_INTEGRATION_SETTINGS, target="integration github",
                      payload={"integration": "github", "change_id": "c2", "requested_by": "carol",
                               "set": {"OPLIA_CICD__GITHUB_REPOSITORY": "  acme/infra"}, "unset": [],
                               "secret_names": []}, reason="tampered payload", requested_by="carol")
    client.post(f"/proposals/{p2.id}/approve", headers=DAVE, json={})
    assert client.post(f"/proposals/{p2.id}/execute", headers=BOB).json()["status"] == "FAILED"
