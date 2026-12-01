import { useState, type FormEvent, type ReactNode } from "react";

import { ActionDialog, Badge, Empty, ErrorNote, Loading, PageHeader, TableWrap } from "../components/ui";
import { useResource, useSession } from "../session";
import type { ConnectDatabase, ConnectStatus, ConnectTestResult, DiscoveredDb, DiscoveredList } from "../types";

const CLOUDS = ["aws", "azure", "gcp", "ibm", "onprem"];
const ROLES = ["primary", "dr", "replica"];
const ENGINE_LABEL: Record<string, string> = {
  postgres: "PostgreSQL", mysql: "MySQL", sqlserver: "SQL Server", oracle: "Oracle", mongodb: "MongoDB",
  cockroachdb: "CockroachDB",
};

function lines(v: string): string[] {
  return v.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
}

/** Labelled input with an id the label points at. */
function Input({ id, label, help, children }: { id: string; label: string; help?: ReactNode; children: ReactNode }) {
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children}
      {help ? <small className="muted">{help}</small> : null}
    </div>
  );
}

function TestResult({ r }: { r: ConnectTestResult | null }) {
  if (!r) return null;
  if (!r.ok) return <div className="note note-danger" role="status">Test failed: {r.error}</div>;
  const parts: string[] = [];
  if (r.account) parts.push(`account ${r.account}`);
  if (r.arn) parts.push(r.arn);
  if (r.subscriptions?.length)
    parts.push(r.subscriptions.map((s) => `${s.display_name ?? s.subscription} (${s.state ?? "?"})`).join(", "));
  if (r.detail && typeof r.detail.version === "string") parts.push(String(r.detail.version));
  if (typeof r.latency_ms === "number") parts.push(`${r.latency_ms} ms`);
  return <div className="note" role="status">Test passed{parts.length ? `: ${parts.join(" · ")}` : ""}.</div>;
}

function Secrets({ items }: { items: { name: string; present: boolean }[] }) {
  return (
    <>
      {items.map((s) => (
        <span key={s.name} className="mono small" style={{ marginRight: "0.75rem" }}>
          {s.name}: {s.present ? "saved" : "not set"}
        </span>
      ))}
    </>
  );
}

/** Shared Test / Save handling for one form. */
function useActions() {
  const [busy, setBusy] = useState<"" | "test" | "save">("");
  const [error, setError] = useState<unknown>(undefined);
  const [result, setResult] = useState<ConnectTestResult | null>(null);
  const [saved, setSaved] = useState("");
  async function run(kind: "test" | "save", fn: () => Promise<unknown>, onSaved?: () => void) {
    setBusy(kind);
    setError(undefined);
    setSaved("");
    if (kind === "test") setResult(null);
    try {
      const out = await fn();
      if (kind === "test") setResult(out as ConnectTestResult);
      else {
        const secrets = (out as { secrets?: { name: string; version: string }[] }).secrets ?? [];
        setSaved(secrets.length ? `Saved. Secrets written: ${secrets.map((s) => s.name).join(", ")}.` : "Saved.");
        onSaved?.();
      }
    } catch (e) {
      setError(e);
    } finally {
      setBusy("");
    }
  }
  return { busy, error, result, saved, run };
}

function Buttons({ canSave, busy, onTest }: { canSave: boolean; busy: string; onTest: () => void }) {
  if (!canSave) return <p className="muted small">Only approvers can test and save connections.</p>;
  return (
    <div className="row-actions">
      <button type="button" className="btn" disabled={busy !== ""} onClick={onTest}>
        {busy === "test" ? "Testing…" : "Test"}
      </button>
      <button type="submit" className="btn btn-primary" disabled={busy !== ""}>
        {busy === "save" ? "Saving…" : "Save"}
      </button>
    </div>
  );
}

function AwsCard({ st, canSave, reload }: { st: ConnectStatus; canSave: boolean; reload: () => void }) {
  const { api } = useSession();
  const [auth, setAuth] = useState(st.aws.auth);
  const [regions, setRegions] = useState(st.aws.regions.join("\n"));
  const [keyId, setKeyId] = useState("");
  const [key, setKey] = useState("");
  const a = useActions();
  const body = () => ({ auth, regions: lines(regions), ...(auth === "access_key" && (keyId || key)
    ? { access_key_id: keyId.trim(), secret_access_key: key } : {}) });
  const save = (e: FormEvent) => {
    e.preventDefault();
    void a.run("save", () => api.put!("/connect/aws", body()), () => { setKey(""); setKeyId(""); reload(); });
  };
  const saved = st.aws.secrets.every((s) => s.present);
  return (
    <section className="card" aria-labelledby="aws-h">
      <h2 id="aws-h">AWS</h2>
      <p className="small">Now: <b>{st.aws.auth === "access_key" ? "access key from the secret store" : "standard credential chain"}</b>
        {st.aws.regions.length ? ` · regions ${st.aws.regions.join(", ")}` : " · no regions"} · <Secrets items={st.aws.secrets} /></p>
      <form onSubmit={save}>
        <Input id="aws-auth" label="Credentials">
          <select id="aws-auth" value={auth} disabled={!canSave} onChange={(e) => setAuth(e.target.value as typeof auth)}>
            <option value="default">IAM role / standard chain (IRSA, instance role, aws configure)</option>
            <option value="access_key">Access key (stored in the secret store)</option>
          </select>
        </Input>
        <Input id="aws-regions" label="AWS regions" help="One per line, e.g. ap-south-1. Checked against the AWS SDK's region list.">
          <textarea id="aws-regions" rows={2} value={regions} disabled={!canSave} onChange={(e) => setRegions(e.target.value)} />
        </Input>
        {auth === "access_key" ? (
          <>
            <Input id="aws-key-id" label="Access key ID" help={saved ? "A key is saved. Leave both empty to keep it." : undefined}>
              <input id="aws-key-id" autoComplete="off" value={keyId} disabled={!canSave} onChange={(e) => setKeyId(e.target.value)} />
            </Input>
            <Input id="aws-key" label="Secret access key" help="Write-only: sent once to the secret store, never shown again.">
              <input id="aws-key" type="password" autoComplete="new-password" value={key} disabled={!canSave}
                onChange={(e) => setKey(e.target.value)} />
            </Input>
          </>
        ) : null}
        <Buttons canSave={canSave} busy={a.busy}
          onTest={() => void a.run("test", () => api.post<ConnectTestResult>("/connect/aws/test", body()))} />
      </form>
      <TestResult r={a.result} />
      {a.saved ? <div className="note" role="status">{a.saved}</div> : null}
      <ErrorNote error={a.error} />
    </section>
  );
}

function AzureCard({ st, canSave, reload }: { st: ConnectStatus; canSave: boolean; reload: () => void }) {
  const { api } = useSession();
  const [auth, setAuth] = useState(st.azure.auth);
  const [tenant, setTenant] = useState(st.azure.tenant_id);
  const [client, setClient] = useState(st.azure.client_id);
  const [secret, setSecret] = useState("");
  const [subs, setSubs] = useState(st.azure.subscriptions.join("\n"));
  const a = useActions();
  const body = () => ({ auth, subscriptions: lines(subs), ...(auth === "service_principal"
    ? { tenant_id: tenant.trim(), client_id: client.trim(), ...(secret ? { client_secret: secret } : {}) } : {}) });
  const save = (e: FormEvent) => {
    e.preventDefault();
    void a.run("save", () => api.put!("/connect/azure", body()), () => { setSecret(""); reload(); });
  };
  return (
    <section className="card" aria-labelledby="azure-h">
      <h2 id="azure-h">Azure</h2>
      <p className="small">Now: <b>{st.azure.auth === "service_principal" ? "service principal" : "managed identity / az login"}</b>
        {st.azure.subscriptions.length ? ` · ${st.azure.subscriptions.length} subscription(s)` : " · no subscriptions"} · <Secrets items={st.azure.secrets} /></p>
      <form onSubmit={save}>
        <Input id="az-auth" label="Credentials">
          <select id="az-auth" value={auth} disabled={!canSave} onChange={(e) => setAuth(e.target.value as typeof auth)}>
            <option value="default">Managed / workload identity, or az login</option>
            <option value="service_principal">Service principal (client secret in the secret store)</option>
          </select>
        </Input>
        {auth === "service_principal" ? (
          <>
            <Input id="az-tenant" label="Tenant ID">
              <input id="az-tenant" autoComplete="off" value={tenant} disabled={!canSave} onChange={(e) => setTenant(e.target.value)} />
            </Input>
            <Input id="az-client" label="Client (application) ID">
              <input id="az-client" autoComplete="off" value={client} disabled={!canSave} onChange={(e) => setClient(e.target.value)} />
            </Input>
            <Input id="az-secret" label="Client secret"
              help={st.azure.secrets[0]?.present ? "A secret is saved. Leave empty to keep it." : "Write-only: sent once to the secret store."}>
              <input id="az-secret" type="password" autoComplete="new-password" value={secret} disabled={!canSave}
                onChange={(e) => setSecret(e.target.value)} />
            </Input>
          </>
        ) : null}
        <Input id="az-subs" label="Subscription IDs" help="One per line. Test reads each subscription (Reader is enough).">
          <textarea id="az-subs" rows={2} value={subs} disabled={!canSave} onChange={(e) => setSubs(e.target.value)} />
        </Input>
        <Buttons canSave={canSave} busy={a.busy}
          onTest={() => void a.run("test", () => api.post<ConnectTestResult>("/connect/azure/test", body()))} />
      </form>
      <TestResult r={a.result} />
      {a.saved ? <div className="note" role="status">{a.saved}</div> : null}
      <ErrorNote error={a.error} />
    </section>
  );
}

interface DbForm {
  name: string; engine: string; cloud: string; role: string; dr_of: string; host: string; port: string;
  database: string; username: string; password: string; tls: string; tls_ca_file: string; description: string;
}

type Prefill = NonNullable<DiscoveredDb["prefill"]>;

function formFor(st: ConnectStatus, d?: ConnectDatabase, pre?: Prefill): DbForm {
  if (!d && pre)
    return {
      name: pre.name, engine: pre.engine, cloud: pre.cloud, role: "primary", dr_of: "", host: pre.host,
      port: String(pre.port), database: "", username: "", password: "", tls: pre.tls, tls_ca_file: "",
      description: pre.description,
    };
  const engine = d?.engine ?? "postgres";
  return {
    name: d?.name ?? "", engine, cloud: d?.cloud ?? "aws", role: d?.role ?? "primary", dr_of: d?.dr_of ?? "",
    host: d?.connection?.host ?? "", database: d?.database ?? "", username: d?.connection?.username ?? "",
    port: String(d?.connection?.port ?? st.engines.find((e) => e.engine === engine)?.default_port ?? ""),
    password: "", tls: d?.connection?.tls ?? "", tls_ca_file: d?.connection?.tls_ca_file ?? "",
    description: d?.description ?? "",
  };
}

function DatabaseEditor({ st, editing, prefill, onDone }: {
  st: ConnectStatus; editing?: ConnectDatabase; prefill?: Prefill; onDone: (saved: boolean) => void;
}) {
  const { api } = useSession();
  const [f, setF] = useState<DbForm>(() => formFor(st, editing, prefill));
  const a = useActions();
  const set = (k: keyof DbForm, v: string) => setF((s) => ({ ...s, [k]: v }));
  const engine = st.engines.find((e) => e.engine === f.engine);
  const body = () => ({
    name: f.name.trim(), engine: f.engine, cloud: f.cloud, role: f.role,
    ...(f.role !== "primary" && f.dr_of ? { dr_of: f.dr_of } : {}),
    host: f.host.trim(), port: Number(f.port) || undefined, database: f.database.trim() || undefined,
    username: f.username.trim(), ...(f.password ? { password: f.password } : {}),
    ...(f.tls ? { tls: f.tls } : {}), ...(f.tls_ca_file.trim() ? { tls_ca_file: f.tls_ca_file.trim() } : {}),
    ...(f.description.trim() ? { description: f.description.trim() } : {}),
  });
  const save = (e: FormEvent) => {
    e.preventDefault();
    void a.run("save", () => api.put!(`/connect/databases/${encodeURIComponent(f.name.trim())}`, body()), () => onDone(true));
  };
  const sources = st.databases.filter((d) => d.name !== f.name);
  return (
    <form className="panel" onSubmit={save} aria-label={editing ? `Edit ${editing.name}` : "Add database"}>
      <h3>{editing ? `Edit ${editing.name}` : "Add database"}</h3>
      <div className="form-grid">
        <Input id="db-name" label="Name" help="Lower-case letters, digits and '-'.">
          <input id="db-name" value={f.name} disabled={!!editing} required onChange={(e) => set("name", e.target.value)} />
        </Input>
        <Input id="db-engine" label="Engine">
          <select id="db-engine" value={f.engine} onChange={(e) => {
            const en = e.target.value;
            setF((s) => ({ ...s, engine: en, tls: "", tls_ca_file: "",
              port: String(st.engines.find((x) => x.engine === en)?.default_port ?? s.port) }));
          }}>
            {st.engines.map((e) => <option key={e.engine} value={e.engine}>{ENGINE_LABEL[e.engine] ?? e.engine}</option>)}
          </select>
        </Input>
        <Input id="db-cloud" label="Where it runs">
          <select id="db-cloud" value={f.cloud} onChange={(e) => set("cloud", e.target.value)}>
            {CLOUDS.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </Input>
        <Input id="db-role" label="Role">
          <select id="db-role" value={f.role} onChange={(e) => set("role", e.target.value)}>
            {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
        </Input>
        {f.role !== "primary" ? (
          <Input id="db-drof" label="DR copy of" help="Its source; DR consistency compares the two.">
            <select id="db-drof" value={f.dr_of} onChange={(e) => set("dr_of", e.target.value)}>
              <option value="">(none)</option>
              {sources.map((d) => <option key={d.name} value={d.name}>{d.name}</option>)}
            </select>
          </Input>
        ) : null}
        <Input id="db-host" label="Host">
          <input id="db-host" value={f.host} required onChange={(e) => set("host", e.target.value)} />
        </Input>
        <Input id="db-port" label="Port">
          <input id="db-port" type="number" min={1} max={65535} value={f.port} onChange={(e) => set("port", e.target.value)} />
        </Input>
        <Input id="db-database" label={f.engine === "oracle" ? "Service name" : "Database"}>
          <input id="db-database" value={f.database} onChange={(e) => set("database", e.target.value)} />
        </Input>
        <Input id="db-user" label="User" help="A read-only user; see docs/dr-production-setup.md for the grants.">
          <input id="db-user" autoComplete="off" value={f.username} required onChange={(e) => set("username", e.target.value)} />
        </Input>
        <Input id="db-password" label="Password"
          help={editing?.secret_present ? "Saved. Leave empty to keep it." : "Write-only: stored only in the secret store."}>
          <input id="db-password" type="password" autoComplete="new-password" value={f.password}
            onChange={(e) => set("password", e.target.value)} />
        </Input>
        {engine && engine.tls_options.length > 1 ? (
          <Input id="db-tls" label="TLS">
            <select id="db-tls" value={f.tls} onChange={(e) => set("tls", e.target.value)}>
              {engine.tls_options.map((o) => <option key={o} value={o}>{o || "(driver default)"}</option>)}
            </select>
          </Input>
        ) : null}
        {f.engine === "mysql" ? (
          <Input id="db-ca" label="TLS CA file (path in the container)">
            <input id="db-ca" value={f.tls_ca_file} onChange={(e) => set("tls_ca_file", e.target.value)} />
          </Input>
        ) : null}
        <Input id="db-desc" label="Description">
          <input id="db-desc" value={f.description} onChange={(e) => set("description", e.target.value)} />
        </Input>
      </div>
      <div className="row-actions">
        <button type="button" className="btn" disabled={a.busy !== ""}
          onClick={() => void a.run("test", () => api.post<ConnectTestResult>("/connect/databases/test", body()))}>
          {a.busy === "test" ? "Testing…" : "Test"}
        </button>
        <button type="submit" className="btn btn-primary" disabled={a.busy !== ""}>{a.busy === "save" ? "Saving…" : "Save"}</button>
        <button type="button" className="btn" onClick={() => onDone(false)} disabled={a.busy !== ""}>Cancel</button>
      </div>
      <TestResult r={a.result} />
      <ErrorNote error={a.error} />
    </form>
  );
}

function DiscoveredSection({ canSave, onConnect }: { canSave: boolean; onConnect: (p: Prefill) => void }) {
  const { api } = useSession();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const [list, setList] = useState<DiscoveredList | null>(null);
  async function discover() {
    setBusy(true);
    setError(undefined);
    try {
      setList(await api.get<DiscoveredList>("/connect/discovered"));
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }
  return (
    <section aria-labelledby="disc-h">
      <h3 id="disc-h">Discovered in your clouds</h3>
      <p className="small muted">Lists the databases in the AWS regions and Azure subscriptions saved above (read-only cloud
        API calls, recorded in the audit log). Pick one, then enter its database name, user and password.</p>
      <p><button className="btn" onClick={() => void discover()} disabled={busy}>{busy ? "Discovering…" : "Discover"}</button></p>
      <ErrorNote error={error} />
      {list && !list.connected ? <div className="note" role="status">{list.how}</div> : null}
      {list?.errors.map((e) => (
        <div key={e.source} className="note note-danger" role="alert">{e.source}: {e.error}</div>
      ))}
      {list?.connected && !list.rows.length && !list.errors.length ? <Empty>No databases found in the connected scope.</Empty> : null}
      {list?.rows.length ? (
        <TableWrap label="Discovered databases">
          <thead><tr><th>Name</th><th>Cloud / region</th><th>Engine</th><th>Host</th><th>Status</th>{canSave ? <th /> : null}</tr></thead>
          <tbody>
            {list.rows.map((r) => (
              <tr key={r.resource_id}>
                <td className="mono">{r.name}<div className="muted small">{r.kind}</div></td>
                <td>{r.cloud.toUpperCase()}<div className="muted small">{r.region}</div></td>
                <td>{r.cloud_engine}{r.engine_version ? <span className="muted small"> {r.engine_version}</span> : null}</td>
                <td className="mono small wrap">{r.host ? `${r.host}${r.port ? `:${r.port}` : ""}` : "—"}
                  {r.port_source === "default" ? <div className="muted small">port is the service default</div> : null}</td>
                <td className="small wrap">
                  {r.registered_as ? <Badge value="CONNECTED" /> : null}
                  {r.registered_as ? <span className="muted"> as {r.registered_as}</span> : null}
                  {!r.connectable ? <span className="muted">{r.reason}</span> : null}
                </td>
                {canSave ? (
                  <td>
                    {r.connectable && r.prefill && !r.registered_as ? (
                      <button className="btn btn-small" aria-label={`Connect ${r.name}`} onClick={() => onConnect(r.prefill!)}>Connect</button>
                    ) : null}
                  </td>
                ) : null}
              </tr>
            ))}
          </tbody>
        </TableWrap>
      ) : null}
    </section>
  );
}

function DatabasesCard({ st, canSave, reload }: { st: ConnectStatus; canSave: boolean; reload: () => void }) {
  const { api } = useSession();
  const [editing, setEditing] = useState<ConnectDatabase | "new" | Prefill | null>(null);
  const [removing, setRemoving] = useState<ConnectDatabase | null>(null);
  const [note, setNote] = useState("");
  return (
    <section className="card" aria-labelledby="db-h">
      <h2 id="db-h">Databases</h2>
      <p className="small muted">The connection (with its password) goes to the secret store; the entry, without any password,
        is what the Databases, DR consistency and DB assessment screens use.</p>
      {st.databases.length ? (
        <TableWrap label="Saved databases">
          <thead><tr><th>Name</th><th>Engine</th><th>Where</th><th>Role</th><th>Host</th><th>Secret</th>{canSave ? <th /> : null}</tr></thead>
          <tbody>
            {st.databases.map((d) => (
              <tr key={d.name}>
                <td className="mono">{d.name}</td>
                <td>{ENGINE_LABEL[d.engine] ?? d.engine}</td>
                <td>{d.cloud}</td>
                <td>{d.role}{d.dr_of ? <span className="muted small"> of {d.dr_of}</span> : null}</td>
                <td className="mono small">{d.connection ? `${d.connection.host}:${d.connection.port}` : "—"}</td>
                <td><Badge value={d.secret_present ? "OK" : "NOT_CONFIGURED"} /> <span className="mono small">{d.secret_name}</span></td>
                {canSave ? (
                  <td className="row-actions">
                    <button className="btn btn-small" onClick={() => { setNote(""); setEditing(d); }}>Edit</button>
                    <button className="btn btn-small" onClick={() => setRemoving(d)}>Remove</button>
                  </td>
                ) : null}
              </tr>
            ))}
          </tbody>
        </TableWrap>
      ) : <Empty>No databases saved yet.</Empty>}
      <DiscoveredSection canSave={canSave} onConnect={(p) => { setNote(""); setEditing(p); }} />
      {canSave && editing === null ? (
        <p><button className="btn" onClick={() => { setNote(""); setEditing("new"); }}>Add database by hand</button></p>
      ) : null}
      {editing !== null ? (
        <DatabaseEditor key={editing === "new" ? "new" : "host" in editing ? `pre-${editing.host}` : editing.name} st={st}
          editing={editing === "new" || "host" in editing ? undefined : editing}
          prefill={editing !== "new" && "host" in editing ? editing : undefined}
          onDone={(saved) => { setEditing(null); if (saved) { setNote("Saved."); reload(); } }} />
      ) : null}
      {note ? <div className="note" role="status">{note}</div> : null}
      {removing ? (
        <ActionDialog title={`Remove ${removing.name}?`} danger confirmLabel="Remove"
          description={<>The entry is removed. A secret the Connect screen created for it is deleted from the secret store
            (AWS Secrets Manager and Key Vault keep it recoverable for their retention period).</>}
          onClose={() => setRemoving(null)}
          onSubmit={async () => {
            const out = await api.del!<{ note: string }>(`/connect/databases/${encodeURIComponent(removing.name)}`);
            setNote(out.note ? `Removed. Note: ${out.note}` : "Removed.");
            reload();
          }} />
      ) : null}
    </section>
  );
}

export default function Connect() {
  const { api, me } = useSession();
  const st = useResource(() => api.get<ConnectStatus>("/connect"), [api]);
  const canSave = me.can.approve;
  return (
    <>
      <PageHeader title="Connect"
        intro="Connect OPLIA to AWS, Azure and your databases. Test first, then save: an approver saves directly and every test and save is recorded in the audit log (secret names only, never values)." />
      {st.loading && !st.data ? <Loading what="connections" /> : null}
      <ErrorNote error={st.error} />
      {st.data ? (
        <>
          <div className={st.data.secret_store.writable ? "note" : "note note-danger"} role="note">
            <p><b>Secrets go to:</b> {st.data.secret_store.where}.</p>
            {st.data.secret_store.note ? <p>{st.data.secret_store.note}</p> : null}
            <p className="small">{st.data.secret_store.bootstrap}</p>
            <p className="small">{st.data.applies}</p>
          </div>
          <div className="cards">
            <AwsCard key={`aws-${JSON.stringify(st.data.aws)}`} st={st.data} canSave={canSave} reload={st.reload} />
            <AzureCard key={`az-${JSON.stringify(st.data.azure)}`} st={st.data} canSave={canSave} reload={st.reload} />
          </div>
          <DatabasesCard st={st.data} canSave={canSave} reload={st.reload} />
        </>
      ) : null}
    </>
  );
}
