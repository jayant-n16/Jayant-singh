import { useState } from "react";
import { useSearchParams } from "react-router";

import { Badge, Empty, ErrorNote, JsonBlock, Loading, PageHeader, TableWrap } from "../components/ui";
import { fmtTime } from "../format";
import { useResource, useSession } from "../session";
import type { AssessedDb, AssessedDbDetail, AssessmentRun } from "../types";

const CLOUDS = [{ value: "", label: "All" }, { value: "aws", label: "AWS" }, { value: "azure", label: "Azure" }];
const SEVERITIES = [
  { value: "", label: "All" }, { value: "high", label: "High" }, { value: "medium", label: "Medium or worse" },
  { value: "low", label: "Low or worse" }, { value: "info", label: "Any finding" },
];

function yesNo(v: boolean | null | undefined): string {
  return v === true ? "yes" : v === false ? "no" : "unknown";
}

function bytes(n: unknown): string {
  if (typeof n !== "number") return "—";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let x = n;
  while (x >= 1024 && i < u.length - 1) { x /= 1024; i += 1; }
  return `${x.toFixed(i ? 1 : 0)} ${u[i]}`;
}

export default function Assessment() {
  const { api } = useSession();
  const [params, setParams] = useSearchParams();
  const cloud = params.get("cloud") ?? "";
  const severity = params.get("severity") ?? "";
  const runs = useResource(() => api.get<{ sources: string[]; runs: AssessmentRun[] }>("/assessment/runs", { limit: 1 }), [api]);
  const list = useResource(
    () => api.get<AssessedDb[]>("/assessment/assets", { cloud: cloud || undefined, severity: severity || undefined }),
    [api, cloud, severity],
  );
  const [open, setOpen] = useState<string | null>(null);
  const detail = useResource(
    () => (open ? api.get<AssessedDbDetail>(`/assessment/assets/${encodeURIComponent(open)}`) : Promise.resolve(null)),
    [api, open],
  );
  const [busy, setBusy] = useState(false);
  const [runError, setRunError] = useState<unknown>(undefined);
  const [exportError, setExportError] = useState<unknown>(undefined);

  const set = (k: string, v: string) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v); else next.delete(k);
    setParams(next);
    setOpen(null);
  };

  async function run() {
    setBusy(true);
    setRunError(undefined);
    try {
      await api.post("/assessment/runs");
      runs.reload();
      list.reload();
      setOpen(null);
    } catch (e) {
      setRunError(e);
    } finally {
      setBusy(false);
    }
  }

  async function exportCsv() {
    setExportError(undefined);
    try {
      if (!api.getText) throw new Error("CSV export is not available in this console build");
      const text = await api.getText("/assessment/export.csv", { cloud: cloud || undefined, severity: severity || undefined });
      const url = URL.createObjectURL(new Blob([text], { type: "text/csv" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = "oplia-db-assessment.csv";
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setExportError(e);
    }
  }

  const last = runs.data?.runs[0];
  return (
    <>
      <PageHeader
        title="Database assessment"
        intro="Read-only discovery of AWS and Azure databases (RDS, Aurora, DynamoDB; Azure SQL, Managed Instance, PostgreSQL and MySQL Flexible Server, Cosmos DB, Redis) checked against documented rules. Nothing in the clouds is changed; each run is recorded in the audit log."
        actions={<>
          <button className="btn btn-primary" onClick={() => void run()} disabled={busy}>{busy ? "Assessing…" : "Run assessment"}</button>
          <button className="btn" onClick={() => void exportCsv()} disabled={!list.data?.length}>Export CSV</button>
        </>}
      />
      <ErrorNote error={runError ?? exportError} />
      {last ? (
        <p className="muted small">
          Last run {fmtTime(last.finished_at ?? last.started_at)} by {last.triggered_by}: {last.databases_found} databases,{" "}
          {last.findings_high} high and {last.findings_medium} medium findings. Sources: {runs.data?.sources.join(", ")}.
          {last.source_errors.length ? <span className="danger"> Failed: {last.source_errors.map((e) => `${e.source} (${e.error})`).join("; ")}</span> : null}
        </p>
      ) : runs.data ? <div className="note">No assessment has run yet. Sources configured: {runs.data.sources.join(", ")}.</div> : null}
      <div className="filters">
        <label htmlFor="ac">Cloud</label>
        <select id="ac" value={cloud} onChange={(e) => set("cloud", e.target.value)}>
          {CLOUDS.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
        </select>
        <label htmlFor="as">Severity</label>
        <select id="as" value={severity} onChange={(e) => set("severity", e.target.value)}>
          {SEVERITIES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
        </select>
      </div>
      <ErrorNote error={list.error ?? runs.error} />
      {list.loading && !list.data ? <Loading what="databases" /> : null}
      {list.data && !list.data.length ? <Empty>No databases for this filter.</Empty> : null}
      {list.data && list.data.length ? (
        <TableWrap label="Assessed databases">
          <thead><tr><th>Database</th><th>Cloud / region</th><th>Engine</th><th>Size</th><th>Worst</th><th>Findings</th><th>Copy outside region</th><th>Support</th><th /></tr></thead>
          <tbody>
            {list.data.map((d) => (
              <tr key={d.id}>
                <td className="wrap" title={d.resource_id}>{d.name}<div className="small muted mono">{d.kind}</div></td>
                <td>{d.cloud.toUpperCase()}<div className="small muted">{d.region || "—"}</div></td>
                <td>{d.engine}{d.engine_version ? <div className="small muted mono">{d.engine_version}</div> : null}</td>
                <td className="mono small">{d.size ?? "—"}{d.storage_gb != null ? <div className="muted">{d.storage_gb} GB</div> : null}</td>
                <td>{d.max_severity === "none" ? <span className="ok small">none</span> : <Badge value={d.max_severity.toUpperCase()} />}</td>
                <td className="small">{d.counts.high} high · {d.counts.medium} med · {d.counts.low} low · {d.counts.info} info</td>
                <td>{yesNo(d.cross_region_copy)}</td>
                <td className="small">{(d.support_status ?? "unknown").replace(/_/g, " ")}</td>
                <td><button className="btn btn-small" aria-expanded={open === d.id} onClick={() => setOpen(open === d.id ? null : d.id)}>Details</button></td>
              </tr>
            ))}
          </tbody>
        </TableWrap>
      ) : null}
      {open ? (
        <section className="panel" aria-label="Database details" style={{ marginTop: "1rem" }}>
          {detail.loading && !detail.data ? <Loading what="details" /> : null}
          <ErrorNote error={detail.error} />
          {detail.data ? <Detail d={detail.data} /> : null}
        </section>
      ) : null}
    </>
  );
}

function Detail({ d }: { d: AssessedDbDetail }) {
  const indb = d.asset.in_database as Record<string, unknown> | null | undefined;
  const largest = (indb?.largest_tables ?? []) as { table: string; bytes: number }[];
  return (
    <>
      <h2>{d.name}</h2>
      <p className="muted small mono wrap">{d.resource_id}</p>
      <h3>Findings</h3>
      {d.findings.length ? (
        <TableWrap label="Findings">
          <thead><tr><th>Severity</th><th>Finding</th><th>Evidence</th><th>What to do</th></tr></thead>
          <tbody>
            {d.findings.map((f) => (
              <tr key={f.rule}>
                <td><Badge value={f.severity.toUpperCase()} /></td>
                <td>{f.title}<div className="small muted mono">{f.rule}</div></td>
                <td className="small"><span className="mono">{f.evidence}</span> = <span className="mono">{f.value === null || f.value === undefined ? "unknown" : String(f.value)}</span>
                  {f.doc ? <div><a href={f.doc} target="_blank" rel="noreferrer">Documentation</a></div> : null}</td>
                <td className="small">{f.advice}</td>
              </tr>
            ))}
          </tbody>
        </TableWrap>
      ) : <p className="ok">No findings.</p>}
      {indb ? (
        <>
          <h3>Inside the database{indb.registered_name ? ` (registered as ${String(indb.registered_name)})` : ""}</h3>
          {indb.collected ? (
            <>
              <dl className="details">
                <dt>Schemas</dt><dd>{String(indb.schemas)}</dd>
                <dt>Tables</dt><dd>{String(indb.tables)}</dd>
                <dt>Routines</dt><dd>{String(indb.routines)}</dd>
                <dt>Triggers</dt><dd>{String(indb.triggers)}</dd>
                <dt>Size</dt><dd>{bytes(indb.size_bytes)}</dd>
              </dl>
              {largest.length ? <p className="small">Largest tables: {largest.map((t) => `${t.table} (${bytes(t.bytes)})`).join(", ")}</p> : null}
            </>
          ) : <div className="note note-danger">Not collected: {String(indb.error ?? indb.reason ?? "unknown reason")}</div>}
        </>
      ) : <p className="muted small">Inside-the-database detail is collected only for databases registered in OPLIA_DATABASES.</p>}
      <h3>Discovered facts</h3>
      <JsonBlock value={d.asset} />
    </>
  );
}
