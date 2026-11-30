import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import Assessment from "../pages/Assessment";
import { fakeApi, me, renderAt } from "./helpers";

const run = { id: "r1", triggered_by: "bob", started_at: "2026-11-30T16:00:00+00:00", finished_at: "2026-11-30T16:00:05+00:00",
  databases_found: 2, findings_high: 3, findings_medium: 2, source_errors: [{ source: "aws", error: "ExpiredToken: x" }] };
const row = (over: Record<string, unknown> = {}) => ({
  id: "a1", run_id: "r1", cloud: "azure", scope: "sub", region: "westeurope", kind: "microsoft.cache/redis",
  name: "cache1", engine: "redis", engine_version: "6.0", size: "Basic C 1", storage_gb: null, max_severity: "high",
  counts: { high: 1, medium: 2, low: 0, info: 1 }, cross_region_copy: null, support_status: "unknown",
  resource_id: "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Cache/redis/cache1", has_in_database: false, ...over,
});
const detail = {
  ...row(),
  asset: { name: "cache1", in_database: null },
  findings: [{ rule: "security.non_tls_port", severity: "high", title: "Non-TLS port 6379 is enabled",
    evidence: "security.non_tls_port", value: true, doc: "https://learn.microsoft.com/en-us/azure/templates/microsoft.cache/redis",
    advice: "Disable the non-SSL port." }],
};

describe("database assessment", () => {
  it("lists assessed databases, shows failed sources, filters and opens the evidence", async () => {
    const { api, calls } = fakeApi([
      { method: "GET", path: "/assessment/runs", reply: { sources: ["aws", "azure"], runs: [run] } },
      { method: "GET", path: "/assessment/assets", reply: [row()] },
      { method: "GET", path: "/assessment/assets/a1", reply: detail },
    ]);
    renderAt(<Assessment />, { api, user: me({}, { approve: false, operate: true }) });
    expect(await screen.findByText("cache1")).toBeInTheDocument();
    expect(screen.getByText(/Failed: aws \(ExpiredToken: x\)/)).toBeInTheDocument();
    expect(screen.getByText("1 high · 2 med · 0 low · 1 info")).toBeInTheDocument();
    // copy outside region and support status: shown as unknown, never guessed
    expect(screen.getAllByText("unknown", { selector: "td" })).toHaveLength(2);
    await userEvent.selectOptions(screen.getByLabelText("Severity"), "high");
    await waitFor(() => expect(calls.filter((c) => c.path === "/assessment/assets").at(-1)!.query).toMatchObject({ severity: "high" }));
    await userEvent.click(screen.getByRole("button", { name: "Details" }));
    const panel = await screen.findByRole("region", { name: "Database details" });
    expect(await within(panel).findByText("Non-TLS port 6379 is enabled")).toBeInTheDocument();
    expect(within(panel).getByRole("link", { name: "Documentation" })).toHaveAttribute("href", detail.findings[0]!.doc);
    expect(within(panel).getByText(/registered in OPLIA_DATABASES/)).toBeInTheDocument();
  });

  it("runs an assessment and reports an API error", async () => {
    let n = 0;
    const { api, calls } = fakeApi([
      { method: "GET", path: "/assessment/runs", reply: { sources: ["azure"], runs: [] } },
      { method: "GET", path: "/assessment/assets", reply: [] },
      { method: "POST", path: "/assessment/runs", reply: () => (++n === 1 ? { id: "r2" } : new Error("boom")) },
    ]);
    renderAt(<Assessment />, { api, user: me({}, { approve: false, operate: true }) });
    expect(await screen.findByText(/No assessment has run yet/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Run assessment" }));
    await waitFor(() => expect(calls.filter((c) => c.method === "POST")).toHaveLength(1));
    await waitFor(() => expect(calls.filter((c) => c.path === "/assessment/assets").length).toBeGreaterThan(1));
    await userEvent.click(screen.getByRole("button", { name: "Run assessment" }));
    expect(await screen.findByText(/boom/)).toBeInTheDocument();
  });

  it("exports the filtered list as CSV through the API", async () => {
    const { api } = fakeApi([
      { method: "GET", path: "/assessment/runs", reply: { sources: ["azure"], runs: [run] } },
      { method: "GET", path: "/assessment/assets", reply: [row()] },
    ]);
    const texts: { path: string; query?: unknown }[] = [];
    api.getText = async (path, query) => { texts.push({ path, query }); return "cloud,name\nazure,cache1\n"; };
    const created: Blob[] = [];
    URL.createObjectURL = (b: Blob) => { created.push(b); return "blob:x"; };
    URL.revokeObjectURL = () => {};
    renderAt(<Assessment />, { api, user: me({}, { approve: false, operate: true }), path: "/?cloud=azure", route: "/" });
    await screen.findByText("cache1");
    await userEvent.click(screen.getByRole("button", { name: "Export CSV" }));
    await waitFor(() => expect(texts).toEqual([{ path: "/assessment/export.csv", query: { cloud: "azure", severity: undefined } }]));
    expect(created[0]!.type).toBe("text/csv");
  });
});
