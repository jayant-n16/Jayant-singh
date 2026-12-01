import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import Connect from "../pages/Connect";
import type { ConnectStatus, DiscoveredList } from "../types";
import { fakeApi, me, renderAt } from "./helpers";

const st: ConnectStatus = {
  secret_store: { kind: "azure-key-vault", writable: true, where: "Azure Key Vault kv1", note: "", bootstrap: "own identity" },
  aws: { auth: "default", regions: ["eu-west-1"], secrets: [] },
  azure: { auth: "default", tenant_id: "", client_id: "", subscriptions: [], secrets: [] },
  databases: [],
  engines: [{ engine: "postgres", default_port: 5432, tls_options: ["", "require"] }, { engine: "mysql", default_port: 3306, tls_options: [""] }],
  applies: "Saved at once.",
};

const found: DiscoveredList = {
  connected: true, aws_regions: ["eu-west-1"], azure_subscriptions: [], errors: [],
  rows: [
    { cloud: "aws", region: "eu-west-1", scope: "123", kind: "rds:db", name: "orders-pg", resource_id: "arn:pg",
      cloud_engine: "postgres", engine_version: "16.4", host: "orders-pg.abc.eu-west-1.rds.amazonaws.com", port: 5432,
      port_source: "api", connectable: true, reason: null, registered_as: null,
      prefill: { engine: "postgres", cloud: "aws", host: "orders-pg.abc.eu-west-1.rds.amazonaws.com", port: 5432,
        tls: "require", name: "orders-pg", description: "aws rds:db orders-pg (eu-west-1)" } },
    { cloud: "aws", region: "eu-west-1", scope: "123", kind: "rds:db", name: "shop-my", resource_id: "arn:my",
      cloud_engine: "mysql", engine_version: "8.0", host: "shop-my.abc.rds.amazonaws.com", port: 3306, port_source: "api",
      connectable: true, reason: null, registered_as: "shop-my",
      prefill: { engine: "mysql", cloud: "aws", host: "shop-my.abc.rds.amazonaws.com", port: 3306, tls: "", name: "shop-my", description: "" } },
    { cloud: "aws", region: "eu-west-1", scope: "123", kind: "dynamodb:table", name: "carts", resource_id: "arn:ddb",
      cloud_engine: "dynamodb", engine_version: null, host: null, port: null, port_source: null, connectable: false,
      reason: "DynamoDB has no SQL connection; OPLIA reads it through the AWS API only (DB assessment).", registered_as: null },
  ],
};

describe("Connect: discovered databases", () => {
  it("lists cloud databases; Connect pre-fills the form, the approver adds the login, tests and saves", async () => {
    const { api, calls } = fakeApi([
      { method: "GET", path: "/connect", reply: st },
      { method: "GET", path: "/connect/discovered", reply: found },
      { method: "POST", path: "/connect/databases/test", reply: { ok: true, detail: "PostgreSQL 16.4", latency_ms: 9 } },
      { method: "PUT", path: "/connect/databases/orders-pg", reply: { saved: true, secrets: [] } },
    ]);
    renderAt(<Connect />, { api, user: me() });
    fireEvent.click(await screen.findByRole("button", { name: "Discover" }));
    const table = await screen.findByRole("region", { name: "Discovered databases" });
    expect(within(table).getByText(/DynamoDB has no SQL connection/)).toBeInTheDocument();
    expect(within(table).queryByRole("button", { name: "Connect carts" })).toBeNull();      // not connectable
    expect(within(table).queryByRole("button", { name: "Connect shop-my" })).toBeNull();    // already registered
    expect(within(table).getByText(/as shop-my/)).toBeInTheDocument();
    fireEvent.click(within(table).getByRole("button", { name: "Connect orders-pg" }));
    expect((screen.getByLabelText("Host") as HTMLInputElement).value).toBe("orders-pg.abc.eu-west-1.rds.amazonaws.com");
    expect((screen.getByLabelText("Port") as HTMLInputElement).value).toBe("5432");
    expect((screen.getByLabelText("Engine") as HTMLSelectElement).value).toBe("postgres");
    expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe("orders-pg");
    expect((screen.getByLabelText("TLS") as HTMLSelectElement).value).toBe("require");
    fireEvent.change(screen.getByLabelText("Database"), { target: { value: "orders" } });
    fireEvent.change(screen.getByLabelText("User"), { target: { value: "oplia_ro" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "typed-pw-0001" } });
    const form = screen.getByRole("form", { name: "Add database" });
    fireEvent.click(form.querySelector("button[type=button]")!);
    await waitFor(() => expect(calls.some((c) => c.path === "/connect/databases/test")).toBe(true));
    fireEvent.click(form.querySelector("button[type=submit]")!);
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    expect(calls.find((c) => c.method === "PUT")!.body).toMatchObject({
      name: "orders-pg", engine: "postgres", cloud: "aws", host: "orders-pg.abc.eu-west-1.rds.amazonaws.com", port: 5432,
      database: "orders", username: "oplia_ro", password: "typed-pw-0001", tls: "require" });
  });

  it("with no cloud connected it says how to connect one", async () => {
    const { api } = fakeApi([
      { method: "GET", path: "/connect", reply: st },
      { method: "GET", path: "/connect/discovered", reply: { connected: false, aws_regions: [], azure_subscriptions: [], rows: [], errors: [],
        how: "No cloud is connected for discovery. Save AWS regions or Azure subscriptions …" } },
    ]);
    renderAt(<Connect />, { api, user: me() });
    fireEvent.click(await screen.findByRole("button", { name: "Discover" }));
    expect(await screen.findByText(/No cloud is connected for discovery/)).toBeInTheDocument();
  });

  it("operators can discover but not connect", async () => {
    const { api } = fakeApi([
      { method: "GET", path: "/connect", reply: st },
      { method: "GET", path: "/connect/discovered", reply: found },
    ]);
    renderAt(<Connect />, { api, user: me({ roles: ["oplia-operator"] }, { approve: false, operate: true }) });
    fireEvent.click(await screen.findByRole("button", { name: "Discover" }));
    await screen.findByRole("region", { name: "Discovered databases" });
    expect(screen.queryByRole("button", { name: /^Connect / })).toBeNull();
  });
});
