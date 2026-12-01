import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { ApiError } from "../api";
import Connect from "../pages/Connect";
import type { ConnectStatus } from "../types";
import { fakeApi, me, renderAt } from "./helpers";

const SECRET = "typed-secret-0001";

function status(over: Partial<ConnectStatus> = {}): ConnectStatus {
  return {
    secret_store: { kind: "aws-secrets-manager", writable: true, where: "AWS Secrets Manager (ap-south-1), secret names coc/<name>",
      note: "", bootstrap: "OPLIA reaches the secret store with its own identity" },
    aws: { auth: "default", regions: ["ap-south-1"], secrets: [{ name: "aws_access_key_id", present: false }, { name: "aws_secret_access_key", present: false }] },
    azure: { auth: "default", tenant_id: "", client_id: "", subscriptions: [], secrets: [{ name: "azure_client_secret", present: false }] },
    databases: [{ name: "shop-src", engine: "postgres", cloud: "aws", role: "primary", database: "shop",
      connection: { host: "db.example", port: 5432, username: "oplia", tls: "", tls_ca_file: "" },
      secret_name: "db_shop_src_dsn", secret_present: true }],
    engines: [{ engine: "postgres", default_port: 5432, tls_options: ["", "require"] }, { engine: "mysql", default_port: 3306, tls_options: [""] }],
    applies: "Saved at once in this API.",
    ...over,
  };
}

describe("Connect", () => {
  it("shows where secrets go and the bootstrap note; operators cannot test or save", async () => {
    const { api } = fakeApi([{ method: "GET", path: "/connect", reply: status() }]);
    renderAt(<Connect />, { api, user: me({ roles: ["oplia-operator"] }, { approve: false, operate: true }) });
    expect(await screen.findByText(/AWS Secrets Manager \(ap-south-1\)/)).toBeInTheDocument();
    expect(screen.getByText(/its own identity/)).toBeInTheDocument();
    expect(screen.getAllByText(/Only approvers can test and save/)).toHaveLength(2);
    expect(screen.queryByRole("button", { name: "Add database by hand" })).toBeNull();
    expect(screen.getByText("shop-src")).toBeInTheDocument();
  });

  it("tests and saves an AWS access key; the key is sent once and cleared", async () => {
    const { api, calls } = fakeApi([
      { method: "GET", path: "/connect", reply: status() },
      { method: "POST", path: "/connect/aws/test", reply: { ok: true, account: "111122223333", arn: "arn:aws:iam::111122223333:user/oplia", error: null } },
      { method: "PUT", path: "/connect/aws", reply: { saved: true, secrets: [{ name: "aws_access_key_id", version: "v1" }, { name: "aws_secret_access_key", version: "v1" }] } },
    ]);
    renderAt(<Connect />, { api, user: me() });
    fireEvent.change(await screen.findByLabelText("Credentials", { selector: "#aws-auth" }), { target: { value: "access_key" } });
    fireEvent.change(screen.getByLabelText("Access key ID"), { target: { value: "AKIAEXAMPLEEXAMPLE01" } });
    fireEvent.change(screen.getByLabelText("Secret access key"), { target: { value: SECRET } });
    const aws = screen.getByRole("heading", { name: "AWS" }).closest("section")!;
    fireEvent.click(aws.querySelector("button[type=button]")!);
    expect(await screen.findByText(/Test passed: account 111122223333/)).toBeInTheDocument();
    fireEvent.click(aws.querySelector("button[type=submit]")!);
    expect(await screen.findByText(/Secrets written: aws_access_key_id, aws_secret_access_key/)).toBeInTheDocument();
    const put = calls.find((c) => c.method === "PUT")!;
    expect(put.body).toEqual({ auth: "access_key", regions: ["ap-south-1"], access_key_id: "AKIAEXAMPLEEXAMPLE01", secret_access_key: SECRET });
    expect((screen.getByLabelText("Secret access key") as HTMLInputElement).value).toBe("");
  });

  it("shows the server's validation error for Azure", async () => {
    const { api } = fakeApi([
      { method: "GET", path: "/connect", reply: status() },
      { method: "PUT", path: "/connect/azure", reply: new ApiError(422, "Tenant ID: 'x' is not a GUID") },
    ]);
    renderAt(<Connect />, { api, user: me() });
    fireEvent.change(await screen.findByLabelText("Credentials", { selector: "#az-auth" }), { target: { value: "service_principal" } });
    fireEvent.change(screen.getByLabelText("Tenant ID"), { target: { value: "x" } });
    const az = screen.getByRole("heading", { name: "Azure" }).closest("section")!;
    fireEvent.click(az.querySelector("button[type=submit]")!);
    expect(await screen.findByText(/is not a GUID/)).toBeInTheDocument();
  });

  it("adds a database: the port follows the engine, a failed test is shown, then it saves", async () => {
    const { api, calls } = fakeApi([
      { method: "GET", path: "/connect", reply: status() },
      { method: "POST", path: "/connect/databases/test", reply: { ok: false, error: "OperationalError: password authentication failed", latency_ms: 4 } },
      { method: "PUT", path: "/connect/databases/orders-my", reply: { saved: true, secrets: [{ name: "db_orders_my_dsn", version: "1" }] } },
    ]);
    renderAt(<Connect />, { api, user: me() });
    fireEvent.click(await screen.findByRole("button", { name: "Add database by hand" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "orders-my" } });
    fireEvent.change(screen.getByLabelText("Engine"), { target: { value: "mysql" } });
    expect((screen.getByLabelText("Port") as HTMLInputElement).value).toBe("3306");
    fireEvent.change(screen.getByLabelText("Role"), { target: { value: "dr" } });
    fireEvent.change(screen.getByLabelText("DR copy of"), { target: { value: "shop-src" } });
    fireEvent.change(screen.getByLabelText("Host"), { target: { value: "10.0.0.5" } });
    fireEvent.change(screen.getByLabelText("User"), { target: { value: "oplia" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: SECRET } });
    const form = screen.getByRole("form", { name: "Add database" });
    fireEvent.click(form.querySelector("button[type=button]")!);
    expect(await screen.findByText(/Test failed: OperationalError/)).toBeInTheDocument();
    fireEvent.click(form.querySelector("button[type=submit]")!);
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    const put = calls.find((c) => c.method === "PUT")!;
    expect(put.body).toMatchObject({ name: "orders-my", engine: "mysql", role: "dr", dr_of: "shop-src", host: "10.0.0.5", port: 3306, username: "oplia", password: SECRET });
    expect(await screen.findByText("Saved.")).toBeInTheDocument();
  });

  it("removes a database after confirming in the page", async () => {
    const { api, calls } = fakeApi([
      { method: "GET", path: "/connect", reply: status() },
      { method: "DELETE", path: "/connect/databases/shop-src", reply: { removed: "shop-src", secret_deleted: true, note: "" } },
    ]);
    renderAt(<Connect />, { api, user: me() });
    fireEvent.click(await screen.findByRole("button", { name: "Remove" }));
    const dialog = await screen.findByRole("dialog", { name: "Remove shop-src?" });
    expect(calls.some((c) => c.method === "DELETE")).toBe(false);   // nothing removed before confirming
    fireEvent.click(dialog.querySelector("button[type=submit]")!);
    await waitFor(() => expect(calls.some((c) => c.method === "DELETE")).toBe(true));
    expect(await screen.findByText("Removed.")).toBeInTheDocument();
  });

  it("explains that the env provider cannot save secrets", async () => {
    const { api } = fakeApi([{ method: "GET", path: "/connect", reply: status({ secret_store: { kind: "env", writable: false,
      where: "process environment (OPLIA_SECRET_*)", note: "Secrets cannot be saved from the console on this control plane: OPLIA_SECRET_PROVIDER=env.",
      bootstrap: "b" } }) }]);
    renderAt(<Connect />, { api, user: me() });
    expect(await screen.findByText(/OPLIA_SECRET_PROVIDER=env/)).toBeInTheDocument();
  });
});
