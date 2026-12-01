import { createHmac } from "node:crypto";

import { expect, test, type Page } from "@playwright/test";

// Needs: console at baseURL (/api proxied to the API), oplia-dev-idp, and the API started with
// OPLIA_SECRET_WEBHOOK_HMAC_SECRET=$OPLIA_E2E_WEBHOOK_SECRET on a fresh database.
const SECRET = process.env.OPLIA_E2E_WEBHOOK_SECRET ?? "local-test-secret";

async function driftEvent(page: Page, zone: string): Promise<string> {
  const body = JSON.stringify({
    zone_name: zone, cloud: "aws", account_id: "111122223333", blueprint: "control-tower-standard",
    target_cicd: "github", detail: "security group opened to 0.0.0.0/0",
  });
  const ts = String(Math.floor(Date.now() / 1000));
  const sig = "sha256=" + createHmac("sha256", SECRET).update(`${ts}.${body}`).digest("hex");
  const res = await page.request.post("/api/webhooks/drift", {
    data: body,
    headers: { "Content-Type": "application/json", "X-OPLIA-Timestamp": ts, "X-OPLIA-Delivery": `e2e-${zone}-${ts}-${Math.random()}`, "X-OPLIA-Signature": sig },
  });
  expect(res.status(), await res.text()).toBe(202);
  return ((await res.json()) as { id: string }).id;
}

async function signIn(page: Page, user: string) {
  await page.goto("/");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("button", { name: new RegExp(`^${user}`) }).click();
  await expect(page.getByRole("heading", { name: "Overview" }).or(page.getByRole("heading", { name: "No access" }))).toBeVisible();
}

async function signOut(page: Page) {
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
}

test.describe.configure({ mode: "serial" });

test("security headers and config are served", async ({ page }) => {
  const res = await page.goto("/");
  const csp = res!.headers()["content-security-policy"] ?? "";
  // the dev setup may run without the container (vite); then there is no CSP to check
  test.skip(!csp, "console not served by the nginx container");
  expect(csp).toContain("default-src 'self'");
  expect(csp).toContain("frame-ancestors 'none'");
  expect(res!.headers()["x-content-type-options"]).toBe("nosniff");
  expect(res!.headers()["cache-control"]).toBe("no-store");
  const cfg = await (await page.request.get("/config.json")).json();
  expect(cfg).toMatchObject({ clientId: "oplia-console", apiBase: "/api" });
});

test("approver approves, engages and releases the kill switch; operator is blocked; no-role user has no access", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));

  const id = await driftEvent(page, "e2e-zone-a");
  await driftEvent(page, "e2e-zone-b");

  await signIn(page, "alice");
  await expect(page.locator(".who")).toContainText("oplia-approver");
  await page.goto(`/proposals/${id}`);
  await expect(page.getByRole("heading", { name: "drift.remediate" })).toBeVisible();
  await page.getByRole("button", { name: "Approve" }).click();
  const dlg = page.getByRole("dialog");
  await dlg.getByLabel(/Note/).fill("approved by e2e");
  await dlg.getByRole("button", { name: "Approve" }).click();
  await expect(dlg).toBeHidden();
  await expect(page.locator(".badge", { hasText: "APPROVED" }).first()).toBeVisible();
  await expect(page.getByRole("cell", { name: "approved", exact: true })).toBeVisible(); // audit trail row

  await page.getByRole("link", { name: "Overview" }).click();
  await page.getByRole("button", { name: "Engage kill switch" }).click();
  await page.getByRole("dialog").getByLabel(/Reason/).fill("e2e freeze");
  await page.getByRole("dialog").getByRole("button", { name: "Engage" }).click();
  await expect(page.getByText("ENGAGED — all executors stopped")).toBeVisible();
  await page.getByRole("button", { name: "Verify audit chain" }).click();
  await expect(page.getByRole("status").filter({ hasText: /^Intact/ })).toBeVisible();
  await signOut(page);

  await signIn(page, "bob");
  await expect(page.getByRole("button", { name: /kill switch/ })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Audit log", exact: true })).toHaveCount(0);
  await page.goto(`/proposals/${id}`);
  await expect(page.getByRole("button", { name: "Execute" })).toBeDisabled();
  await expect(page.getByText(/kill switch is engaged/)).toBeVisible();
  // the API refuses the approver-only call even if the UI were bypassed
  const token = await page.evaluate(() => {
    const k = Object.keys(sessionStorage).find((x) => x.startsWith("oidc.user:"));
    return k ? (JSON.parse(sessionStorage.getItem(k)!) as { access_token: string }).access_token : "";
  });
  const forbidden = await page.request.post("/api/kill-switch", {
    data: { engaged: false, reason: "operator tries" }, headers: { Authorization: `Bearer ${token}` },
  });
  expect(forbidden.status()).toBe(403);
  await signOut(page);

  await signIn(page, "alice");
  await page.getByRole("button", { name: "Release kill switch" }).click();
  await page.getByRole("dialog").getByLabel(/Reason/).fill("e2e done");
  await page.getByRole("dialog").getByRole("button", { name: "Release" }).click();
  await expect(page.getByText("Released — executors may run")).toBeVisible();
  await signOut(page);

  await signIn(page, "dave");
  await expect(page.getByRole("heading", { name: "No access" })).toBeVisible();

  expect(errors, errors.join("\n")).toEqual([]);
});

test("deep link survives sign-in and an unknown route shows not found", async ({ page }) => {
  await page.goto("/audit");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("button", { name: /^carol/ }).click();
  await expect(page.getByRole("heading", { name: "Audit log" })).toBeVisible();
  await expect(page).toHaveURL(/\/audit$/);
  await page.goto("/no-such-page");
  await expect(page.getByRole("heading", { name: "Not found" })).toBeVisible();
});

test("losing the API shows a banner and greys out the data; it clears when the API is back", async ({ page }) => {
  await signIn(page, "carol");
  await expect(page.getByRole("alert")).toHaveCount(0);
  await page.route("**/api/**", (route) => route.abort("connectionrefused"));
  await page.getByRole("link", { name: "Proposals" }).click();
  await expect(page.locator(".conn-banner")).toContainText("Connection to the OPLIA API lost — data on screen may be out of date");
  await expect(page.locator("main.content")).toHaveClass(/stale/);
  await page.unroute("**/api/**");
  await page.getByRole("button", { name: "Retry now" }).click();
  await expect(page.locator(".conn-banner")).toHaveCount(0);
  await expect(page.locator("main.content")).not.toHaveClass(/stale/);
});

test("an approver saves an integration setting directly: no proposal, audited, operators cannot save", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  await signIn(page, "alice");
  await page.getByRole("link", { name: "Integrations" }).click();
  await page.getByRole("button", { name: "Edit settings of github" }).click();
  const dlg = page.getByRole("dialog");
  // the API under test uses environment secrets: no secret fields, and the dialog says how to set them
  await expect(dlg.getByLabel(/^Secret /)).toHaveCount(0);
  await expect(dlg.getByText(/OPLIA_SECRET_<NAME>/)).toBeVisible();
  await expect(dlg.getByText(/proposal/i)).toHaveCount(0);
  await dlg.getByLabel(/OPLIA_CICD__GITHUB_REPOSITORY/).fill("acme/e2e-infra");
  await dlg.getByRole("button", { name: "Save" }).click();
  await expect(dlg).toBeHidden();
  await expect(page.getByRole("status").filter({ hasText: "Saved github" })).toContainText("OPLIA_CICD__GITHUB_REPOSITORY");
  await page.getByRole("button", { name: "Edit settings of github" }).click();
  await expect(page.getByRole("dialog").getByLabel(/OPLIA_CICD__GITHUB_REPOSITORY/)).toHaveValue("acme/e2e-infra");
  await page.getByRole("dialog").getByRole("button", { name: "Cancel" }).click();
  // no proposal was created; the save is in the audit log
  await page.getByRole("link", { name: "Proposals" }).click();
  await expect(page.getByText("settings.integration")).toHaveCount(0);
  await page.getByRole("link", { name: "Audit log" }).click();
  await expect(page.getByText("settings_saved").first()).toBeVisible();
  await signOut(page);
  // operators see the status but cannot change settings
  await signIn(page, "bob");
  await page.getByRole("link", { name: "Integrations" }).click();
  await expect(page.getByRole("button", { name: /Edit settings of/ })).toHaveCount(0);
  expect(errors, errors.join("\n")).toEqual([]);
});

test("an approver uses the Connect screen: tests a database, sees validation, and every test is audited", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => m.type() === "error" && !/status of 4\d\d/.test(m.text()) && errors.push(m.text()));
  const typed = `e2e-pw-${Math.random().toString(36).slice(2)}`;

  await signIn(page, "bob");
  await page.getByRole("link", { name: "Connect" }).click();
  await expect(page.getByRole("heading", { name: "Connect" })).toBeVisible();
  await expect(page.getByText("Only approvers can test and save connections.").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Add database by hand" })).toHaveCount(0);
  await signOut(page);

  await signIn(page, "alice");
  await page.getByRole("link", { name: "Connect" }).click();
  // the API under test uses environment secrets: the screen says secrets cannot be saved here, and why
  await expect(page.getByText(/OPLIA_SECRET_PROVIDER=env/)).toBeVisible();
  await expect(page.getByText(/its own identity/)).toBeVisible();

  // Azure: an invalid tenant ID is refused by the server, shown in the form, nothing saved
  const azure = page.locator("section", { has: page.getByRole("heading", { name: "Azure" }) });
  await azure.locator("#az-auth").selectOption("service_principal");
  await azure.getByLabel("Tenant ID").fill("not-a-guid");
  await azure.getByLabel("Client (application) ID").fill("22222222-2222-2222-2222-222222222222");
  await azure.getByRole("button", { name: "Save" }).click();
  await expect(azure.getByRole("alert")).toContainText("Tenant ID");

  // a database: test against a closed port (read-only check fails cleanly, the password is never echoed)
  await page.getByRole("button", { name: "Add database by hand" }).click();
  const form = page.getByRole("form", { name: "Add database" });
  await form.getByLabel("Name").fill("e2e-db");
  await form.getByLabel("Host").fill("127.0.0.1");
  await form.getByLabel("Port").fill("1");
  await form.getByLabel("Database").fill("app");
  await form.getByLabel("User").fill("oplia");
  await form.getByLabel("Password").fill(typed);
  await form.getByRole("button", { name: "Test" }).click();
  await expect(form.getByText(/^Test failed:/)).toBeVisible();
  await expect(page.getByText(typed)).toHaveCount(0);
  // saving needs a secret store; with env secrets the error names the variable to set
  await form.getByRole("button", { name: "Save" }).click();
  await expect(form.getByRole("alert")).toContainText("OPLIA_SECRET_DB_E2E_DB_DSN");
  await expect(page.getByText(typed)).toHaveCount(0);

  // the test is in the audit log, without the password
  await page.getByRole("link", { name: "Audit log", exact: true }).click();
  await expect(page.getByText("connect_test").first()).toBeVisible();
  await expect(page.getByText(typed)).toHaveCount(0);
  expect(errors, errors.join("\n")).toEqual([]);
});

// Needs: a PostgreSQL at 127.0.0.1:5432 (CI service) acting as the discovered RDS endpoint, and the API started with
// OPLIA_SECRET_DB_ORDERS_PG_DSN (env secrets: the password can be tested from the form but not stored by it).
const PG_PASSWORD = process.env.OPLIA_E2E_PG_PASSWORD;

test("discovered cloud database: connect AWS, see the RDS database, Connect, test, save, it appears in Databases", async ({ page }) => {
  test.skip(!PG_PASSWORD, "needs OPLIA_E2E_PG_PASSWORD and a PostgreSQL at 127.0.0.1:5432");
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  // Discovery is mocked: no real AWS account. The row is what the AWS collector returns for an RDS instance.
  await page.route("**/api/connect/discovered", (route) => route.fulfill({ json: {
    connected: true, aws_regions: ["eu-west-1"], azure_subscriptions: [], errors: [],
    rows: [{ cloud: "aws", region: "eu-west-1", scope: "111122223333", kind: "rds:db", name: "orders-pg",
      resource_id: "arn:aws:rds:eu-west-1:111122223333:db:orders-pg", cloud_engine: "postgres", engine_version: "16.4",
      host: "127.0.0.1", port: 5432, port_source: "api", connectable: true, reason: null, registered_as: null,
      prefill: { engine: "postgres", cloud: "aws", host: "127.0.0.1", port: 5432, tls: "", name: "orders-pg",
        description: "aws rds:db orders-pg (eu-west-1)" } },
    { cloud: "aws", region: "eu-west-1", scope: "111122223333", kind: "dynamodb:table", name: "carts",
      resource_id: "arn:aws:dynamodb:eu-west-1:111122223333:table/carts", cloud_engine: "dynamodb", engine_version: null,
      host: null, port: null, port_source: null, connectable: false, registered_as: null,
      reason: "DynamoDB has no SQL connection; OPLIA reads it through the AWS API only (DB assessment)." }],
  } }));
  await signIn(page, "alice");
  await page.getByRole("link", { name: "Connect" }).click();
  // connect AWS: save a region (the real API validates and saves it directly, audited)
  const awsCard = page.locator("section", { has: page.getByRole("heading", { name: "AWS" }) });
  await awsCard.getByLabel("AWS regions").fill("eu-west-1");
  await awsCard.getByRole("button", { name: "Save" }).click();
  await expect(awsCard.getByText(/regions eu-west-1/)).toBeVisible();

  await page.getByRole("button", { name: "Discover" }).click();
  const table = page.getByRole("region", { name: "Discovered databases" });
  await expect(table.getByText("orders-pg")).toBeVisible();
  await expect(table.getByText(/DynamoDB has no SQL connection/)).toBeVisible();
  await table.getByRole("button", { name: "Connect orders-pg" }).click();
  const form = page.getByRole("form", { name: "Add database" });
  await expect(form.getByLabel("Host")).toHaveValue("127.0.0.1");
  await expect(form.getByLabel("Port")).toHaveValue("5432");
  await form.getByLabel("Database").fill("oplia_test");
  await form.getByLabel("User").fill("postgres");
  await form.getByLabel("Password").fill(PG_PASSWORD!);
  await form.getByRole("button", { name: "Test" }).click();
  await expect(form.getByText(/^Test passed/)).toBeVisible();          // a real connection to the real PostgreSQL
  // env secrets on this API: the password is not stored by the form; the DSN secret exists as a variable
  await form.getByLabel("Password").fill("");
  await form.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Saved.")).toBeVisible();

  await page.getByRole("link", { name: "Databases", exact: true }).click();
  await expect(page).toHaveURL(/\/databases/);
  // React Router commits the navigation in a transition: the URL changes before the Connect page (whose
  // "Databases" card is also a region named "Databases") is unmounted. Wait until the Connect page is gone.
  await expect(page.getByRole("heading", { level: 1, name: "Connect" })).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1, name: "Databases" })).toBeVisible();
  const row = page.getByRole("region", { name: "Databases", exact: true }).getByRole("row", { name: /orders-pg/ });
  await expect(row).toBeVisible();
  await row.getByRole("button", { name: "Check now" }).click();
  await expect(row.getByText("CONNECTED")).toBeVisible();
  await page.getByRole("link", { name: "Audit log", exact: true }).click();
  await expect(page.getByText("connect_saved").first()).toBeVisible();
  await expect(page.getByText(PG_PASSWORD!)).toHaveCount(0);
  expect(errors, errors.join("\n")).toEqual([]);
});
