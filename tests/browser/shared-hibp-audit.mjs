import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { chromium, firefox } from "playwright";
import { employeeFixture } from "../fixtures/employee.ts";
import { createKey, sealLogin } from "../../src/human-vault/web/crypto.mjs";

const engine = process.env.OPENPASS_TEST_SHARED_AUDIT_BROWSER ?? "chromium";
assert.ok(["chromium", "firefox"].includes(engine));

test("manual Family and shared checks render only the selected vault's incident in " + engine,
  { timeout: 70_000 }, async t => {
    const fixture = await employeeFixture(t, true, undefined, true);
    const alice = await fixture.signIn("alice", "studio");
    async function create(family) {
      const id = randomUUID();
      const code = randomUUID();
      const key = await createKey(id, code);
      const path = (family ? "/v1/household-vaults/" : "/v1/shared-vaults/") + id;
      await alice.request(path, 201, "PUT", { salt: key.salt, wrapped: key.wrapped,
        ...(family && { family: "incident-family", group: "incident-history" }) });
      const current = await alice.request(path);
      const item = randomUUID();
      await alice.request(path + "/items/" + item, 201, "PUT", { expectedVersion: 0,
        ...(family ? { audienceVersion: current.audience.version } : { keyGeneration: 1 }),
        envelope: await sealLogin(key.key, id, item, 1, { title: "Synthetic login",
          website: "https://example.test/login", username: "synthetic@example.test",
          password: "synthetic-secret", attachment: null }) });
      return { id, code, path };
    }
    const family = await create(true);
    const shared = await create(false);
    const browser = await (engine === "firefox" ? firefox.launch() : chromium.launch({ channel: "chromium" }));
    t.after(() => browser.close());
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const requests = [];
    await context.route("https://haveibeenpwned.com/api/v3/breaches", route => {
      requests.push(route.request().url());
      return route.fulfill({ status: 200, contentType: "application/json",
        headers: { "access-control-allow-origin": "*" }, body: JSON.stringify([{
          Name: "Example", Title: "Example Service", Domain: "example.test",
          BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
          ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"],
          IsVerified: true, IsFabricated: false, IsSensitive: false, IsRetired: false,
          IsSpamList: false, IsMalware: false, IsStealerLog: false,
        }, {
          Name: "HeldExample", Title: "Unverified Example", Domain: "example.test",
          BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
          ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"],
          IsVerified: false, IsFabricated: false, IsSensitive: false, IsRetired: false,
          IsSpamList: false, IsMalware: false, IsStealerLog: false,
        }]) });
    });
    const page = await context.newPage();
    page.setDefaultTimeout(8000);
    fixture.claims("alice");
    await page.goto(fixture.origin + "/auth/login");
    await page.locator("#account-button").waitFor();
    await page.goto(fixture.origin + "/shared/");
    await page.locator("#vault").waitFor();
    const header = (await page.request.get(fixture.origin + "/shared/")).headers()["content-security-policy"];
    assert.match(header, /connect-src 'self' https:\/\/haveibeenpwned\.com/);
    await page.evaluate(async scopes => {
      const { accountAuditSessionBinding, startAccountHibpProgress } = await import(
        "/assets/account-hibp-progress.mjs");
      const session = await (await fetch("/v1/session")).json();
      startAccountHibpProgress(await accountAuditSessionBinding(session), scopes);
    }, [{ kind: "personal", id: "synthetic-personal" }, { kind: "family", id: family.id },
      { kind: "shared", id: shared.id }]);

    async function audit(vault) {
      await page.selectOption("#vault", vault.id);
      await page.fill("#unlock-code", vault.code);
      await page.click("#open");
      await page.locator("#unlocked").waitFor();
      await page.click("#incidents summary");
      await page.click("#audit-incidents");
      await page.getByText("1 encrypted incident updates saved", { exact: false }).waitFor({ timeout: 20_000 });
      const status = await page.locator("#incident-audit-status").innerText();
      assert.match(status, /Audit incomplete\. No all-clear is available/);
      assert.match(status, /1 source check held/);
      assert.match(status, /Catalog fetched/);
      assert.match(status, /Covered domains: example\.test/);
      assert.match(status, /Account-wide audit in progress: 0 of 3 scopes checked/,
        "a held source cannot credit Family or shared progress");
      await page.click("#load-incidents");
      await page.locator("#incident-history").getByText("example.test").waitFor();
      assert.equal((await alice.request(vault.path + "/incidents")).length, 1);
      await page.click("#lock");
      assert.equal(await page.locator("#incident-history").innerText(), "");
      await page.fill("#unlock-code", vault.code);
      await page.click("#open");
      await page.waitForFunction(() => /Historical audit incomplete.*Covered domains: example\.test/s
        .test(document.getElementById("incident-audit-status")?.textContent ?? ""));
      await page.click("#lock");
    }
    assert.deepEqual(await alice.request(shared.path + "/incidents"), []);
    await audit(family);
    assert.deepEqual(await alice.request(shared.path + "/incidents"), []);
    await audit(shared);
    assert.deepEqual(requests, ["https://haveibeenpwned.com/api/v3/breaches"]);
  });
