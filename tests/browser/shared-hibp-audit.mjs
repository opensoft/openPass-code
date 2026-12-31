import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { chromium, firefox } from "playwright";
import { employeeFixture } from "../fixtures/employee.ts";
import { createKey, openBreachMonitoring, openIncidentRecord, sealBreachMonitoring, sealIncidentRecord, sealLogin, unlockKey } from
  "../../src/human-vault/web/crypto.mjs";
import { employeeIncidentVault, openWorkIncident, sealWork, sealWorkIncident } from
  "../../src/human-vault/web/employee-crypto.mjs";
import { inventoryHibpAuditScopes } from "../../src/human-vault/web/hibp-audit.mjs";
import { incidentView, reconcileValidatedIncident } from "../../src/human-vault/web/incident-response.mjs";
import { defaultBreachMonitoring, recordBreachAudit, setBreachMonitoringChoice } from
  "../../src/human-vault/web/breach-monitoring.mjs";

const engine = process.env.OPENPASS_TEST_SHARED_AUDIT_BROWSER ?? "chromium";
assert.ok(["chromium", "firefox"].includes(engine));
const eligibleNotice = { Name: "Example", Title: "Example Service", Domain: "example.test",
  BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
  ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"],
  IsVerified: true, IsFabricated: false, IsSensitive: false, IsRetired: false,
  IsSpamList: false, IsMalware: false, IsStealerLog: false };

async function createSharedLogin(alice, family, website = "https://example.test/login") {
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
      website, username: "synthetic@example.test",
      password: "synthetic-secret", attachment: null }) });
  return { id, item, code, path, key: key.key };
}

test("an old generic notice cannot reopen Family, shared or Employee history after access loss in " + engine,
  { timeout: 120_000 }, async t => {
    const fixture = await employeeFixture(t, true, undefined, true);
    const alice = await fixture.signIn("alice", "studio");
    const bob = await fixture.signIn("bob", "studio");
    const shared = await createSharedLogin(alice, false);
    const family = await createSharedLogin(alice, true);
    const caseId = randomUUID();
    const report = { source: "synthetic-source", notice: "old-notice", revision: 1,
      reportedOn: "2026-12-01", host: "example.test", state: "active", types: ["credentials"] };
    const record = (vault, item) => reconcileValidatedIncident(null, vault, report,
      [{ itemId: item, itemVersion: 1, origin: "https://example.test", relationship: "affected" }]).record;
    const sharedRecord = record(shared.id, shared.item);
    await alice.request(shared.path + "/incidents/" + caseId, 200, "PUT", {
      item: shared.item, expectedItemVersion: 1, keyGeneration: 1, expectedVersion: 0,
      sealed: await sealIncidentRecord(shared.key, shared.id, caseId, 1, sharedRecord),
    });
    await alice.request(shared.path + "/members", 200, "PUT", { subject: "bob", role: "viewer" });
    const familyRecord = record(family.id, family.item);
    const familyAudience = (await alice.request(family.path)).audience.version;
    await alice.request(family.path + "/incidents/" + caseId, 200, "PUT", {
      item: family.item, expectedItemVersion: 1, keyGeneration: 1,
      audienceVersion: familyAudience, expectedVersion: 0,
      sealed: await sealIncidentRecord(family.key, family.id, caseId, 1, familyRecord),
    });
    const invitation = await alice.request("/v1/family/invite", 201, "POST", { subject: "bob" });
    await bob.request("/v1/family/accept", 200, "POST", { id: invitation.id });
    await alice.request(family.path + "/members", 200, "PUT", { subject: "bob", role: "viewer" });

    const access = await alice.act("unlock");
    await bob.act("unlock");
    const item = randomUUID();
    await alice.act("save", { item, generation: 0,
      sealed: await sealWork(access, item, 1, { title: "Synthetic work login",
        website: "https://example.test/login", username: "synthetic@example.test",
        password: "synthetic-secret", attachment: null }) });
    const first = (await alice.act("list")).items.find(row => row.id === item);
    const workRecord = record(employeeIncidentVault(access.scope, item), item);
    await alice.act("incidentwrite", { item, generation: first.generation, case: caseId,
      expectedVersion: 0, expectedItemRevision: 1, audience: first.audience,
      sealed: await sealWorkIncident(access, item, caseId, 1, workRecord) });
    await alice.act("grant", { item, generation: first.generation,
      recipient: "user:bob", role: "viewer" });

    const browser = await (engine === "firefox" ? firefox.launch() : chromium.launch({ channel: "chromium" }));
    t.after(() => browser.close());
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const page = await context.newPage();
    page.setDefaultTimeout(10_000);
    fixture.claims("bob");
    await page.goto(fixture.origin + "/auth/login");
    await page.locator("#account-button").waitFor();
    await page.goto(fixture.origin + "/shared/");
    await page.selectOption("#vault", shared.id);
    await page.fill("#unlock-code", shared.code);
    await page.click("#open");
    await page.locator("#unlocked").waitFor();
    await page.click("#incidents summary");
    await page.click("#load-incidents");
    await page.locator("#incident-history").getByText("example.test").waitFor();
    await alice.request(shared.path + "/members", 200, "PUT", { subject: "bob", role: null });
    await page.click("#load-incidents");
    await page.locator("#locked").waitFor();
    assert.equal(await page.locator("#incident-history").innerText(), "");
    await bob.request(shared.path + "/incidents", 403);

    await page.goto(fixture.origin + "/shared/");
    await page.selectOption("#vault", family.id);
    await page.fill("#unlock-code", family.code);
    await page.click("#open");
    await page.locator("#unlocked").waitFor();
    await page.click("#incidents summary");
    await page.click("#load-incidents");
    await page.locator("#incident-history").getByText("example.test").waitFor();
    await alice.request(family.path + "/members", 200, "PUT", { subject: "bob", role: null });
    if (await page.locator("#load-incidents").isVisible()) await page.click("#load-incidents");
    await page.locator("#locked").waitFor({ timeout: 25_000 });
    assert.equal(await page.locator("#incident-history").innerText(), "");
    await bob.request(family.path + "/incidents", 403);
    assert.equal((await alice.request(family.path + "/incidents")).length, 1);
    assert.equal((await alice.request(family.path)).rotationRequired, true);
    await page.goto(fixture.origin + "/?security=review");
    await page.locator("#security-review-return").waitFor({ state: "visible" });
    await page.goto(fixture.origin + "/shared/#vault=" + family.id);
    await page.locator("#security-review-return").waitFor({ state: "visible" });
    assert.equal(await page.locator("#vault option[value='" + family.id + "']").count(), 0);
    assert.equal(await page.locator("#security-review-vault").isDisabled(), true);
    assert.equal((await page.locator("body").innerText()).includes("example.test"), false,
      "the old return cannot expose a revoked Family vault");

    await page.goto(fixture.origin + "/employee/#company=studio");
    await page.click("#unlock");
    await page.locator("#work").waitFor();
    await page.click("#incidents summary");
    await page.click("#load-incidents");
    await page.locator("#incident-history").getByText("example.test").waitFor();
    await alice.act("grant", { item, generation: first.generation + 1,
      recipient: "user:bob", role: "remove" });
    await page.locator("#locked").waitFor({ timeout: 25_000 });
    assert.equal(await page.locator("#incident-history").innerText(), "");
    assert.deepEqual((await bob.act("incidentlist")).cases, []);

    await page.goto(fixture.origin + "/?security=review");
    await page.locator("#security-review-return").waitFor({ state: "visible" });
    assert.match(await page.locator("#security-review-return").innerText(),
      /Choose a vault, unlock it, then review its current incident history/);
    assert.equal(await page.getByRole("button", { name: "Review Personal history" }).isDisabled(), true);
    assert.equal((await page.locator("body").innerText()).includes("example.test"), false);
    assert.equal((await alice.request(shared.path + "/incidents")).length, 1);
    assert.equal((await alice.act("incidentlist")).cases.length, 1);
    await page.goto(fixture.origin + "/shared/#vault=" + shared.id);
    await page.locator("#security-review-return").waitFor({ state: "visible" });
    assert.equal(await page.locator("#vault option[value='" + shared.id + "']").count(), 0);
    assert.equal(await page.locator("#security-review-vault").isDisabled(), true);
    assert.equal((await page.locator("body").innerText()).includes("example.test"), false,
      "the old return cannot expose a revoked shared vault");
  });

test("manual Family and shared checks render only the selected vault's incident in " + engine,
  { timeout: 70_000 }, async t => {
    const fixture = await employeeFixture(t, true, undefined, true);
    const alice = await fixture.signIn("alice", "studio");
    const family = await createSharedLogin(alice, true);
    const shared = await createSharedLogin(alice, false);
    const browser = await (engine === "firefox" ? firefox.launch() : chromium.launch({ channel: "chromium" }));
    t.after(() => browser.close());
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const requests = [];
    await context.route("https://haveibeenpwned.com/api/v3/breaches", route => {
      requests.push(route.request().url());
      return route.fulfill({ status: 200, contentType: "application/json",
        headers: { "access-control-allow-origin": "*" }, body: JSON.stringify([eligibleNotice,
          { ...eligibleNotice, Name: "HeldExample", Title: "Unverified Example", IsVerified: false }]) });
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

test("Family and Employee keep history without claiming an unmatched saved login in " + engine,
  { timeout: 120_000 }, async t => {
    const fixture = await employeeFixture(t, true, undefined, true);
    const alice = await fixture.signIn("alice", "studio");
    const family = await createSharedLogin(alice, true);
    const shared = await createSharedLogin(alice, false);
    const access = await alice.act("unlock");
    const workItem = randomUUID();
    await alice.act("save", { item: workItem, generation: 0,
      sealed: await sealWork(access, workItem, 1, { title: "Synthetic work login",
        website: "https://example.test/login", username: "synthetic@example.test",
        password: "synthetic-secret", attachment: null }) });
    const firstWork = (await alice.act("list")).items.find(item => item.id === workItem);
    assert.ok(firstWork);

    const browser = await (engine === "firefox" ? firefox.launch() :
      chromium.launch({ channel: "chromium" }));
    t.after(() => browser.close());
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    await context.route("https://haveibeenpwned.com/api/v3/breaches", route =>
      route.fulfill({ status: 200, contentType: "application/json",
        headers: { "access-control-allow-origin": "*" }, body: JSON.stringify([eligibleNotice]) }));
    const page = await context.newPage();
    page.setDefaultTimeout(10_000);
    fixture.claims("alice");
    await page.goto(fixture.origin + "/auth/login");
    await page.locator("#account-button").waitFor();

    async function auditShared(vault) {
      await page.goto(fixture.origin + "/shared/");
      await page.selectOption("#vault", vault.id);
      await page.fill("#unlock-code", vault.code);
      await page.click("#open");
      await page.locator("#unlocked").waitFor();
      await page.click("#incidents summary");
      await page.click("#audit-incidents");
      await page.getByText("Full audit complete.", { exact: false }).waitFor({ timeout: 20_000 });
      await page.click("#load-incidents");
      const history = page.locator("#incident-history");
      await history.getByText("example.test").waitFor();
      return history;
    }
    async function auditEmployee() {
      await page.goto(fixture.origin + "/employee/#company=studio");
      await page.click("#unlock");
      await page.locator("#work").waitFor();
      await page.click("#incidents summary");
      await page.click("#audit-incidents");
      await page.getByText("Full audit complete.", { exact: false }).waitFor({ timeout: 20_000 });
      await page.click("#load-incidents");
      const history = page.locator("#incident-history");
      await history.getByText("example.test").waitFor();
      return history;
    }

    const familyBefore = await auditShared(family);
    await familyBefore.getByText("Potentially affected saved login", { exact: false }).waitFor();
    const sharedBefore = await auditShared(shared);
    await sharedBefore.getByText("Potentially affected saved login", { exact: false }).waitFor();
    const employeeBefore = await auditEmployee();
    await employeeBefore.getByText("Potentially affected saved login", { exact: false }).waitFor();
    const unchangedShared = (await alice.request(shared.path + "/incidents"))[0];

    const familyCurrent = await alice.request(family.path);
    await alice.request(family.path + "/items/" + family.item, 201, "PUT", {
      expectedVersion: 1, keyGeneration: familyCurrent.keyGeneration,
      audienceVersion: familyCurrent.audience.version,
      envelope: await sealLogin(family.key, family.id, family.item, 2,
        { title: "Unrelated saved login", website: "https://unrelated.test/login",
          username: "synthetic@example.test", password: "synthetic-replacement", attachment: null }),
    });
    const changedWork = await alice.act("save", { item: workItem, generation: firstWork.generation,
      sealed: await sealWork(access, workItem, 2, { title: "Unrelated work login",
        website: "https://unrelated.test/login", username: "synthetic@example.test",
        password: "synthetic-replacement", attachment: null }) });
    assert.equal(changedWork.revision, 2);

    const familyAfter = await auditShared(family);
    await familyAfter.getByText("No saved login currently matches this report", { exact: false }).waitFor();
    assert.equal((await familyAfter.innerText()).includes("Potentially affected saved login"), false);
    const [familyCase] = await alice.request(family.path + "/incidents");
    const familyRecord = await openIncidentRecord(family.key, family.id, familyCase.id,
      familyCase.version, familyCase.sealed);
    assert.equal(incidentView(familyRecord, family.id, true).status, "no-current-match");
    assert.equal(incidentView(familyRecord, family.id, true).actions.length, 0);

    const employeeAfter = await auditEmployee();
    await employeeAfter.getByText("No saved login currently matches this report", { exact: false }).waitFor();
    assert.equal((await employeeAfter.innerText()).includes("Potentially affected saved login"), false);
    const [employeeCase] = (await alice.act("incidentlist")).cases;
    const employeeRecord = await openWorkIncident(access.scope, workItem, employeeCase.id,
      employeeCase.version, employeeCase.sealed, employeeCase.key);
    assert.equal(incidentView(employeeRecord, employeeIncidentVault(access.scope, workItem), true)
      .status, "no-current-match");
    assert.equal(incidentView(employeeRecord, employeeIncidentVault(access.scope, workItem), true)
      .actions.length, 0);

    const sharedAfter = await auditShared(shared);
    await sharedAfter.getByText("Potentially affected saved login", { exact: false }).waitFor();
    const [stillShared] = await alice.request(shared.path + "/incidents");
    assert.equal(stillShared.id, unchangedShared.id);
    assert.equal(stillShared.version, unchangedShared.version,
      "scope loss in Family or Employee cannot revise an independent shared case");
  });

test("a custodian chooses generic notices separately for each unlocked vault in " + engine,
  { timeout: 90_000 }, async t => {
    const fixture = await employeeFixture(t, true, undefined, true);
    const alice = await fixture.signIn("alice", "studio");
    const family = await createSharedLogin(alice, true);
    const shared = await createSharedLogin(alice, false);
    const browser = await (engine === "firefox" ? firefox.launch() : chromium.launch({ channel: "chromium" }));
    t.after(() => browser.close());
    const context = await browser.newContext({ ignoreHTTPSErrors: true,
      permissions: ["notifications"] });
    const page = await context.newPage();
    page.setDefaultTimeout(10_000);
    fixture.claims("alice");
    await page.goto(fixture.origin + "/auth/login");
    await page.locator("#account-button").waitFor();
    await page.goto(fixture.origin + "/shared/");
    // The disposable TLS issuer is accepted by the page context but rejected
    // by Chromium's separate service-worker script fetch. Worker registration
    // has its own contract checks; this case exercises the unlocked choice UI.
    await page.evaluate(() => Object.defineProperty(navigator, "serviceWorker", {
      configurable: true, value: { register: async () => { throw new Error("synthetic worker failure"); } },
    }));
    let releaseHead;
    const heldHead = new Promise(resolve => { releaseHead = resolve; });
    let headStarted;
    const enteredHead = new Promise(resolve => { headStarted = resolve; });
    let holdingHead = true;
    await page.route("**/breach-monitoring/head", async route => {
      if (holdingHead && route.request().url().includes(family.path)) {
        headStarted();
        await heldHead;
        holdingHead = false;
      }
      await route.continue();
    });
    for (const vault of [family, shared]) {
      await page.selectOption("#vault", vault.id);
      await page.fill("#unlock-code", vault.code);
      await page.click("#open");
      await page.locator("#unlocked").waitFor();
      if (vault === family) {
        await enteredHead;
        await page.click("#new-login");
        await page.locator("#item-form").waitFor({ state: "visible" });
        await page.click("#cancel");
        releaseHead();
      }
      await page.click("#incidents summary");
      await page.locator("#incident-notice-choice").waitFor({ state: "visible" });
      if (vault === family) {
        await page.click("#incident-notice-on");
        await page.getByText("Could not prepare browser notifications. Device notices remain off.").waitFor();
        assert.equal(await alice.request(vault.path + "/breach-monitoring"), null,
          "worker setup failure cannot save an installation choice");
      }
      await page.evaluate(() => {
        const registration = { scope: location.origin + "/",
          active: { scriptURL: location.origin + "/incident-worker.js" },
          showNotification: async () => {} };
        Object.defineProperty(navigator, "serviceWorker", { configurable: true,
          value: { register: async () => registration } });
      });
      await page.click("#incident-notice-on");
      try {
        await page.getByText("Notices are selected for this device. Run a full check", { exact: false }).waitFor();
      } catch (error) {
        throw new Error(`${vault.path} notice choice: ${await page.locator("#incident-notice-status").innerText()} / ${await page.locator("#status").innerText()}`, { cause: error });
      }
      const row = await alice.request(vault.path + "/breach-monitoring");
      const policy = await openBreachMonitoring(vault.key, vault.id, row.version, row.sealed);
      assert.equal(policy.enabled, true);
      assert.deepEqual(policy.alertTargets.map(target => target.channel), ["browser"]);
      assert.equal((await alice.request(vault.path + "/breach-monitoring/head")).current, false);
      await page.click("#lock");
      assert.equal(await page.locator("#incident-notice-choice").isVisible(), false);
      await page.fill("#unlock-code", vault.code);
      await page.click("#open");
      await page.locator("#unlocked").waitFor();
      await page.click("#incidents summary");
      await page.locator("#incident-notice-off").waitFor({ state: "visible" });
      await page.click("#incident-notice-off");
      await page.getByText("Device notices are off for this vault.", { exact: true }).waitFor();
      const disabled = await alice.request(vault.path + "/breach-monitoring");
      const off = await openBreachMonitoring(vault.key, vault.id,
        disabled.version, disabled.sealed);
      assert.deepEqual(off.alertTargets, []);
      await page.click("#lock");
    }
    await context.close();
  });

test("a selected Family or shared installation sends one generic notice after a full audit in " + engine,
  { timeout: 150_000 }, async t => {
    const pageErrors = [];
    const fixture = await employeeFixture(t, true, undefined, true);
    const alice = await fixture.signIn("alice", "studio");
    const family = await createSharedLogin(alice, true);
    const shared = await createSharedLogin(alice, false);
    const browser = await (engine === "firefox" ? firefox.launch() : chromium.launch({ channel: "chromium" }));
    t.after(() => browser.close());
    const context = await browser.newContext({ ignoreHTTPSErrors: true,
      permissions: ["notifications"] });
    await context.route("https://haveibeenpwned.com/api/v3/breaches", route =>
      route.fulfill({ status: 200, contentType: "application/json",
        headers: { "access-control-allow-origin": "*" }, body: JSON.stringify([eligibleNotice]) }));
    const page = await context.newPage();
    page.setDefaultTimeout(10_000);
    page.on("pageerror", error => pageErrors.push(error.message));
    fixture.claims("alice");
    await page.goto(fixture.origin + "/auth/login");
    await page.locator("#account-button").waitFor();
    await page.goto(fixture.origin + "/shared/");
    try { await page.locator("#vault").waitFor(); }
    catch (error) {
      throw new Error(`Shared vault did not open: ${await page.locator("body").innerText()} / ${pageErrors.join("; ")}`,
        { cause: error });
    }
    // The disposable self-signed TLS fixture cannot register a real worker.
    // The worker contract is checked separately; this checks the product caller.
    await page.evaluate(() => {
      globalThis.__syntheticNotices = [];
      const registration = { scope: location.origin + "/",
        active: { scriptURL: location.origin + "/incident-worker.js" },
        showNotification: async (title, options) => {
          globalThis.__syntheticNotices.push({ title, body: options.body, tag: options.tag });
        } };
      Object.defineProperty(navigator, "serviceWorker", { configurable: true,
        value: { register: async () => registration, getRegistration: async () => registration } });
    });
    for (const [index, vault] of [family, shared].entries()) {
      await page.selectOption("#vault", vault.id);
      await page.fill("#unlock-code", vault.code);
      await page.click("#open");
      await page.locator("#unlocked").waitFor();
      await page.click("#incidents summary");
      await page.locator("#incident-notice-on").waitFor({ state: "visible" });
      await page.click("#incident-notice-on");
      await page.getByText("Run a full check of this vault before delivery.", { exact: false }).waitFor();
      assert.equal((await alice.request(vault.path + "/breach-monitoring/head")).current, false);
      await page.click("#audit-incidents");
      await page.getByText("1 encrypted incident updates saved", { exact: false }).waitFor({ timeout: 20_000 });
      await page.waitForFunction(expected => globalThis.__syntheticNotices?.length === expected,
        index + 1, { timeout: 20_000 });
      let record;
      for (let attempt = 0; attempt < 30; attempt++) {
        const rows = await alice.request(vault.path + "/incidents");
        assert.equal(rows.length, 1);
        record = await openIncidentRecord(vault.key, vault.id,
          rows[0].id, rows[0].version, rows[0].sealed);
        if (record.externalDelivery[0]?.state === "delivered") break;
        await new Promise(resolve => setTimeout(resolve, 100));
      }
      assert.deepEqual(record.externalDelivery.map(entry => entry.state), ["delivered"]);
      await page.click("#audit-incidents");
      await page.getByText("0 encrypted incident updates saved", { exact: false }).waitFor();
      assert.equal(await page.evaluate(() => globalThis.__syntheticNotices.length), index + 1,
        "a repeated full audit must not send the same generic notice again");
      await page.click("#lock");
    }
    const notices = await page.evaluate(() => globalThis.__syntheticNotices);
    assert.equal(notices.length, 2);
    for (const notice of notices) {
      assert.equal(notice.title, "openPass");
      assert.equal(notice.body, "openPass has a security notice to review.");
      assert.match(notice.tag, /^openpass-security-/);
      assert.equal(JSON.stringify(notice).includes("example.test"), false);
    }
    for (const vault of [family, shared]) {
      await page.goto(fixture.origin + "/?security=review");
      await page.locator("#security-review-return").waitFor({ state: "visible" });
      await page.goto(fixture.origin + "/shared/#vault=" + vault.id);
      await page.locator("#security-review-return").waitFor({ state: "visible" });
      await page.selectOption("#vault", vault.id);
      assert.equal(await page.locator("#incident-history").getByText("example.test").count(), 0);
      await page.fill("#unlock-code", vault.code);
      await page.click("#open");
      await page.waitForFunction(() => !document.getElementById("security-review-vault")?.disabled);
      await page.click("#security-review-vault");
      await page.waitForFunction(() => /history opened|could not be opened|denied/.test(
        document.getElementById("status")?.textContent ?? ""), undefined,
      { timeout: 8000 }).catch(() => {});
      const returnState = await page.evaluate(() => ({
        status: document.getElementById("status")?.textContent ?? "",
        unlocked: !document.getElementById("unlocked")?.hidden,
        hintHidden: document.getElementById("security-review-return")?.hidden,
        historyOpen: document.getElementById("incidents")?.open,
      }));
      assert.match(returnState.status, /history opened/,
        `Scoped return ${vault === family ? "Family" : "shared"}: ${JSON.stringify(returnState)}`);
      await page.locator("#incident-history").getByText("example.test").waitFor();
      await page.click("#lock");
    }
    await page.goto(fixture.origin + "/shared/#vault=" + family.id);
    await page.selectOption("#vault", family.id);
    await page.fill("#unlock-code", family.code);
    await page.click("#open");
    await page.locator("#unlocked").waitFor();
    await page.click("#incidents summary");
    await page.click("#incident-notice-off");
    await page.getByText("Device notices are off for this vault.", { exact: true }).waitFor();
    await page.click("#lock");
    await page.goto(fixture.origin + "/?security=review");
    await page.goto(fixture.origin + "/shared/#vault=" + family.id);
    await page.selectOption("#vault", family.id);
    await page.fill("#unlock-code", family.code);
    await page.click("#open");
    await page.waitForFunction(() => !document.getElementById("security-review-vault")?.disabled);
    await page.click("#security-review-vault");
    await page.getByText("This vault notice could not be opened.", { exact: false }).waitFor();
    assert.equal(await page.locator("#incident-history").getByText("example.test").count(), 0,
      "Family opt-out must block its old notice return");
    await page.click("#lock");
    await page.goto(fixture.origin + "/?security=review");
    await page.goto(fixture.origin + "/shared/#vault=" + shared.id);
    await page.selectOption("#vault", shared.id);
    await page.fill("#unlock-code", shared.code);
    await page.click("#open");
    await page.waitForFunction(() => !document.getElementById("security-review-vault")?.disabled);
    await page.click("#security-review-vault");
    await page.getByText("Vault incident history opened", { exact: false }).waitFor();
    await page.locator("#incident-history").getByText("example.test").waitFor();
    await page.click("#lock");
    await alice.request(shared.path + "/items/" + shared.item, 201, "PUT", {
      expectedVersion: 1, keyGeneration: 1,
      envelope: await sealLogin(shared.key, shared.id, shared.item, 2,
        { title: "Unrelated saved login", website: "https://unrelated.test/login",
          username: "synthetic@example.test", password: "synthetic-replacement", attachment: null }),
    });
    await page.goto(fixture.origin + "/?security=review");
    await page.locator("#security-review-return").waitFor({ state: "visible" });
    await page.goto(fixture.origin + "/shared/#vault=" + shared.id);
    await page.selectOption("#vault", shared.id);
    await page.fill("#unlock-code", shared.code);
    await page.click("#open");
    await page.waitForFunction(() => !document.getElementById("security-review-vault")?.disabled);
    await page.click("#security-review-vault");
    await page.getByText("This vault notice could not be opened.", { exact: false }).waitFor();
    assert.equal(await page.locator("#incident-history").getByText("example.test").count(), 0,
      "an old shared notice cannot reopen history after its affected site leaves scope");
    await context.close();
  });

test("withdrawn browser permission leaves a shared notice pending without a send in " + engine,
  { timeout: 60_000 }, async t => {
    const fixture = await employeeFixture(t, true, undefined, true);
    const alice = await fixture.signIn("alice", "studio");
    const shared = await createSharedLogin(alice, false);
    const browser = await (engine === "firefox" ? firefox.launch() : chromium.launch({ channel: "chromium" }));
    t.after(() => browser.close());
    const context = await browser.newContext({ ignoreHTTPSErrors: true,
      permissions: ["notifications"] });
    await context.route("https://haveibeenpwned.com/api/v3/breaches", route =>
      route.fulfill({ status: 200, contentType: "application/json",
        headers: { "access-control-allow-origin": "*" }, body: JSON.stringify([eligibleNotice]) }));
    const page = await context.newPage();
    page.setDefaultTimeout(10_000);
    fixture.claims("alice");
    await page.goto(fixture.origin + "/auth/login");
    await page.locator("#account-button").waitFor();
    await page.goto(fixture.origin + "/shared/");
    await page.locator("#vault").waitFor();
    await page.evaluate(() => {
      globalThis.__syntheticNotices = [];
      const registration = { scope: location.origin + "/",
        active: { scriptURL: location.origin + "/incident-worker.js" },
        showNotification: async () => { globalThis.__syntheticNotices.push("unexpected"); } };
      Object.defineProperty(navigator, "serviceWorker", { configurable: true,
        value: { register: async () => registration, getRegistration: async () => registration } });
    });
    await page.selectOption("#vault", shared.id);
    await page.fill("#unlock-code", shared.code);
    await page.click("#open");
    await page.locator("#unlocked").waitFor();
    await page.click("#incidents summary");
    await page.locator("#incident-notice-on").waitFor({ state: "visible" });
    await page.click("#incident-notice-on");
    await page.getByText("Run a full check of this vault before delivery.", { exact: false }).waitFor();
    await context.clearPermissions();
    assert.notEqual(await page.evaluate(() => Notification.permission), "granted");
    await page.click("#audit-incidents");
    await page.getByText("1 encrypted incident updates saved", { exact: false }).waitFor({ timeout: 20_000 });
    const rows = await alice.request(shared.path + "/incidents");
    assert.equal(rows.length, 1);
    const record = await openIncidentRecord(shared.key, shared.id,
      rows[0].id, rows[0].version, rows[0].sealed);
    assert.deepEqual(record.externalDelivery.map(entry => entry.state), ["pending"]);
    assert.deepEqual(await page.evaluate(() => globalThis.__syntheticNotices), []);
    await context.close();
  });

test("lock and sign-out abort a pending scoped public catalog fetch in " + engine,
  { timeout: 140_000 }, async t => {
    const fixture = await employeeFixture(t, true, undefined, true);
    const alice = await fixture.signIn("alice", "studio");
    const shared = await createSharedLogin(alice, false);
    const work = await alice.act("unlock");
    const item = randomUUID();
    await alice.act("save", { item, generation: 0,
      sealed: await sealWork(work, item, 1, { title: "Studio synthetic login",
        website: "https://example.test/login", username: "synthetic@example.test",
        password: "synthetic-secret", attachment: null }) });
    const browser = await (engine === "firefox" ? firefox.launch() : chromium.launch({ channel: "chromium" }));
    t.after(() => browser.close());

    for (const action of ["lock", "sign-out"]) for (const kind of ["shared", "employee"]) {
      const context = await browser.newContext({ ignoreHTTPSErrors: true });
      let releaseSource;
      let sourceStarted;
      const sourcePending = new Promise(resolve => { sourceStarted = resolve; });
      let sourceRequests = 0;
      await context.route("https://haveibeenpwned.com/api/v3/breaches", async route => {
        sourceRequests++;
        sourceStarted();
        await new Promise(resolve => { releaseSource = resolve; });
        try {
          await route.fulfill({ status: 200, contentType: "application/json",
            headers: { "access-control-allow-origin": "*" }, body: JSON.stringify([eligibleNotice]) });
        } catch {
          // The browser may discard this intercepted route when the vault lock aborts fetch.
        }
      });
      const page = await context.newPage();
      page.setDefaultTimeout(10_000);
      fixture.claims("alice");
      await page.goto(fixture.origin + "/auth/login");
      await page.locator("#account-button").waitFor();
      if (kind === "shared") {
        await page.goto(fixture.origin + "/shared/");
        await page.selectOption("#vault", shared.id);
        await page.fill("#unlock-code", shared.code);
        await page.click("#open");
        await page.locator("#unlocked").waitFor();
      } else {
        await page.goto(fixture.origin + "/employee/#company=studio");
        await page.click("#unlock");
        await page.locator("#work").waitFor();
      }
      await page.evaluate(() => {
        const original = window.fetch;
        window.fetch = (...args) => {
          const result = original(...args);
          if (args[0] === "https://haveibeenpwned.com/api/v3/breaches") {
            window.__auditSourceSignal = args[1]?.signal;
            return result.finally(() => { window.__auditSourceSettled = true; });
          }
          return result;
        };
      });
      await page.click("#incidents summary");
      await page.click("#audit-incidents");
      await sourcePending;
      assert.equal(await page.evaluate(() => window.__auditSourceSignal?.aborted), false);
      await page.click("#" + action);
      assert.equal(await page.evaluate(() => window.__auditSourceSignal?.aborted), true,
        kind + " " + action + " must cancel the in-flight catalog request");
      releaseSource();
      await page.waitForFunction(() => window.__auditSourceSettled === true);
      if (action === "lock") assert.equal(await page.locator("#locked").isVisible(), true);
      else {
        await page.locator("#sign-in").waitFor();
        assert.equal((await page.request.get(fixture.origin + "/v1/session")).status(), 401);
      }
      assert.equal(sourceRequests, 1, "one credential-free catalog request is held per scope");
      if (kind === "shared") {
        assert.deepEqual(await alice.request(shared.path + "/incidents"), []);
        assert.equal(await alice.request(shared.path + "/breach-monitoring"), null);
      } else {
        assert.deepEqual((await alice.act("incidentlist")).cases, []);
        assert.equal((await alice.act("coverage"))?.version ?? 0, 0);
      }
      await context.close();
    }
  });

test("an offline monitoring start retries its due Personal audit after reconnect in " + engine,
  { timeout: 75_000 }, async t => {
    const fixture = await employeeFixture(t, true, undefined, true);
    const alice = await fixture.signIn("alice", "studio");
    const personalId = randomUUID();
    const passphrase = randomUUID() + randomUUID();
    const key = await createKey(personalId, passphrase);
    await alice.request("/v1/vault", 201, "PUT", { id: personalId,
      salt: key.salt, wrapped: key.wrapped });
    const item = randomUUID();
    await alice.request(`/v1/vault/${personalId}/items/${item}`, 201, "PUT", {
      expectedVersion: 0, envelope: await sealLogin(key.key, personalId, item, 1,
        { title: "Synthetic login", website: "https://example.test/login",
          username: "synthetic@example.test", password: "synthetic-secret", attachment: null }),
    });
    const policyPath = `/v1/vault/${personalId}/breach-monitoring`;
    const enabled = setBreachMonitoringChoice(defaultBreachMonitoring(), true, "daily");
    await alice.request(policyPath, 200, "PUT", { expectedVersion: 0,
      sealed: await sealBreachMonitoring(key.key, personalId, 1, enabled) });

    const browser = await (engine === "firefox" ? firefox.launch() : chromium.launch({ channel: "chromium" }));
    t.after(() => browser.close());
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const requests = [];
    await context.route("https://haveibeenpwned.com/api/v3/breaches", route => {
      requests.push(route.request().url());
      return route.fulfill({ status: 200, contentType: "application/json",
        headers: { "access-control-allow-origin": "*" }, body: JSON.stringify([eligibleNotice]) });
    });
    const page = await context.newPage();
    page.setDefaultTimeout(10_000);
    fixture.claims("alice");
    await page.goto(fixture.origin + "/auth/login");
    await page.locator("#account-button").waitFor();
    await page.goto(fixture.origin);
    await page.fill("#passphrase", passphrase);
    await page.click("#unlock");
    await page.locator("#unlocked").waitFor();
    await context.setOffline(true);
    await page.waitForFunction(() => document.querySelector("#incident-monitoring-status")?.textContent
      ?.includes("No automatic audit was run"), undefined, { timeout: 20_000 });
    assert.equal((await alice.request(policyPath)).version, 1,
      "the interrupted initialization cannot record a complete audit");
    assert.deepEqual(await alice.request(`/v1/vault/${personalId}/incidents`), []);
    assert.deepEqual(requests, [], "an offline unlocked page cannot fetch the public source");

    await context.setOffline(false);
    await page.evaluate(() => window.dispatchEvent(new Event("online")));
    await page.waitForFunction(() => document.querySelector("#incident-monitoring-status")?.textContent
      ?.includes("Scheduled full Personal audit completed locally"), undefined, { timeout: 35_000 });
    assert.equal((await alice.request(policyPath)).version, 2);
    assert.equal((await alice.request(`/v1/vault/${personalId}/incidents`)).length, 1);
    assert.deepEqual(requests, ["https://haveibeenpwned.com/api/v3/breaches"],
      "reconnect makes one credential-free catalog request");
    assert.equal(await page.locator("#unlocked").isVisible(), true);
  });

test("unlock resumes interrupted scheduled shared and Employee audits until Personal opts out in " + engine,
  { timeout: 180_000 }, async t => {
    const fixture = await employeeFixture(t, true, undefined, true);
    const alice = await fixture.signIn("alice", "studio");
    const personalId = randomUUID();
    const personalPassphrase = randomUUID() + randomUUID();
    const personalKey = await createKey(personalId, personalPassphrase);
    await alice.request("/v1/vault", 201, "PUT", { id: personalId,
      salt: personalKey.salt, wrapped: personalKey.wrapped });
    const enabled = setBreachMonitoringChoice(defaultBreachMonitoring(), true, "daily");
    const policyPath = `/v1/vault/${personalId}/breach-monitoring`;
    await alice.request(policyPath, 200, "PUT", { expectedVersion: 0,
      sealed: await sealBreachMonitoring(personalKey.key, personalId, 1, enabled) });
    const completed = recordBreachAudit(enabled, { covered: 0, skipped: 0, held: 0,
      coveredDomains: [], fetchedAt: new Date(Date.now() - 1000).toISOString() });
    await alice.request(policyPath, 200, "PUT", { expectedVersion: 1, inventory: [],
      sealed: await sealBreachMonitoring(personalKey.key, personalId, 2, completed) });
    const personalHead = await alice.request(policyPath + "/head");
    assert.equal(personalHead.current, true);
    const shared = await createSharedLogin(alice, false);
    const work = await alice.act("unlock");
    const item = randomUUID();
    await alice.act("save", { item, generation: 0,
      sealed: await sealWork(work, item, 1, { title: "Studio synthetic login",
        website: "https://example.test/login", username: "synthetic@example.test",
        password: "synthetic-secret", attachment: null }) });

    const browser = await (engine === "firefox" ? firefox.launch() : chromium.launch({ channel: "chromium" }));
    t.after(() => browser.close());
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const requests = [];
    let pendingCatalog;
    await context.route("https://haveibeenpwned.com/api/v3/breaches", async route => {
      requests.push(route.request().url());
      const held = pendingCatalog;
      if (held) {
        held.started();
        await new Promise(resolve => { held.release = resolve; });
      }
      try {
        await route.fulfill({ status: 200, contentType: "application/json",
          headers: { "access-control-allow-origin": "*" }, body: JSON.stringify([eligibleNotice]) });
      } catch (error) {
        if (!held) throw error;
        // A locked page may discard its intercepted route after aborting fetch.
      }
    });
    let page = await context.newPage();
    page.setDefaultTimeout(10_000);
    fixture.claims("alice");
    await page.goto(fixture.origin + "/auth/login");
    await page.locator("#account-button").waitFor();
    await page.evaluate(async catalogAt => {
      const { fetchHibpCatalog, replaceHibpSnapshot } = await import("/assets/hibp-catalog.mjs");
      await replaceHibpSnapshot(await fetchHibpCatalog(fetch, Date.parse(catalogAt)));
    }, completed.lastAudit.catalogAt);
    const start = () => page.evaluate(async ({ scopes, audit, head }) => {
      const { accountAuditSessionBinding, recordAccountHibpScope,
        startAccountHibpProgress } = await import(
        "/assets/account-hibp-progress.mjs");
      const session = await (await fetch("/v1/session")).json();
      const binding = await accountAuditSessionBinding(session);
      startAccountHibpProgress(binding, scopes,
        new Date(Date.parse(audit.at) - 1000).toISOString(), sessionStorage, head.version);
      recordAccountHibpScope(binding, scopes[0], audit, head);
    }, { scopes: [{ kind: "personal", id: personalId }, { kind: "shared", id: shared.id },
      { kind: "employee", id: "studio" }], audit: completed.lastAudit, head: personalHead });
    await start();
    await page.goto(fixture.origin + "/shared/");
    let failSharedRead = true;
    let sharedReadFailures = 0;
    await page.route("**" + shared.path + "/incidents", route => {
      if (route.request().method() === "GET" && failSharedRead) {
        failSharedRead = false;
        sharedReadFailures++;
        return route.abort("failed");
      }
      return route.continue();
    });
    await page.selectOption("#vault", shared.id);
    await page.fill("#unlock-code", shared.code);
    await page.click("#open");
    await page.waitForFunction(() => document.querySelector("#incident-audit-status")?.textContent
      ?.includes("The breach check did not finish. No all-clear is available"), undefined,
    { timeout: 25_000 });
    assert.equal(sharedReadFailures, 1);
    assert.equal(await alice.request(shared.path + "/breach-monitoring"), null);
    assert.deepEqual(await alice.request(shared.path + "/incidents"), []);
    await page.click("#lock");
    await page.fill("#unlock-code", shared.code);
    await page.click("#open");
    await page.waitForFunction(() => document.querySelector("#incident-audit-status")?.textContent
      ?.includes("2 of 3 scopes checked"), undefined, { timeout: 25_000 });
    assert.equal((await alice.request(shared.path + "/breach-monitoring")).version, 2);
    assert.equal((await alice.request(shared.path + "/incidents")).length, 1);

    await page.goto(fixture.origin + "/employee/#company=studio");
    let failEmployeeRead = true;
    let employeeReadFailures = 0;
    await page.route("**/v1/employee/incidentlist", route => {
      if (route.request().method() === "POST" && failEmployeeRead) {
        failEmployeeRead = false;
        employeeReadFailures++;
        return route.abort("failed");
      }
      return route.continue();
    });
    await page.click("#unlock");
    await page.waitForFunction(() => document.querySelector("#incident-audit-status")?.textContent
      ?.includes("The breach check did not finish. No all-clear is available"), undefined,
    { timeout: 25_000 });
    assert.equal(employeeReadFailures, 1);
    assert.equal((await alice.act("coverage"))?.version ?? 0, 0);
    assert.deepEqual((await alice.act("incidentlist")).cases, []);
    await page.click("#lock");
    await page.click("#unlock");
    await page.waitForFunction(() => document.querySelector("#incident-audit-status")?.textContent
      ?.includes("All scopes were checked"), undefined, { timeout: 25_000 });
    assert.equal((await alice.act("coverage")).version, 1);
    assert.equal((await alice.act("incidentlist")).cases.length, 1);
    assert.deepEqual(requests, ["https://haveibeenpwned.com/api/v3/breaches"]);
    const lockDuringScheduledFetch = async open => {
      let started;
      const sourcePending = new Promise(resolve => { started = resolve; });
      pendingCatalog = { started, release: undefined };
      await page.evaluate(() => {
        const original = window.fetch;
        window.fetch = (...args) => {
          const result = original(...args);
          if (args[0] === "https://haveibeenpwned.com/api/v3/breaches") {
            window.__auditSourceSignal = args[1]?.signal;
            return result.finally(() => { window.__auditSourceSettled = true; });
          }
          return result;
        };
      });
      await open();
      await sourcePending;
      assert.equal(await page.evaluate(() => window.__auditSourceSignal?.aborted), false);
      await page.click("#lock");
      assert.equal(await page.evaluate(() => window.__auditSourceSignal?.aborted), true,
        "locking the scheduled scope must abort its public catalog request");
      pendingCatalog.release();
      await page.waitForFunction(() => window.__auditSourceSettled === true);
      assert.equal(await page.locator("#locked").isVisible(), true);
      pendingCatalog = undefined;
    };
    const currentScopes = inventoryHibpAuditScopes(await alice.request("/v1/vault-directory"), personalId);
    assert.equal(currentScopes.length, 4, "the new tab must retain the fourth authorized scope as pending");
    for (const scope of [{ kind: "personal", id: personalId },
      { kind: "shared", id: shared.id }, { kind: "employee", id: "studio" }]) {
      assert.ok(currentScopes.some(current => current.kind === scope.kind && current.id === scope.id));
    }

    // A new tab has no prior sessionStorage progress. Personal may recover
    // only its encrypted receipt; each other scope proves its own receipt on
    // unlock without another catalog fetch or incident write.
    await page.close();
    page = await context.newPage();
    page.setDefaultTimeout(10_000);
    await page.goto(fixture.origin);
    await page.fill("#passphrase", personalPassphrase);
    await page.click("#unlock");
    await page.waitForFunction(() => document.querySelector("#incident-coverage-status")?.textContent
      ?.includes("1 of 4 scopes checked"), undefined, { timeout: 25_000 });
    await page.goto(fixture.origin + "/shared/");
    await page.selectOption("#vault", shared.id);
    await page.fill("#unlock-code", shared.code);
    await page.click("#open");
    await page.waitForFunction(() => document.querySelector("#incident-audit-status")?.textContent
      ?.includes("2 of 4 scopes checked"), undefined, { timeout: 25_000 });
    assert.equal((await alice.request(shared.path + "/breach-monitoring")).version, 2);
    await page.goto(fixture.origin + "/employee/#company=studio");
    await page.click("#unlock");
    await page.waitForFunction(() => document.querySelector("#incident-audit-status")?.textContent
      ?.includes("3 of 4 scopes checked"), undefined, { timeout: 25_000 });
    assert.equal((await alice.act("coverage")).version, 1);
    assert.equal(requests.length, 1, "a new tab reuses current encrypted receipts without another source request");

    // A changed inventory makes the old scoped receipts historical. Keep
    // Personal current, then interrupt each newly pending scheduled audit.
    const sharedItem = randomUUID();
    await alice.request(shared.path + "/items/" + sharedItem, 201, "PUT", { expectedVersion: 0,
      keyGeneration: 1, envelope: await sealLogin(shared.key, shared.id, sharedItem, 1,
        { title: "New shared login", website: "https://example.test/login",
          username: "synthetic@example.test", password: "synthetic-secret", attachment: null }) });
    const changedWork = await alice.act("unlock");
    const employeeItem = randomUUID();
    await alice.act("save", { item: employeeItem, generation: 0,
      sealed: await sealWork(changedWork, employeeItem, 1, { title: "New work login",
        website: "https://example.test/login", username: "synthetic@example.test",
        password: "synthetic-secret", attachment: null }) });
    const markScopedPending = () => page.evaluate(async scopes => {
      const { accountAuditSessionBinding, recordAccountHibpScope } = await import(
        "/assets/account-hibp-progress.mjs");
      const session = await (await fetch("/v1/session")).json();
      const binding = await accountAuditSessionBinding(session);
      for (const scope of scopes) recordAccountHibpScope(binding, scope, null, null);
    }, [{ kind: "shared", id: shared.id }, { kind: "employee", id: "studio" }]);
    await markScopedPending();
    await page.evaluate(() => caches.delete("openpass-hibp-catalog-v1"));
    await page.goto(fixture.origin + "/shared/");
    await page.selectOption("#vault", shared.id);
    await page.fill("#unlock-code", shared.code);
    await lockDuringScheduledFetch(() => page.click("#open"));
    assert.equal((await alice.request(shared.path + "/breach-monitoring")).version, 2);
    assert.equal((await alice.request(shared.path + "/incidents")).length, 1);
    await page.goto(fixture.origin + "/employee/#company=studio");
    await lockDuringScheduledFetch(() => page.click("#unlock"));
    assert.equal((await alice.act("coverage")).version, 1);
    assert.equal((await alice.act("incidentlist")).cases.length, 1);
    assert.equal(requests.length, 3, "each interrupted scope made one credential-free source request");

    const disabled = setBreachMonitoringChoice(completed, false, "daily");
    await alice.request(policyPath, 200, "PUT", { expectedVersion: 2,
      sealed: await sealBreachMonitoring(personalKey.key, personalId, 3, disabled) });
    await page.evaluate(() => caches.delete("openpass-hibp-catalog-v1"));
    await markScopedPending();
    await page.locator("#locked").waitFor();
    await page.click("#unlock");
    await page.waitForFunction(() => document.querySelector("#incident-audit-status")?.textContent
      ?.includes("Scheduled check stopped because Personal monitoring settings changed"), undefined,
    { timeout: 25_000 });
    assert.equal((await alice.act("coverage")).version, 1);
    await page.goto(fixture.origin + "/shared/");
    await page.selectOption("#vault", shared.id);
    await page.fill("#unlock-code", shared.code);
    await page.click("#open");
    await page.waitForFunction(() => document.querySelector("#incident-audit-status")?.textContent
      ?.includes("Scheduled check stopped because Personal monitoring settings changed"), undefined,
    { timeout: 25_000 });
    assert.equal((await alice.request(shared.path + "/breach-monitoring")).version, 2);
    assert.equal(requests.length, 3, "opt-out is checked before another public source request");
  });

for (const publicCatalog of [false, true]) test(publicCatalog
  ? "Chromium qualifies the public HIBP catalog across five disposable vault scopes"
  : "one catalog report stays scoped across Personal, Family, shared and two Employee companies in " + engine,
  { skip: publicCatalog && (process.env.OPENPASS_TEST_HIBP_LIVE !== "1" || engine !== "chromium"),
    timeout: publicCatalog ? 180_000 : 150_000 }, async t => {
    let host = "example.test";
    let alternateHost = host;
    if (publicCatalog) {
      const { fetchHibpCatalog } = await import("../../src/human-vault/web/hibp-catalog.mjs");
      const catalog = await fetchHibpCatalog();
      const counts = new Map();
      for (const notice of catalog.notices) counts.set(notice.host, (counts.get(notice.host) ?? 0) + 1);
      const eligibleHosts = catalog.notices
        .filter(notice => notice.held === null && counts.get(notice.host) === 1)
        .map(notice => notice.host);
      assert.ok(eligibleHosts.length >= 2,
        "The public catalog has fewer than two unambiguous eligible hosts for scoped qualification");
      [host, alternateHost] = eligibleHosts;
    }
    const site = `https://${host}/login`;
    const alternateSite = `https://${alternateHost}/login`;
    const fixture = await employeeFixture(t, true, undefined, true);
    const alice = await fixture.signIn("alice", "studio");
    const family = await createSharedLogin(alice, true, site);
    const shared = await createSharedLogin(alice, false, alternateSite);
    const companies = [];
    for (const company of ["studio", "other"]) {
      const actor = await fixture.signIn("alice", company);
      const access = await actor.act("unlock");
      const item = randomUUID();
      await actor.act("save", { item, generation: 0,
        sealed: await sealWork(access, item, 1, { title: company + " synthetic login",
          website: company === "other" ? alternateSite : site, username: "synthetic@example.test",
          password: "synthetic-secret", attachment: null }) });
      companies.push({ id: company, actor, access });
    }

    const browser = await (engine === "firefox" ? firefox.launch() : chromium.launch({ channel: "chromium" }));
    t.after(() => browser.close());
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const requests = [];
    const publicRequests = [];
    const caseIds = [];
    if (publicCatalog) {
      context.on("request", request => {
        if (request.url() === "https://haveibeenpwned.com/api/v3/breaches") {
          requests.push(request.url());
          publicRequests.push(request);
        }
      });
    } else {
      await context.route("https://haveibeenpwned.com/api/v3/breaches", route => {
        requests.push(route.request().url());
        return route.fulfill({ status: 200, contentType: "application/json",
          headers: { "access-control-allow-origin": "*" }, body: JSON.stringify([eligibleNotice]) });
      });
    }
    const page = await context.newPage();
    page.setDefaultTimeout(10_000);
    fixture.claims("alice");
    await page.goto(fixture.origin + "/auth/login");
    await page.locator("#account-button").waitFor();
    await page.goto(fixture.origin);
    await page.getByRole("button", { name: "Create personal vault", exact: true }).click();
    const passphrase = randomUUID() + randomUUID();
    await page.fill("#passphrase", passphrase);
    await page.fill("#confirmation", passphrase);
    await page.click("#unlock");
    await page.locator("#unlocked").waitFor();
    const personal = await alice.request("/v1/vault");
    const directory = await alice.request("/v1/vault-directory");
    const compareKind = (left, right) => left.localeCompare(right);
    assert.deepEqual(inventoryHibpAuditScopes(directory, personal.id).map(scope => scope.kind)
      .sort(compareKind), ["personal", "family", "shared", "employee", "employee"].sort(compareKind));
    await page.click("#add");
    await page.fill("#title", "Personal synthetic login");
    await page.fill("#item-field-website", site);
    await page.fill("#item-field-username", "synthetic@example.test");
    await page.fill("#item-field-password", "synthetic-secret");
    await page.getByRole("button", { name: "Save item", exact: true }).click();
    await page.getByText("Security incident history", { exact: true }).click();
    await page.getByRole("button", { name: "Run full Personal audit" }).click();
    await page.waitForFunction(() => document.querySelector("#incident-audit-status")?.textContent
      ?.includes("Account-wide audit in progress: 1 of 5 scopes checked"), undefined,
    { timeout: 25_000 });
    const personalCases = await alice.request("/v1/vault/" + personal.id + "/incidents");
    assert.equal(personalCases.length, 1);
    caseIds.push(personalCases[0].id);

    await page.goto(fixture.origin + "/shared/");
    await page.locator("#vault").waitFor();
    for (const [index, vault] of [family, shared].entries()) {
      await page.selectOption("#vault", vault.id);
      await page.fill("#unlock-code", vault.code);
      await page.click("#open");
      await page.locator("#unlocked").waitFor();
      await page.click("#incidents summary");
      await page.click("#audit-incidents");
      const checked = index + 2;
      await page.waitForFunction(expected => document.querySelector("#incident-audit-status")?.textContent
        ?.includes(`Account-wide audit in progress: ${expected} of 5 scopes checked`), checked,
      { timeout: 25_000 });
      assert.match(await page.locator("#incident-audit-status").innerText(), /Full audit complete\./);
      const scopedCases = await alice.request(vault.path + "/incidents");
      assert.equal(scopedCases.length, 1);
      caseIds.push(scopedCases[0].id);
      await page.click("#load-incidents");
      const history = page.locator("#incident-history");
      await history.getByText(index === 0 ? host : alternateHost).waitFor();
      assert.equal(await history.locator("li").count(), 1);
      await history.getByRole("button", { name: "Load source updates" }).click();
      await history.getByText("Complete source update history for this incident.").waitFor();
      if (index === 0) {
        await history.getByRole("button", { name: "Mark report read" }).click();
        await page.getByText("Incident decision saved in this vault.").waitFor();
        const changed = (await alice.request(vault.path + "/incidents"))[0];
        assert.equal(changed.version, 2);
        assert.equal((await openIncidentRecord(vault.key, vault.id, changed.id,
          changed.version, changed.sealed)).inbox.read, true);
      } else {
        assert.equal(scopedCases[0].version, 1,
          "the Family inbox choice cannot advance the independent shared case");
        assert.equal((await openIncidentRecord(vault.key, vault.id, scopedCases[0].id,
          scopedCases[0].version, scopedCases[0].sealed)).inbox.read, false);
      }
      await page.click("#lock");
      assert.equal(await history.innerText(), "", "locking clears this vault's protected history");
    }

    for (const [index, company] of companies.entries()) {
      await page.goto(fixture.origin + "/employee/#company=" + company.id);
      await page.locator("#locked").waitFor();
      await page.click("#unlock");
      await page.locator("#work").waitFor();
      await page.click("#incidents summary");
      await page.click("#audit-incidents");
      if (index === 0) {
        await page.waitForFunction(() => document.querySelector("#incident-audit-status")?.textContent
          ?.includes("Account-wide audit in progress: 4 of 5 scopes checked"), undefined,
        { timeout: 25_000 });
      } else {
        await page.waitForFunction(() => document.querySelector("#incident-audit-status")?.textContent
          ?.includes("All scopes were checked"), undefined, { timeout: 25_000 });
      }
      assert.match(await page.locator("#incident-audit-status").innerText(), /Full audit complete\./);
      const companyCases = (await company.actor.act("incidentlist")).cases;
      assert.equal(companyCases.length, 1);
      caseIds.push(companyCases[0].id);
      await page.click("#load-incidents");
      const history = page.locator("#incident-history");
      await history.getByText(index === 0 ? host : alternateHost).waitFor();
      assert.equal(await history.locator("li").count(), 1);
      await history.getByRole("button", { name: "Load source updates" }).click();
      await history.getByText("Complete source update history for this incident.").waitFor();
      if (index === 0) {
        await history.getByRole("button", { name: "Mark report read" }).click();
        await page.getByText("Incident decision saved in this company.").waitFor();
        const changed = (await company.actor.act("incidentlist")).cases[0];
        assert.equal(changed.version, 2);
        assert.equal((await openWorkIncident(company.access.scope, changed.item, changed.id,
          changed.version, changed.sealed, changed.key)).inbox.read, true);
      } else {
        assert.equal(companyCases[0].version, 1,
          "the Studio inbox choice cannot advance the Other case");
        assert.equal((await openWorkIncident(company.access.scope, companyCases[0].item,
          companyCases[0].id, companyCases[0].version, companyCases[0].sealed,
          companyCases[0].key)).inbox.read, false);
      }
    }
    assert.equal(new Set(caseIds).size, 5, "each vault and company owns a distinct incident case");
    const progress = await page.evaluate(() => sessionStorage.getItem("openpass-account-hibp-progress-v1"));
    assert.equal(JSON.parse(progress).checked.length, 5);
    assert.equal(progress.includes(host), false, "cross-vault progress contains no saved sites");
    assert.equal(progress.includes(alternateHost), false, "cross-vault progress contains no second saved site");
    assert.deepEqual(requests, ["https://haveibeenpwned.com/api/v3/breaches"],
      "all five scopes reuse one credential-free public catalog snapshot");
    if (publicCatalog) {
      const headers = await publicRequests[0].allHeaders();
      assert.equal(headers.origin, fixture.origin);
      assert.equal(headers.cookie, undefined);
      assert.equal(headers.authorization, undefined);
      assert.equal(headers.referer, undefined);
    }

    await page.goto(fixture.origin);
    await page.fill("#passphrase", passphrase);
    await page.click("#unlock");
    await page.locator("#unlocked").waitFor();
    await page.getByText("Security incident history", { exact: true }).click();
    const unchangedPersonal = await alice.request("/v1/vault/" + personal.id + "/incidents");
    assert.equal(unchangedPersonal[0].version, personalCases[0].version,
      "scoped inbox choices cannot advance the Personal case");
    const personalKey = await unlockKey(personal.id, personal.key, passphrase);
    assert.equal((await openIncidentRecord(personalKey, personal.id, unchangedPersonal[0].id,
      unchangedPersonal[0].version, unchangedPersonal[0].sealed)).inbox.read, false);
    await page.getByRole("button", { name: "Check account-wide coverage" }).click();
    await page.waitForFunction(() => document.querySelector("#incident-account-status")?.textContent
      ?.includes("Current account-wide coverage verified for all authorized scopes"));
    await createSharedLogin(alice, false);
    await page.getByRole("button", { name: "Check account-wide coverage" }).click();
    await page.waitForFunction(() => document.querySelector("#incident-account-status")?.textContent
      ?.includes("Authorized vaults or the public catalog changed"));
  });

for (const loss of ["tab", "session"]) test("a changed catalog recovers after " + loss +
  " loss without changing scheduled cadence in " + engine,
  { timeout: 110_000 }, async t => {
    const fixture = await employeeFixture(t);
    const alice = await fixture.signIn("alice", "studio");
    const personalId = randomUUID();
    const passphrase = randomUUID() + randomUUID();
    const personalKey = await createKey(personalId, passphrase);
    await alice.request("/v1/vault", 201, "PUT", { id: personalId,
      salt: personalKey.salt, wrapped: personalKey.wrapped });
    const personalItem = randomUUID();
    await alice.request(`/v1/vault/${personalId}/items/${personalItem}`, 201, "PUT", {
      expectedVersion: 0, envelope: await sealLogin(personalKey.key, personalId, personalItem, 1,
        { title: "Personal synthetic login", website: "https://example.test/login",
          username: "synthetic@example.test", password: "synthetic-secret", attachment: null }),
    });
    const policyPath = `/v1/vault/${personalId}/breach-monitoring`;
    const enabled = setBreachMonitoringChoice(defaultBreachMonitoring(), true, "weekly");
    await alice.request(policyPath, 200, "PUT", { expectedVersion: 0,
      sealed: await sealBreachMonitoring(personalKey.key, personalId, 1, enabled) });
    const shared = await createSharedLogin(alice, false);
    const companies = [];
    for (const company of ["studio", "other"]) {
      const actor = await fixture.signIn("alice", company);
      const access = await actor.act("unlock");
      const item = randomUUID();
      await actor.act("save", { item, generation: 0,
        sealed: await sealWork(access, item, 1, { title: "Work synthetic login",
          website: "https://example.test/login", username: "synthetic@example.test",
          password: "synthetic-secret", attachment: null }) });
      companies.push(company);
    }
    const browser = await (engine === "firefox" ? firefox.launch() : chromium.launch({ channel: "chromium" }));
    t.after(() => browser.close());
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    let catalogRequests = 0;
    await context.route("https://haveibeenpwned.com/api/v3/breaches", route => {
      catalogRequests++;
      return route.fulfill({ status: 200, contentType: "application/json",
        headers: { "access-control-allow-origin": "*" }, body: JSON.stringify([eligibleNotice]) });
    });
    let page = await context.newPage();
    page.setDefaultTimeout(10_000);
    fixture.claims("alice");
    await page.goto(fixture.origin + "/auth/login");
    await page.locator("#account-button").waitFor();
    await page.goto(fixture.origin);
    await page.fill("#passphrase", passphrase);
    await page.click("#unlock");
    await page.locator("#unlocked").waitFor();
    const order = (left, right) => left.localeCompare(right);
    assert.deepEqual(inventoryHibpAuditScopes(await alice.request("/v1/vault-directory"), personalId)
      .map(scope => scope.kind).sort(order), ["personal", "shared", "employee", "employee"].sort(order));
    await page.waitForFunction(() => document.querySelector("#incident-monitoring-status")?.textContent
      ?.includes("Scheduled full Personal audit completed locally") &&
      document.querySelector("#incident-monitoring-status")?.textContent
        ?.includes("1 of 4 scopes checked"), undefined, { timeout: 30_000 });
    const scheduledPolicy = await alice.request(policyPath);
    assert.equal(scheduledPolicy.version, 2);
    const oldCatalog = JSON.parse(await page.evaluate(() =>
      sessionStorage.getItem("openpass-account-hibp-progress-v1"))).catalogAt;

    // A corrected, validated public snapshot arrives before the next vault is audited.
    const newCatalog = await page.evaluate(async notice => {
      const { parseHibpCatalog, replaceHibpSnapshot } = await import("/assets/hibp-catalog.mjs");
      const snapshot = parseHibpCatalog(JSON.stringify([notice]), Date.now());
      await replaceHibpSnapshot(snapshot);
      return snapshot.fetchedAt;
    }, { ...eligibleNotice, ModifiedDate: "2025-04-04T11:22:33Z" });
    assert.notEqual(newCatalog, oldCatalog);
    await page.goto(fixture.origin + "/shared/");
    await page.selectOption("#vault", shared.id);
    await page.fill("#unlock-code", shared.code);
    await page.click("#open");
    await page.locator("#unlocked").waitFor();
    await page.click("#incidents summary");
    await page.waitForFunction(() => document.querySelector("#incident-audit-status")?.textContent
      ?.includes("The public catalog changed"), undefined, { timeout: 25_000 });
    assert.match(await page.locator("#incident-audit-status").innerText(),
      /Return to Personal and run a full audit/);
    let progress = JSON.parse(await page.evaluate(() =>
      sessionStorage.getItem("openpass-account-hibp-progress-v1")));
    assert.deepEqual(progress.checked.map(scope => scope.kind), ["shared"]);

    // A new sign-in must discard the old session's navigation record too.
    if (loss === "session") {
      await page.click("#sign-out");
      await page.locator("#sign-in").waitFor();
      assert.equal((await page.request.get(fixture.origin + "/v1/session")).status(), 401);
    }
    // Closing the tab discards the navigation record. The cached public
    // catalog remains, but the next tab must not inherit a completion claim.
    await page.close();
    page = await context.newPage();
    page.setDefaultTimeout(10_000);
    if (loss === "session") {
      fixture.claims("alice");
      await page.goto(fixture.origin + "/auth/login");
      await page.locator("#account-button").waitFor();
    }
    await page.goto(fixture.origin);
    assert.equal(await page.evaluate(() =>
      sessionStorage.getItem("openpass-account-hibp-progress-v1")), null);
    await page.fill("#passphrase", passphrase);
    await page.click("#unlock");
    await page.locator("#unlocked").waitFor();
    await page.waitForFunction(() => document.querySelector("#incident-coverage-status")?.textContent
      ?.includes("Run a full Personal audit before checking other vaults"), undefined,
    { timeout: 20_000 });
    await page.getByText("Security incident history", { exact: true }).click();
    // History loading uses the same action gate as the coverage button.
    await page.waitForFunction(() => document.querySelector("#incident-history-status")?.textContent
      ?.includes("reported incident"), undefined, { timeout: 25_000 });
    await page.getByRole("button", { name: "Check account-wide coverage" }).click();
    await page.waitForFunction(() => document.querySelector("#incident-account-status")?.textContent
      ?.includes("Start with Run full Personal audit"));
    assert.doesNotMatch(await page.locator("#incident-account-status").innerText(),
      /Current account-wide coverage verified/);
    await page.getByRole("button", { name: "Run full Personal audit" }).click();
    await page.waitForFunction(() => document.querySelector("#incident-audit-status")?.textContent
      ?.includes("1 of 4 scopes checked"), undefined, { timeout: 25_000 });
    progress = JSON.parse(await page.evaluate(() =>
      sessionStorage.getItem("openpass-account-hibp-progress-v1")));
    assert.equal(progress.catalogAt, newCatalog);
    assert.deepEqual(progress.checked.map(scope => scope.kind), ["personal"],
      "the changed-catalog shared receipt is not silently carried into the new run");
    const recoveredPolicy = await alice.request(policyPath);
    const recovered = await openBreachMonitoring(personalKey.key, personalId,
      recoveredPolicy.version, recoveredPolicy.sealed);
    assert.equal(recovered.auditSchedule, "weekly");
    assert.equal(recovered.enabled, true);

    await page.goto(fixture.origin + "/shared/");
    await page.selectOption("#vault", shared.id);
    await page.fill("#unlock-code", shared.code);
    await page.click("#open");
    await page.locator("#unlocked").waitFor();
    await page.click("#incidents summary");
    await page.click("#audit-incidents");
    await page.waitForFunction(() => document.querySelector("#incident-audit-status")?.textContent
      ?.includes("2 of 4 scopes checked"), undefined, { timeout: 25_000 });
    for (const [index, company] of companies.entries()) {
      await page.goto(fixture.origin + "/employee/#company=" + company);
      await page.click("#unlock");
      await page.locator("#work").waitFor();
      await page.click("#incidents summary");
      await page.click("#audit-incidents");
      await page.waitForFunction(expected => document.querySelector("#incident-audit-status")?.textContent
        ?.includes(expected), index === 0 ? "3 of 4 scopes checked" : "All scopes were checked",
      { timeout: 25_000 });
    }
    await page.goto(fixture.origin);
    await page.fill("#passphrase", passphrase);
    await page.click("#unlock");
    await page.locator("#unlocked").waitFor();
    await page.getByText("Security incident history", { exact: true }).click();
    await page.getByRole("button", { name: "Check account-wide coverage" }).click();
    await page.waitForFunction(() => document.querySelector("#incident-account-status")?.textContent
      ?.includes("Current account-wide coverage verified for all authorized scopes"));
    assert.equal(catalogRequests, 1, "the changed public snapshot is reused without sending saved sites");
  });

test("a reader-only Employee scope cannot complete account-wide coverage in " + engine,
  { timeout: 90_000 }, async t => {
    const fixture = await employeeFixture(t);
    const alice = await fixture.signIn("alice", "studio");
    const access = await alice.act("unlock");
    const item = randomUUID();
    await alice.act("save", { item, generation: 0,
      sealed: await sealWork(access, item, 1, { title: "Reader-only synthetic login",
        website: "https://example.test/login", username: "synthetic@example.test",
        password: "synthetic-secret", attachment: null }) });
    await alice.act("grant", { item, generation: 1, recipient: "user:bob", role: "viewer" });
    const bob = await fixture.signIn("bob", "studio");
    await bob.act("unlock");
    const browser = await (engine === "firefox" ? firefox.launch() : chromium.launch({ channel: "chromium" }));
    t.after(() => browser.close());
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    await context.route("https://haveibeenpwned.com/api/v3/breaches", route =>
      route.fulfill({ status: 200, contentType: "application/json",
        headers: { "access-control-allow-origin": "*" }, body: JSON.stringify([eligibleNotice]) }));
    const page = await context.newPage();
    page.setDefaultTimeout(10_000);
    fixture.claims("bob");
    await page.goto(fixture.origin + "/auth/login");
    await page.locator("#account-button").waitFor();
    await page.goto(fixture.origin);
    await page.getByRole("button", { name: "Create personal vault", exact: true }).click();
    const passphrase = randomUUID() + randomUUID();
    await page.fill("#passphrase", passphrase);
    await page.fill("#confirmation", passphrase);
    await page.click("#unlock");
    await page.locator("#unlocked").waitFor();
    const personal = await bob.request("/v1/vault");
    const directory = await bob.request("/v1/vault-directory");
    assert.deepEqual(inventoryHibpAuditScopes(directory, personal.id).map(scope => scope.kind),
      ["personal", "employee"]);
    await page.getByText("Security incident history", { exact: true }).click();
    await page.waitForFunction(() => Boolean(document.querySelector("#incident-history-status")?.textContent),
      undefined, { timeout: 25_000 });
    await page.getByRole("button", { name: "Run full Personal audit" }).click();
    await page.waitForFunction(() => document.querySelector("#incident-audit-status")?.textContent
      ?.includes("Account-wide audit in progress: 1 of 2 scopes checked"), undefined,
    { timeout: 25_000 });

    await page.goto(fixture.origin + "/employee/#company=studio");
    await page.locator("#locked").waitFor();
    await page.click("#unlock");
    await page.locator("#work").waitFor();
    await page.click("#incidents summary");
    await page.click("#audit-incidents");
    await page.waitForFunction(() => document.querySelector("#incident-audit-status")?.textContent
      ?.includes("Account-wide audit in progress: 1 of 2 scopes checked"), undefined,
    { timeout: 25_000 });
    assert.match(await page.locator("#incident-audit-status").innerText(), /Audit incomplete/);
    assert.equal((await bob.act("coveragehead")).writable, false);
    assert.deepEqual((await bob.act("incidentlist")).cases, [],
      "viewer-only access cannot write an incident for the owner's login");

    await page.goto(fixture.origin);
    await page.fill("#passphrase", passphrase);
    await page.click("#unlock");
    await page.locator("#unlocked").waitFor();
    await page.getByText("Security incident history", { exact: true }).click();
    await page.waitForFunction(() => Boolean(document.querySelector("#incident-history-status")?.textContent),
      undefined, { timeout: 25_000 });
    await page.getByRole("button", { name: "Check account-wide coverage" }).click();
    try {
      await page.waitForFunction(() => /Account-wide coverage remains pending|Start with Run full Personal audit|Authorized vaults or the public catalog changed/
        .test(document.querySelector("#incident-account-status")?.textContent ?? ""));
    } catch (error) {
      throw new Error("Unexpected account-wide coverage result: " + JSON.stringify(await page.evaluate(() => ({
        account: document.querySelector("#incident-account-status")?.textContent,
        history: document.querySelector("#incident-history-status")?.textContent,
        status: document.querySelector("#status")?.textContent,
        locked: document.querySelector("#unlocked")?.hidden,
      }))), { cause: error });
    }
    const result = await page.locator("#incident-account-status").innerText();
    assert.doesNotMatch(result, /coverage verified/, "reader-only work cannot receive a completed receipt");
    if (result.includes("coverage remains pending")) assert.match(result, /Employee studio/);
  });
