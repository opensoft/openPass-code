import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { chromium, firefox } from "playwright";
import { assertFocus, scan } from "../fixtures/browser-accessibility.mjs";
import { employeeFixture } from "../fixtures/employee.ts";
import { employeeIncidentVault, openEmployeeNoticeChoice, openWorkIncident, sealWork,
  sealWorkIncident } from "../../src/human-vault/web/employee-crypto.mjs";
import { changeIncidentInbox, reconcileValidatedIncident } from "../../src/human-vault/web/incident-response.mjs";
import { createKey, sealBreachMonitoring } from "../../src/human-vault/web/crypto.mjs";
import { defaultBreachMonitoring, recordBreachAudit, setBreachMonitoringChoice } from
  "../../src/human-vault/web/breach-monitoring.mjs";
import { readCurrentEmployeeNotice } from "../../src/human-vault/web/employee-incident-delivery.mjs";

const engine = process.env.OPENPASS_TEST_EMPLOYEE_BROWSER ?? "chromium";
assert.ok(["chromium", "firefox"].includes(engine));

function custody(db) {
  const items = db.prepare("SELECT holder, revision FROM employee_items ORDER BY rowid").all();
  const events = db.prepare(`SELECT action, outcome, reason FROM employee_events
    WHERE action IN ('transfer', 'recover') AND outcome <> 'authorized' ORDER BY rowid`).all();
  return {
    items: items.map(row => [row.holder, row.revision]),
    outcomes: events.map(row => [row.action, row.outcome, row.reason]),
  };
}

async function cancelReview(page, action, name, message) {
  const dialog = page.getByRole("dialog", { name, exact: true });
  await page.click(action);
  await dialog.waitFor();
  await assertFocus(dialog.getByRole("button", { name: "Cancel", exact: true }));
  await scan(page, name);
  assert.match(await dialog.innerText("#effect"), message);
  await page.keyboard.press("Escape");
  await dialog.waitFor({ state: "hidden" });
  assert.equal(await page.inputValue("#password"), "");
}

test("Employee selection, private save, recovery and transfer to a separate signed-in recipient in " + engine, { timeout: 60_000 }, async t => {
  const fixture = await employeeFixture(t);
  const browser = await (engine === "firefox" ? firefox.launch() : chromium.launch({ channel: "chromium" }));
  t.after(() => browser.close());
  const errors = [];
  async function enter(subject) {
    const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 390, height: 820 } });
    const page = await context.newPage();
    page.on("pageerror", error => errors.push(error.message));
    page.setDefaultTimeout(6000);
    fixture.claims(subject);
    await page.goto(fixture.origin + "/auth/login");
    await page.locator("#account-button").waitFor();
    await page.click("#account-button");
    await page.click("#vaults-button");
    const section = page.locator("#vault-directory section").filter({ hasText: "Employee · studio" });
    await section.getByRole("button", { name: /Employee/ }).click();
    await page.waitForURL(fixture.origin + "/employee/#company=studio");
    await page.locator("#locked").waitFor();
    assert.equal(await page.isHidden("#work"), true);
    await page.click("#unlock");
    await page.locator("#work").waitFor();
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    return page;
  }

  const alice = await enter("alice");
  assert.equal(await alice.isHidden("#admin"), true);
  await alice.getByRole("heading", { name: "studio · Employee", level: 1 }).waitFor();
  await alice.getByRole("status").filter({ hasText: "Employee unlocked." }).waitFor();
  const secret = randomUUID();
  await alice.click("#new");
  await alice.fill("#title", "Work record");
  await alice.fill("#username", "sample");
  await alice.fill("#password", secret);
  // Exercise every byte value across the attachment encoder's chunk boundary.
  const sample = Buffer.from(Uint8Array.from({ length: 16 * 1024 + 1 }, (_, i) => i % 256));
  await alice.setInputFiles("#attachment", { name: "sample.bin", mimeType: "application/octet-stream", buffer: sample });
  await alice.click("#save");
  assert.match(await alice.innerText("#effect"), /studio.*Super Admins/);
  await alice.click("#cancel");
  assert.equal(await alice.locator("#records button").count(), 0);
  await alice.click("#save");
  await alice.click("#accept");
  await alice.click("#records button");
  await alice.click("#read");
  await alice.locator("#editor").waitFor();
  assert.ok(await alice.inputValue("#password") === secret);
  const incidentActor = await fixture.signIn("alice", "studio");
  const descriptor = await incidentActor.act("unlock");
  const [workItem] = (await incidentActor.act("list")).items;
  const incidentId = randomUUID();
  const initial = reconcileValidatedIncident(null, employeeIncidentVault(descriptor.scope, workItem.id),
    { source: "synthetic-source", notice: "employee-notice", revision: 1,
      reportedOn: "2026-12-01", host: "example.test", state: "active", types: ["credentials"] },
    [{ itemId: workItem.id, itemVersion: workItem.revision,
      origin: "https://example.test", relationship: "affected" }]).record;
  const caseWrite = { item: workItem.id, generation: workItem.generation, case: incidentId,
    expectedItemRevision: workItem.revision, audience: workItem.audience };
  await incidentActor.act("incidentwrite", { ...caseWrite, expectedVersion: 0,
    sealed: await sealWorkIncident(descriptor, workItem.id, incidentId, 1, initial) });
  await incidentActor.act("incidentwrite", { ...caseWrite, expectedVersion: 1,
    sealed: await sealWorkIncident(descriptor, workItem.id, incidentId, 2,
      changeIncidentInbox(initial, { kind: "read" })) });
  await alice.click("#incidents summary");
  await alice.click("#load-incidents");
  await alice.locator("#incident-history").getByText("example.test").waitFor();
  await alice.getByRole("button", { name: "Load source updates" }).click();
  await alice.getByText("Complete source update history for this incident.").waitFor();
  await alice.click("#new");
  await alice.fill("#title", "Second work record");
  await alice.fill("#password", randomUUID());
  await alice.click("#save");
  await alice.click("#accept");
  await alice.locator("#records button").nth(1).waitFor();
  await alice.click("#lock");
  assert.equal(await alice.inputValue("#password"), "");
  const admin = await enter("super");
  assert.equal(await admin.locator("#records button").count(), 0);
  assert.equal(await admin.isDisabled("#inventory"), true);
  await admin.selectOption("#reason", "continuity");
  await admin.click("#inventory");
  const first = fixture.db.prepare("SELECT id FROM employee_history ORDER BY rowid LIMIT 1").get().id;
  const firstButton = admin.locator("#records button").filter({ hasText: first.slice(-8) });
  await firstButton.click();
  assert.equal(await admin.inputValue("#password"), "");
  await admin.fill("#target", "bob");
  await admin.click("#batch summary");
  await admin.check("#others input");
  await cancelReview(admin, "#preview", "Transfer custody?", /bob.*Ownership stays with studio/s);
  assert.deepEqual(custody(fixture.db), { items: [["user:alice", 1], ["user:alice", 1]], outcomes: [] });
  await admin.click("#preview");
  await admin.getByRole("dialog", { name: "Transfer custody?" }).waitFor();
  assert.equal(await admin.inputValue("#password"), "");
  // The original employee changes the other item after the admin reviewed it.
  await alice.click("#unlock");
  await alice.locator("#records button").filter({ hasNotText: first.slice(-8) }).click();
  await alice.click("#read");
  await alice.locator("#editor").waitFor();
  await alice.fill("#username", "changed");
  await alice.click("#save");
  await alice.click("#accept");
  await alice.getByText(/revision 2/).waitFor();
  await alice.click("#lock");
  await admin.click("#accept");
  await admin.getByText(/Custody transferred.*Unchanged/).waitFor();
  assert.equal(await admin.inputValue("#password"), "");
  // Only the first preview was current. Transfer and recovery are separate decisions.
  const transferred = {
    items: [["user:bob", 1], ["user:alice", 2]],
    outcomes: [["transfer", "transferred", "continuity"], ["transfer", "denied", "continuity"]],
  };
  assert.deepEqual(custody(fixture.db), transferred);
  const bob = await enter("bob");
  await bob.click("#records button");
  await bob.click("#read");
  await bob.locator("#editor").waitFor();
  assert.ok(await bob.inputValue("#password") === secret);
  await bob.click("#incidents summary");
  await bob.click("#load-incidents");
  await bob.locator("#incident-history").getByText("example.test").waitFor();
  await bob.getByRole("button", { name: "Dismiss report" }).click();
  await bob.getByText("Incident decision saved in this company.").waitFor();
  const bobActor = await fixture.signIn("bob", "studio");
  const bobAccess = await bobActor.act("unlock");
  const [dismissedCase] = (await bobActor.act("incidentlist")).cases;
  assert.equal(dismissedCase.version, 3);
  assert.equal((await openWorkIncident(bobAccess.scope, workItem.id, incidentId, 3,
    dismissedCase.sealed, dismissedCase.key)).inbox.dismissed, true);
  await firstButton.click();
  await cancelReview(admin, "#read", "Recover this revision?", /reveals the login.*attachment.*recovery event/);
  assert.deepEqual(custody(fixture.db), transferred);
  await admin.click("#read");
  await admin.click("#accept");
  await admin.locator("#editor").waitFor();
  assert.ok(await admin.inputValue("#password") === secret);
  assert.deepEqual(custody(fixture.db), {
    items: transferred.items,
    outcomes: [...transferred.outcomes, ["recover", "released", "continuity"]],
  });
  const received = admin.waitForEvent("download");
  await admin.getByRole("button", { name: "Download sample.bin" }).click();
  const download = await received;
  assert.equal(download.suggestedFilename(), "sample.bin");
  assert.ok((await readFile(await download.path())).equals(sample), "Recovered file bytes changed");
  await download.delete();
  await alice.click("#unlock");
  await alice.locator("#work").waitFor();
  assert.equal(await alice.locator("#records button").count(), 1);
  assert.equal(await alice.locator("#records button").filter({ hasText: first.slice(-8) }).count(), 0);
  await alice.click("#incidents summary");
  await alice.click("#load-incidents");
  await alice.locator("#incident-history").getByText("No incident history in this vault.").waitFor();
  await alice.click("#vaults-button");
  const alternative = alice.locator("#vault-directory section").filter({ hasText: "Employee · other" });
  await alternative.getByRole("button", { name: /Employee/ }).click();
  await alice.getByText("Company · other").waitFor();
  assert.equal(await alice.isHidden("#work"), true);
  await alice.click("#unlock");
  await alice.locator("#work").waitFor();
  assert.equal(await alice.locator("#records button").count(), 0);
  const otherActor = await fixture.signIn("alice", "other");
  const otherDescriptor = await otherActor.act("unlock");
  const otherItem = randomUUID();
  await otherActor.act("save", { item: otherItem, generation: 0,
    sealed: await sealWork(otherDescriptor, otherItem, 1,
      { title: "Other work record", website: "https://example.test", username: "sample",
        password: randomUUID(), attachment: null }) });
  const [otherSelection] = (await otherActor.act("list")).items;
  const otherIncidentId = randomUUID();
  const otherRecord = reconcileValidatedIncident(null,
    employeeIncidentVault(otherDescriptor.scope, otherItem),
    { source: "synthetic-source", notice: "employee-notice", revision: 1,
      reportedOn: "2026-12-01", host: "example.test", state: "active", types: ["credentials"] },
    [{ itemId: otherItem, itemVersion: 1, origin: "https://example.test", relationship: "affected" }]).record;
  assert.notEqual(otherRecord.identity, initial.identity);
  await otherActor.act("incidentwrite", { item: otherItem, generation: otherSelection.generation,
    case: otherIncidentId, expectedItemRevision: 1, audience: otherSelection.audience,
    expectedVersion: 0,
    sealed: await sealWorkIncident(otherDescriptor, otherItem, otherIncidentId, 1, otherRecord) });
  await alice.click("#incidents summary");
  await alice.click("#load-incidents");
  await alice.locator("#incident-history").getByText("example.test").waitFor();
  assert.equal(await alice.locator("#incident-history > li").count(), 1);
  assert.equal((await otherActor.act("incidentlist")).cases.length, 1);
  assert.equal((await incidentActor.act("incidentlist")).cases.length, 0);
  await bob.context().setOffline(true);
  await bob.locator("#locked").waitFor();
  assert.equal(await bob.inputValue("#password"), "");
  assert.equal(fixture.db.prepare("SELECT COUNT(*) AS n FROM vault_wallet_passkeys").get().n, 0);
  assert.deepEqual(errors, []);
});

test("Employee drops a delayed incident reply after the affected grant is removed in " + engine,
  { timeout: 45_000 }, async t => {
    const fixture = await employeeFixture(t);
    const alice = await fixture.signIn("alice", "studio");
    const access = await alice.act("unlock");
    const item = randomUUID();
    const caseId = randomUUID();
    await alice.act("save", { item, generation: 0, sealed: await sealWork(access, item, 1,
      { title: "Revoked incident login", website: "https://example.test", username: "sample",
        password: randomUUID(), attachment: null }) });
    await alice.act("grant", { item, generation: 1, recipient: "user:bob", role: "viewer" });
    const [selected] = (await alice.act("list")).items;
    const record = reconcileValidatedIncident(null, employeeIncidentVault(access.scope, item),
      { source: "synthetic-source", notice: "revoked-notice", revision: 1,
        reportedOn: "2026-12-01", host: "example.test", state: "active", types: ["credentials"] },
      [{ itemId: item, itemVersion: 1, origin: "https://example.test", relationship: "affected" }]).record;
    await alice.act("incidentwrite", { item, generation: selected.generation, case: caseId,
      expectedItemRevision: 1, audience: selected.audience, expectedVersion: 0,
      sealed: await sealWorkIncident(access, item, caseId, 1, record) });

    const browser = await (engine === "firefox" ? firefox.launch() : chromium.launch({ channel: "chromium" }));
    t.after(() => browser.close());
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const page = await context.newPage();
    page.setDefaultTimeout(6000);
    fixture.claims("bob");
    await page.goto(fixture.origin + "/auth/login");
    await page.locator("#account-button").waitFor();
    await page.click("#account-button");
    await page.click("#vaults-button");
    const section = page.locator("#vault-directory section").filter({ hasText: "Employee · studio" });
    await section.getByRole("button", { name: /Employee/ }).click();
    await page.waitForURL(fixture.origin + "/employee/#company=studio");
    await page.click("#unlock");
    await page.locator("#work").waitFor();
    await page.click("#incidents summary");

    let captureReply;
    const captured = new Promise(resolve => { captureReply = resolve; });
    let releaseReply;
    const held = new Promise(resolve => { releaseReply = resolve; });
    let confirmRecheck;
    const rechecked = new Promise(resolve => { confirmRecheck = resolve; });
    let first = true;
    await page.route("**/v1/employee/incidentlist", async route => {
      const response = await route.fetch();
      if (first) {
        first = false;
        assert.equal(response.status(), 200);
        captureReply();
        await held;
      } else confirmRecheck();
      await route.fulfill({ response });
    });
    await page.click("#load-incidents");
    await captured;
    await alice.act("grant", { item, generation: selected.generation,
      recipient: "user:bob", role: "remove" });
    releaseReply();
    await rechecked;
    await page.locator("#incident-history").getByText("No incident history in this vault.")
      .waitFor({ timeout: 5000 });
    assert.equal(await page.locator("#incident-history").getByText("example.test").count(), 0);
  });

test("Employee consent sends one generic browser notice after current Personal and company audits in " + engine,
  { timeout: 90_000 }, async t => {
    const fixture = await employeeFixture(t);
    const actor = await fixture.signIn("alice");
    const access = await actor.act("unlock");
    const item = randomUUID();
    await actor.act("save", { item, generation: 0,
      sealed: await sealWork(access, item, 1, { title: "Synthetic Employee login",
        website: "https://example.test/login", username: "synthetic@example.test",
        password: "synthetic-secret", attachment: null }) });
    const browser = await (engine === "firefox" ? firefox.launch() : chromium.launch({ channel: "chromium" }));
    t.after(() => browser.close());
    const context = await browser.newContext({ ignoreHTTPSErrors: true, permissions: ["notifications"] });
    await context.route("https://haveibeenpwned.com/api/v3/breaches", route => route.fulfill({
      status: 200, contentType: "application/json", body: JSON.stringify([{
        Name: "Example", Title: "Example Service", Domain: "example.test",
        BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
        ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"],
        IsVerified: true, IsFabricated: false, IsSensitive: false, IsRetired: false,
        IsSpamList: false, IsMalware: false, IsStealerLog: false,
      }]),
    }));
    const page = await context.newPage();
    page.setDefaultTimeout(8000);
    fixture.claims("alice");
    await page.goto(fixture.origin + "/auth/login");
    await page.click("#account-button");
    await page.click("#vaults-button");
    await page.locator("#vault-directory section").filter({ hasText: "Employee · studio" })
      .getByRole("button", { name: /Employee/ }).click();
    await page.waitForURL(fixture.origin + "/employee/#company=studio");
    await page.click("#unlock");
    await page.click("#incidents summary");
    await page.click("#audit-incidents");
    await page.waitForFunction(() => document.getElementById("incident-audit-status")?.textContent
      ?.includes("1 encrypted incident updates saved"), undefined, { timeout: 20_000 });
    const snapshot = await page.evaluate(async () => {
      const { readHibpSnapshot } = await import("/assets/hibp-catalog.mjs");
      return readHibpSnapshot();
    });
    assert.equal(snapshot.notices.length, 1);
    const personalId = randomUUID();
    const personal = await createKey(personalId, "disposable-monitoring-passphrase");
    await actor.request("/v1/vault", 201, "PUT", { id: personalId,
      salt: personal.salt, wrapped: personal.wrapped });
    const enabled = setBreachMonitoringChoice(defaultBreachMonitoring(), true, "daily");
    const policy = recordBreachAudit(enabled, { covered: 0, skipped: 0, held: 0,
      coveredDomains: [], fetchedAt: snapshot.fetchedAt });
    await actor.request(`/v1/vault/${personalId}/breach-monitoring`, 200, "PUT", {
      expectedVersion: 0, sealed: await sealBreachMonitoring(personal.key, personalId, 1, policy),
      inventory: [],
    });
    const personalHeadCurrent = await page.evaluate(async ({ personalId, audit }) => {
      const progress = await import("/assets/account-hibp-progress.mjs");
      const session = await (await fetch("/v1/session")).json();
      const binding = await progress.accountAuditSessionBinding(session);
      progress.startAccountHibpProgress(binding, [{ kind: "personal", id: personalId },
        { kind: "employee", id: "studio" }], audit.at, sessionStorage, 1);
      const head = await (await fetch(`/v1/vault/${personalId}/breach-monitoring/head`)).json();
      const result = progress.recordAccountHibpScope(binding,
        { kind: "personal", id: personalId }, audit, head);
      return head.current && result.recorded;
    }, { personalId, audit: policy.lastAudit });
    assert.equal(personalHeadCurrent, true);
    await page.evaluate(() => {
      globalThis.__employeeNotices = [];
      const registration = { scope: location.origin + "/",
        active: { scriptURL: location.origin + "/incident-worker.js" },
        showNotification: async (title, options) => {
          globalThis.__employeeNotices.push({ title, body: options.body, tag: options.tag });
        } };
      Object.defineProperty(navigator, "serviceWorker", { configurable: true,
        value: { register: async () => registration, getRegistration: async () => registration } });
    });
    await page.click("#employee-notice-on");
    await page.waitForFunction(() => globalThis.__employeeNotices?.length === 1);
    assert.deepEqual(await page.evaluate(() => globalThis.__employeeNotices.map(
      ({ title, body }) => ({ title, body }))), [{ title: "openPass",
      body: "openPass has a security notice to review." }]);
    let ledger;
    for (let attempt = 0; attempt < 30; attempt++) {
      ledger = await actor.act("noticedelivery");
      if (ledger?.version === 2) break;
      await delay(100);
    }
    assert.equal(ledger?.version, 2, "the generic OS result has a separate encrypted receipt");
    await page.click("#audit-incidents");
    await page.waitForFunction(() => document.getElementById("incident-audit-status")?.textContent
      ?.includes("0 encrypted incident updates saved"), undefined, { timeout: 20_000 });
    assert.equal(await page.evaluate(() => globalThis.__employeeNotices.length), 1);

    await page.goto(fixture.origin + "/?security=review");
    await page.locator("#security-review-return").waitFor({ state: "visible" });
    await page.click("#security-review-vaults");
    await page.locator("#vault-directory section").filter({ hasText: "Employee · studio" })
      .getByRole("button", { name: /Employee/ }).click();
    await page.waitForURL(fixture.origin + "/employee/#company=studio");
    await page.locator("#security-review-return").waitFor({ state: "visible" });
    assert.equal(await page.locator("#incident-history").getByText("example.test").count(), 0,
      "the generic return cannot expose company history before unlock and explicit review");
    await page.click("#unlock");
    await page.waitForFunction(() => !document.getElementById("security-review-company")?.disabled);
    await page.click("#security-review-company");
    await page.waitForFunction(() => /opened|could not be opened/.test(
      document.getElementById("status")?.textContent ?? ""), undefined,
    { timeout: 8000 }).catch(() => {});
    const reviewState = await page.evaluate(() => ({
      status: document.getElementById("status")?.textContent ?? "",
      workHidden: document.getElementById("work")?.hidden,
      lockedHidden: document.getElementById("locked")?.hidden,
      hintHidden: document.getElementById("security-review-return")?.hidden,
      historyOpen: document.getElementById("incidents")?.open,
    }));
    const reviewStatus = reviewState.status;
    assert.match(reviewStatus, /opened|could not be opened/,
      `Company return state: ${JSON.stringify(reviewState)}`);
    if (!reviewStatus.includes("history opened")) {
      const targetId = await page.evaluate(async () => {
        const notices = await import("/assets/incident-notifications.mjs");
        return notices.browserIncidentTargetId();
      });
      const current = await readCurrentEmployeeNotice({
        call: (action, details) => actor.act(action, details), access,
        target: { id: targetId, channel: "browser" }, active: () => true,
        readSnapshot: async () => snapshot, browserPermission: async () => "granted",
      });
      const progress = await page.evaluate(async () => {
        const audit = await import("/assets/account-hibp-progress.mjs");
        const session = await (await fetch("/v1/session")).json();
        return audit.readAccountHibpProgress(await audit.accountAuditSessionBinding(session));
      });
      assert.fail(`Company return: ${reviewStatus}; current=${current.state}; ` +
        `candidate=${current.candidates?.length ?? 0}; ` +
        `delivered=${current.ledger?.entries?.filter(row => row.state === "delivered").length ?? 0}; ` +
        `policy=${progress?.scheduledPolicyVersion ?? "none"}; ` +
        `Personal checked=${progress?.checked?.some(row => row.kind === "personal") ?? false}`);
    }
    await page.locator("#incident-history").getByText("example.test").waitFor();

    const changedSite = await actor.act("save", { item, generation: 1,
      sealed: await sealWork(access, item, 2, { title: "Updated synthetic Employee login",
        website: "https://unrelated.test/login", username: "synthetic@example.test",
        password: "synthetic-replacement", attachment: null }) });
    assert.equal(changedSite.revision, 2);
    await page.goto(fixture.origin + "/?security=review");
    await page.locator("#security-review-return").waitFor({ state: "visible" });
    await page.click("#security-review-vaults");
    await page.locator("#vault-directory section").filter({ hasText: "Employee · studio" })
      .getByRole("button", { name: /Employee/ }).click();
    await page.click("#unlock");
    await page.waitForFunction(() => !document.getElementById("security-review-company")?.disabled);
    await page.click("#security-review-company");
    await page.waitForFunction(() => /could not be opened|history opened|is locked|expired/.test(
      document.getElementById("status")?.textContent ?? ""), undefined,
    { timeout: 8000 }).catch(() => {});
    const staleState = await page.evaluate(() => ({
      status: document.getElementById("status")?.textContent ?? "",
      workHidden: document.getElementById("work")?.hidden,
      lockedHidden: document.getElementById("locked")?.hidden,
      hintHidden: document.getElementById("security-review-return")?.hidden,
      historyOpen: document.getElementById("incidents")?.open,
    }));
    assert.match(staleState.status, /This company notice could not be opened/,
      `Stale company return state: ${JSON.stringify(staleState)}`);
    assert.equal(await page.locator("#incident-history").getByText("example.test").count(), 0,
      "an old notice cannot reopen after the affected site is removed from saved-login scope");
  });

test("Employee installation notice choice is explicit and company-scoped in " + engine,
  { timeout: 60_000 }, async t => {
    const fixture = await employeeFixture(t);
    const actor = await fixture.signIn("alice");
    const access = await actor.act("unlock");
    const otherActor = await fixture.signIn("alice", "other");
    const otherAccess = await otherActor.act("unlock");
    const item = randomUUID();
    await actor.act("save", { item, generation: 0,
      sealed: await sealWork(access, item, 1, { title: "Synthetic company login",
        username: "test@example.test", password: "synthetic-secret",
        website: "https://example.test", attachment: null }) });
    const otherItem = randomUUID();
    await otherActor.act("save", { item: otherItem, generation: 0,
      sealed: await sealWork(otherAccess, otherItem, 1, { title: "Unrelated company login",
        username: "other@example.test", password: "different-secret",
        website: "https://other.example.test", attachment: null }) });
    const browser = await (engine === "firefox" ? firefox.launch() : chromium.launch({ channel: "chromium" }));
    t.after(() => browser.close());
    const context = await browser.newContext({ ignoreHTTPSErrors: true, permissions: ["notifications"] });
    const page = await context.newPage();
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    page.setDefaultTimeout(6000);
    fixture.claims("alice");
    await page.goto(fixture.origin + "/auth/login");
    await page.click("#account-button");
    await page.click("#vaults-button");
    await page.locator("#vault-directory section").filter({ hasText: "Employee · studio" })
      .getByRole("button", { name: /Employee/ }).click();
    await page.waitForURL(fixture.origin + "/employee/#company=studio");
    await page.click("#unlock");
    await page.locator("#work").waitFor();
    await page.click("#incidents summary");
    await page.locator("#employee-notice-on").waitFor();
    assert.equal(await actor.act("noticechoice"), null,
      "permission alone never opts in a company installation");
    await page.evaluate(() => Object.defineProperty(navigator, "serviceWorker", {
      configurable: true, value: { register: async () => null },
    }));
    await page.click("#employee-notice-on");
    await page.getByText("Could not prepare browser notifications. Company device notices remain off.").waitFor();
    assert.equal(await actor.act("noticechoice"), null,
      "a failed worker installation cannot save company consent");
    // The real worker contract is covered separately by the Personal browser
    // case. This isolates the Employee caller's failure and success paths.
    await page.evaluate(() => {
      const registration = { scope: location.origin + "/",
        active: { scriptURL: location.origin + "/incident-worker.js" },
        showNotification: async () => {} };
      Object.defineProperty(navigator, "serviceWorker", { configurable: true,
        value: { register: async () => registration, getRegistration: async () => registration } });
    });
    await page.click("#employee-notice-on");
    await page.getByText("Generic security notices are enabled for this company on this installation.")
      .waitFor().catch(async error => {
        const state = await page.evaluate(() => ({
          notice: document.getElementById("employee-notice-status")?.textContent,
          status: document.getElementById("status")?.textContent,
          locked: document.getElementById("locked")?.hidden === false,
          permission: globalThis.Notification?.permission,
        }));
        const choice = await actor.act("noticechoice").catch(failure => ({ error: failure.message }));
        throw new Error(`Employee notice opt-in failed: ${JSON.stringify({ state,
          choiceVersion: choice?.version, choiceError: choice?.error, errors })}`,
          { cause: error });
      });
    const enabled = await actor.act("noticechoice");
    const choice = await openEmployeeNoticeChoice(access.scope, access.principal,
      enabled.version, enabled.sealed, enabled.key);
    assert.equal(choice.alertTargets.length, 1);
    assert.equal(choice.alertTargets[0].channel, "browser");
    assert.equal(await page.locator("#employee-notice-off").isVisible(), true);
    await page.click("#employee-notice-off");
    await page.getByText("Device notices are off for this company.", { exact: false }).waitFor();
    const disabled = await actor.act("noticechoice");
    assert.equal(disabled.version, enabled.version + 1);
    assert.deepEqual((await openEmployeeNoticeChoice(access.scope, access.principal,
      disabled.version, disabled.sealed, disabled.key)).alertTargets, []);
    await page.click("#vaults-button");
    await page.locator("#vault-directory section").filter({ hasText: "Employee · other" })
      .getByRole("button", { name: /Employee/ }).click();
    await page.waitForURL(fixture.origin + "/employee/#company=other");
    await page.click("#unlock");
    await page.click("#incidents summary");
    await page.locator("#employee-notice-on").waitFor();
    assert.equal(await otherActor.act("noticechoice"), null,
      "another company has a separate installation choice");
    assert.deepEqual(errors, []);
  });

test("Employee manual breach check stays in the selected company in " + engine,
  { timeout: 70_000 }, async t => {
    const fixture = await employeeFixture(t);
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
      }]) });
    });
    const page = await context.newPage();
    page.setDefaultTimeout(6000);
    fixture.claims("alice");
    await page.goto(fixture.origin + "/auth/login");
    await page.locator("#account-button").waitFor();
    await page.click("#account-button");
    await page.click("#vaults-button");
    const studio = page.locator("#vault-directory section").filter({ hasText: "Employee · studio" });
    await studio.getByRole("button", { name: /Employee/ }).click();
    await page.waitForURL(fixture.origin + "/employee/#company=studio");
    const employeePage = await page.request.get(fixture.origin + "/employee/");
    assert.match(employeePage.headers()["content-security-policy"],
      /connect-src 'self' https:\/\/haveibeenpwned\.com/);
    await page.click("#unlock");
    await page.locator("#work").waitFor();
    await page.click("#new");
    await page.fill("#title", "Studio audit login");
    await page.fill("#website", "https://example.test/login");
    await page.fill("#username", "synthetic@example.test");
    await page.fill("#password", "synthetic-work-secret");
    await page.click("#save");
    await page.click("#accept");
    await page.evaluate(async () => {
      const { accountAuditSessionBinding, startAccountHibpProgress } = await import(
        "/assets/account-hibp-progress.mjs");
      const session = await (await fetch("/v1/session")).json();
      const binding = await accountAuditSessionBinding(session);
      startAccountHibpProgress(binding, [{ kind: "personal", id: "synthetic-personal" },
        { kind: "employee", id: "studio" }]);
    });
    await page.click("#incidents summary");
    await page.click("#audit-incidents");
    await page.waitForFunction(() => document.getElementById("incident-audit-status")?.textContent
      ?.includes("1 encrypted incident updates saved"), undefined, { timeout: 20_000 }).catch(async error => {
        const state = await page.evaluate(() => ({ audit: document.getElementById("incident-audit-status")?.textContent,
          status: document.getElementById("status")?.textContent,
          locked: document.getElementById("locked")?.hidden === false }));
        throw new Error(`Employee audit did not finish: ${JSON.stringify({ ...state, requests })}`, { cause: error });
      });
    assert.match(await page.locator("#incident-audit-status").innerText(),
      /Full audit complete\..*Catalog fetched/s);
    assert.match(await page.locator("#incident-audit-status").innerText(),
      /Covered domains: example\.test/);
    await page.getByText(/Account-wide audit in progress: 1 of 2 scopes checked/).waitFor();
    const progress = await page.evaluate(() => sessionStorage.getItem("openpass-account-hibp-progress-v1"));
    assert.equal(JSON.parse(progress).checked[0].id, "studio");
    assert.equal(progress.includes("example.test"), false, "Employee domains stay out of navigation progress");
    assert.deepEqual(requests, ["https://haveibeenpwned.com/api/v3/breaches"]);
    assert.equal(JSON.stringify(fixture.db.prepare("SELECT * FROM employee_incidents").all())
      .includes("example.test"), false);
    assert.equal(JSON.stringify(fixture.db.prepare("SELECT * FROM employee_breach_coverage").all())
      .includes("example.test"), false);
    await page.click("#load-incidents");
    await page.locator("#incident-history").getByText("example.test").waitFor();
    await Promise.all([
      page.waitForResponse(response => response.url().endsWith("/v1/employee/lock")),
      page.click("#lock"),
    ]);
    await page.click("#unlock");
    await page.waitForFunction(() => /Historical audit completed.*Covered domains: example\.test/s
      .test(document.getElementById("incident-audit-status")?.textContent ?? ""));
    assert.deepEqual(requests, ["https://haveibeenpwned.com/api/v3/breaches"],
      "reading encrypted coverage after unlock does not contact the breach source");
    await page.click("#vaults-button");
    const other = page.locator("#vault-directory section").filter({ hasText: "Employee · other" });
    await other.getByRole("button", { name: /Employee/ }).click();
    await page.waitForURL(fixture.origin + "/employee/#company=other");
    assert.equal(JSON.parse(await page.evaluate(() =>
      sessionStorage.getItem("openpass-account-hibp-progress-v1"))).checked.length, 1,
    "a same-tab company switch retains only opaque progress");
    await page.click("#unlock");
    await page.locator("#work").waitFor();
    await page.click("#incidents summary");
    await page.click("#load-incidents");
    await page.locator("#incident-history").getByText("No incident history in this vault.").waitFor();
    assert.equal(await page.locator("#incident-history").getByText("example.test").count(), 0);
  });
