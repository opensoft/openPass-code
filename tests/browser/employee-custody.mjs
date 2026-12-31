import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { chromium, firefox } from "playwright";
import { assertFocus, scan } from "../fixtures/browser-accessibility.mjs";
import { employeeFixture } from "../fixtures/employee.ts";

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
  await alice.click("#vaults-button");
  const alternative = alice.locator("#vault-directory section").filter({ hasText: "Employee · other" });
  await alternative.getByRole("button", { name: /Employee/ }).click();
  await alice.getByText("Company · other").waitFor();
  assert.equal(await alice.isHidden("#work"), true);
  await alice.click("#unlock");
  await alice.locator("#work").waitFor();
  assert.equal(await alice.locator("#records button").count(), 0);
  await bob.context().setOffline(true);
  await bob.locator("#locked").waitFor();
  assert.equal(await bob.inputValue("#password"), "");
  assert.equal(fixture.db.prepare("SELECT COUNT(*) AS n FROM vault_wallet_passkeys").get().n, 0);
  assert.deepEqual(errors, []);
});

test("Employee findings join Personal across two companies and retire only withdrawn access in " + engine,
  { timeout: 90_000 }, async t => {
    const fixture = await employeeFixture(t);
    const browser = await (engine === "firefox" ? firefox.launch() : chromium.launch({ channel: "chromium" }));
    t.after(() => browser.close());
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const page = await context.newPage();
    page.setDefaultTimeout(8000);
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    fixture.claims("alice");
    await page.goto(fixture.origin + "/auth/login");
    await page.locator("#account-button").waitFor();
    await page.click("#account-button");
    await page.click("#vaults-button");
    const studio = page.locator("#vault-directory section").filter({ hasText: "Employee · studio" });
    await studio.getByRole("button", { name: /Employee/ }).click();
    await page.waitForURL(fixture.origin + "/employee/#company=studio");
    await page.click("#unlock");
    await page.locator("#work").waitFor();
    const password = randomUUID() + randomUUID();
    await page.click("#new");
    await page.fill("#title", "Employee reuse fixture");
    await page.fill("#password", password);
    await page.click("#save");
    await page.click("#accept");
    await page.locator("#records button").first().waitFor();

    await page.click("#vaults-button");
    const other = page.locator("#vault-directory section").filter({ hasText: "Employee · other" });
    await other.getByRole("button", { name: /Employee/ }).click();
    await page.waitForURL(fixture.origin + "/employee/#company=other");
    await page.click("#unlock");
    await page.locator("#work").waitFor();
    await page.click("#new");
    await page.fill("#title", "Other reuse fixture");
    await page.fill("#password", password);
    await page.click("#save");
    await page.click("#accept");
    await page.locator("#records button").first().waitFor();

    await page.goto(fixture.origin);
    await page.locator("#empty-personal").waitFor();
    await page.click("#create-personal");
    const passphrase = randomUUID() + randomUUID();
    await page.fill("#passphrase", passphrase);
    await page.fill("#confirmation", passphrase);
    await page.click("#unlock");
    await page.locator("#unlocked").waitFor();
    await page.getByRole("button", { name: "New item", exact: true }).click();
    await page.fill("#title", "Personal reuse fixture");
    await page.fill("#item-field-password", password);
    await page.getByRole("button", { name: "Save item", exact: true }).click();
    await page.getByRole("heading", { name: "Personal reuse fixture", exact: true }).waitFor();

    await page.getByText("Credential health", { exact: true }).click();
    await page.getByText("Include Employee vaults in this review", { exact: true }).click();
    await page.getByRole("button", { name: "Find my Employee vaults" }).click();
    await page.getByLabel("Company", { exact: true }).selectOption("studio");
    await page.getByRole("button", { name: "Scan logins" }).click();
    const counts = page.locator("#health-counts");
    await counts.getByText("2 affected of 2 eligible logins in completed categories.").waitFor();
    await counts.getByText("Reused passwords: 2", { exact: true }).waitFor();
    await page.getByRole("button", { name: /Vault: Employee · studio · Service: Employee reuse fixture · Account:/ }).waitFor();
    await page.getByLabel("Review scope", { exact: true }).selectOption("personal");
    await counts.getByText("Reused passwords: 0", { exact: true }).waitFor();
    assert.equal(await page.locator("#health-findings button").count(), 0);
    await page.getByRole("button", { name: "Scan logins" }).click();
    await counts.getByText("Scope: Personal", { exact: true }).waitFor();
    await counts.getByText("Reused passwords: 0", { exact: true }).waitFor();
    await page.getByLabel("Review scope", { exact: true }).selectOption("employee:studio");
    await counts.getByText("Scope: Employee · studio", { exact: true }).waitFor();
    assert.equal(await page.locator("#health-findings button").count(), 0);
    await page.getByLabel("Review scope", { exact: true }).selectOption("");
    await counts.getByText("Reused passwords: 2", { exact: true }).waitFor();

    await page.getByLabel("Company", { exact: true }).selectOption("other");
    await page.getByRole("button", { name: "Scan logins" }).click();
    await counts.getByText("3 affected of 3 eligible logins in completed categories.").waitFor();
    await counts.getByText("Reused passwords: 3", { exact: true }).waitFor();
    await page.getByRole("button", { name: /Vault: Employee · other · Service: Other reuse fixture · Account:/ }).waitFor();
    await page.getByLabel("Review scope", { exact: true }).selectOption("employee:other");
    await counts.getByText("Reused passwords: 0", { exact: true }).waitFor();
    await page.getByLabel("Review scope", { exact: true }).selectOption("");
    await counts.getByText("Reused passwords: 3", { exact: true }).waitFor();

    await page.getByText("Include Employee vaults in this review", { exact: true }).click();
    await counts.getByText("Reused passwords: 0", { exact: true }).waitFor();
    assert.equal(await page.locator("#health-findings button").filter({ hasText: "Employee reuse fixture" }).count(), 0);
    await page.getByText("Include Employee vaults in this review", { exact: true }).click();
    await page.getByRole("button", { name: "Scan logins" }).click();
    await counts.getByText("Reused passwords: 2", { exact: true }).waitFor();
    await page.getByLabel("Company", { exact: true }).selectOption("studio");
    await page.getByRole("button", { name: "Scan logins" }).click();
    await counts.getByText("Reused passwords: 3", { exact: true }).waitFor();
    await page.getByLabel("Company", { exact: true }).selectOption("other");
    await page.getByRole("button", { name: "Scan logins" }).click();
    await counts.getByText("Reused passwords: 3", { exact: true }).waitFor();

    await page.getByLabel("Review scope", { exact: true }).selectOption("employee:studio");
    await counts.getByText("Scope: Employee · studio", { exact: true }).waitFor();
    const administrator = await fixture.signIn("super");
    await administrator.act("unlock");
    await administrator.act("depart", { reason: "departure", subject: "alice" });
    await page.locator("#health-summary").getByText(/selected vault is no longer available/i)
      .waitFor({ timeout: 15_000 });
    assert.equal(await page.locator("#health-findings button").count(), 0);
    assert.equal(await page.getByRole("button", { name: "Scan logins" }).isEnabled(), false);
    await page.getByRole("button", { name: "Review all available vaults" }).click();
    await counts.getByText(/1 vault is unavailable.*Changing access does not count as a fix/)
      .waitFor({ timeout: 15_000 });
    await counts.getByText("Reused passwords: 2", { exact: true }).waitFor();
    assert.equal(await page.locator("#health-findings button").filter({ hasText: "Employee reuse fixture" }).count(), 0);
    await page.getByRole("button", { name: /Vault: Employee · other · Service: Other reuse fixture · Account:/ }).waitFor();
    assert.match(await page.locator("#health-summary").innerText(), /not an all-clear/);
    assert.equal(await page.locator("#locked").isVisible(), false);
    assert.deepEqual(errors, []);
  });
