import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium, firefox } from "playwright";
import { createVaultBackup, releaseVaultRestore, restoreVaultBackup } from "../../src/human-vault/vault-backup.ts";
import { activateEmergencyKit, recoverWithKit } from "../fixtures/desktop-app.mjs";
import { createVaultTestHost, testVaultRecovery } from "../fixtures/desktop-vault.mjs";
import { closeHttpsServer } from "../fixtures/oidc-issuer.ts";

const engine = process.env.OPENPASS_TEST_WALLET_BROWSER ?? "chromium";
assert.ok(["chromium", "msedge", "firefox"].includes(engine));
const synthetic = () => randomBytes(24).toString("base64url");
const button = (page, name) => page.getByRole("button", { name, exact: true });
const title = "Quarterly ledger";
const alternate = "Team directory";
const collection = "Accounts for review";

async function seedVault(page, passphrase, versions, outage) {
  await page.getByLabel("Vault passphrase", { exact: true }).fill(passphrase);
  await page.getByLabel("Repeat passphrase").fill(passphrase);
  await button(page, "Create vault").click();
  for (const name of [alternate, title]) {
    await button(page, "New item").click();
    await page.locator("#title").fill(name);
    await page.locator("#item-field-website").fill(outage.website);
    await page.locator("#item-field-password").fill(name === title ? versions[0].value : synthetic());
    if (name === title) await page.locator("#attachment").setInputFiles(versions[0].file);
    await button(page, "Save item").click();
    await page.getByRole("heading", { name, exact: true }).waitFor();
  }
  await outage.verifyLookup(page);
  await button(page, "Edit").click();
  await page.locator("#item-field-password").fill(versions[1].value);
  await page.locator("#attachment").setInputFiles(versions[1].file);
  await button(page, "Save item").click();
  await button(page, "Edit").waitFor();
  await page.locator("#search").fill("ledger");
  await page.locator("#collection-controls > summary").click();
  await page.locator("#collection-name").fill(collection);
  await button(page, "Save collection").click();
  await page.getByText("Collection saved.", { exact: true }).waitFor();
  const response = await page.request.get("/v1/vault");
  assert.equal(response.status(), 200);
  const firstKit = await activateEmergencyKit(page, passphrase);
  return { vault: (await response.json()).id, firstKit };
}

async function stageVerificationCopy(dir, incident) {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072 });
  const source = join(dir, "before.opb");
  const held = join(dir, "held.sqlite");
  const replacement = join(dir, "after.opb");
  const verified = join(dir, "verification.sqlite");
  const before = await createVaultBackup(join(dir, "source.sqlite"), source, publicKey);
  const receipt = await restoreVaultBackup(source, held, privateKey, before.sha256, incident);
  assert.equal(receipt.hold, "pending");
  assert.equal(receipt.retired.emergencyKits, 1);
  assert.deepEqual(receipt.rekey, {
    vault: incident.vault, revisions: 3, attachments: 2, collections: 1, migrationReceipts: 0,
  });
  const after = await createVaultBackup(held, replacement, publicKey);
  assert.notEqual(before.sha256, after.sha256);
  const restored = await restoreVaultBackup(replacement, verified, privateKey, after.sha256);
  assert.equal(restored.hold, "pending");
  assert.equal((await releaseVaultRestore(verified, after.sha256)).hold, "released");
  return verified;
}

async function checkContent(page, version, outage) {
  await outage.verifyLookup(page);
  await button(page, "Show password").click();
  await button(page, "Hide password").waitFor();
  assert.ok(await page.locator("#protected-fields dd").textContent() === version.value, "Wrong login revision");
  await button(page, "Hide password").click();
  const [download] = await Promise.all([
    page.waitForEvent("download"), button(page, "Download attachment").click(),
  ]);
  try {
    assert.equal(download.suggestedFilename(), version.file.name);
    assert.ok((await readFile(await download.path())).equals(version.file.buffer), "Wrong attachment bytes");
  } finally {
    await download.delete();
  }
}

async function verifyRestored(page, incident, versions, outage) {
  await page.getByRole("heading", { name: "Vault unavailable during travel" }).waitFor();
  await page.getByText("Travel settings", { exact: true }).click();
  await button(page, "Turn off personal travel").click();
  const field = page.getByLabel("Vault passphrase", { exact: true });
  await page.locator("#passphrase-help > summary").click();
  await page.locator("#no-recovery-kit").waitFor();
  assert.equal(await page.locator("#recovery-form").isVisible(), false);
  await page.locator("#passphrase-help > summary").click();
  await field.fill(incident.previousPassphrase);
  await button(page, "Unlock").click();
  await page.getByText(/Could not unlock the vault/).waitFor();
  assert.equal(await button(page, title).isVisible(), false);
  await field.fill(incident.replacementPassphrase);
  await button(page, "Unlock").click();
  await button(page, alternate).waitFor();
  await page.locator("#collection-controls > summary").click();
  await page.locator("#collection").selectOption(collection);
  assert.equal(await page.locator("#search").inputValue(), "ledger");
  assert.equal(await button(page, alternate).isVisible(), false);
  await button(page, title).click();
  await checkContent(page, versions[1], outage);
  await button(page, "Version history").click();
  await page.getByText("Version 2 · current", { exact: true }).waitFor();
  await button(page, "Restore version 1").click();
  await page.getByRole("heading", { name: title, exact: true }).and(page.locator(":focus")).waitFor();
  await checkContent(page, versions[0], outage);
  await button(page, "Version history").click();
  await page.getByText("Version 3 · current", { exact: true }).waitFor();
  const kit = await activateEmergencyKit(page, incident.replacementPassphrase);
  await button(page, "Lock vault").click();
  await field.waitFor();
  assert.equal(await button(page, title).isVisible(), false);
  return kit;
}

async function withOwner(browser, fixture, path, exercise) {
  const { origin, port, issuer } = fixture;
  const server = fixture.openVault(path);
  server.listen(port, "127.0.0.1");
  await once(server, "listening");
  let context;
  try {
    context = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true });
    const blocked = [];
    await context.route(url => url.origin !== origin && url.origin !== issuer.issuer, route => {
      blocked.push("external");
      return route.abort();
    });
    const page = await context.newPage();
    page.setDefaultTimeout(10_000);
    await page.goto("/");
    await page.getByRole("link", { name: "Sign in", exact: true }).click();
    const result = await exercise(page);
    assert.equal(blocked.length, 0);
    return result;
  } finally {
    try {
      await context?.close();
    } finally {
      await closeHttpsServer(server);
    }
  }
}

testVaultRecovery(engine + " owner verifies a rekeyed backup in a fresh profile", { timeout: 90_000 }, async (t, outage) => {
  const dir = await mkdtemp(join(tmpdir(), "openpass-rekey-ui-"));
  t.after(() => rm(dir, { recursive: true, force: true, maxRetries: 3 }));
  const fixture = await createVaultTestHost("incident-ui", outage);
  t.after(() => fixture.issuer.close());
  const browser = engine === "firefox" ? await firefox.launch() : await chromium.launch({ channel: engine });
  t.after(() => browser.close());
  t.diagnostic(engine + " " + browser.version());

  const versions = ["first", "second"].map(name => ({
    value: synthetic(),
    file: { name: name + ".bin", mimeType: "application/octet-stream", buffer: randomBytes(96) },
  }));
  const previousPassphrase = synthetic();
  const { vault, firstKit } = await withOwner(browser, fixture, join(dir, "source.sqlite"),
    page => seedVault(page, previousPassphrase, versions, outage));
  const incident = { vault, previousPassphrase, replacementPassphrase: synthetic() };
  const verified = await stageVerificationCopy(dir, incident);
  const replacementKit = await withOwner(browser, fixture, verified,
    page => verifyRestored(page, incident, versions, outage));
  assert.ok(replacementKit !== firstKit, "A fresh emergency kit is required");

  // Reopen the isolated verification copy to check the new kit and revision survived restart.
  await withOwner(browser, fixture, verified, async page => {
    const next = synthetic();
    await recoverWithKit(page, replacementKit, next);
    await page.getByLabel("Vault passphrase", { exact: true }).fill(next);
    await button(page, "Unlock").click();
    await button(page, title).click();
    await checkContent(page, versions[0], outage);
    await button(page, "Version history").click();
    await page.getByText("Version 3 · current", { exact: true }).waitFor();
  });
});
