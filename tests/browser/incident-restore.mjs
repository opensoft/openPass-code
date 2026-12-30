import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, firefox } from "playwright";
import { privateInput } from "../../src/developer/private-input.ts";
import { RestoreHoldError } from "../../src/human-vault/restore-hold.ts";
import { openHumanVault } from "../../src/human-vault/store.ts";
import { restoreVaultBackup } from "../../src/human-vault/vault-backup.ts";
import { activateEmergencyKit, recoverWithKit } from "../fixtures/desktop-app.mjs";
import { createVaultTestHost, testVaultRecovery } from "../fixtures/desktop-vault.mjs";
import { startIncidentService } from "../fixtures/incident-service.mjs";
import { closeHttpsServer } from "../fixtures/oidc-issuer.ts";

const engine = process.env.OPENPASS_TEST_WALLET_BROWSER ?? "chromium";
assert.ok(["chromium", "msedge", "firefox"].includes(engine));
const synthetic = () => randomBytes(24).toString("base64url");
const button = (page, name) => page.getByRole("button", { name, exact: true });
const title = "Quarterly ledger";
const alternate = "Team directory";
const collection = "Accounts for review";

const serviceItems = [
  { title: alternate, type: "login", field: "password", key: "password" },
  { title: "Directory API credential", type: "secure-note", field: "note", key: "api" },
  { title: "Directory recovery codes", type: "recovery-codes", field: "codes", key: "codes" },
];

async function saveServiceItems(page, values, { createFor } = {}) {
  for (const item of serviceItems) {
    if (createFor) {
      await button(page, "New item").click();
      await page.locator("#item-type").selectOption(item.type);
      await page.locator("#title").fill(item.title);
      if (item.type === "login") await page.locator("#item-field-website").fill(createFor);
    } else {
      await button(page, item.title).click();
      await page.getByRole("heading", { name: item.title, exact: true }).waitFor();
      await button(page, "Edit").click();
      if (item.type !== "login") await button(page, "Edit protected fields").click();
    }
    await page.locator("#item-field-" + item.field).fill(values[item.key]);
    await button(page, "Save item").click();
    await page.getByRole("heading", { name: item.title, exact: true }).waitFor();
    await button(page, "Edit").waitFor();
  }
}

async function readServiceItems(page) {
  const values = {};
  for (const item of serviceItems) {
    await button(page, item.title).click();
    await page.getByRole("heading", { name: item.title, exact: true }).waitFor();
    await page.locator("#show").click();
    values[item.key] = await page.locator("#protected-fields dd").textContent();
    await page.locator("#show").click();
  }
  return values;
}

async function seedVault(page, passphrase, versions, outage, credentials) {
  await button(page, "Create personal vault").click();
  await page.getByLabel("Vault passphrase", { exact: true }).fill(passphrase);
  await page.getByLabel("Repeat passphrase", { exact: true }).fill(passphrase);
  await button(page, "Create vault").click();
  await saveServiceItems(page, credentials, { createFor: outage.website });
  await button(page, "New item").click();
  await page.locator("#title").fill(title);
  await page.locator("#item-field-website").fill(outage.website);
  await page.locator("#item-field-password").fill(versions[0].value);
  await page.locator("#attachment").setInputFiles(versions[0].file);
  await button(page, "Save item").click();
  await page.getByRole("heading", { name: title, exact: true }).waitFor();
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

const terminal = process.argv.includes("--terminal");
if (terminal) {
  assert.ok(process.stdin.isTTY && process.stderr.isTTY, "Run the disposable rehearsal in a terminal.");
}

function backupCommand(args, { prompt = false, refusal } = {}) {
  const entry = fileURLToPath(new URL("../../src/human-vault/backup-cli.ts", import.meta.url));
  const result = spawnSync(process.execPath, [entry, ...args], {
    encoding: "utf8",
    stdio: prompt ? ["inherit", "pipe", "inherit"] : "pipe",
    timeout: prompt ? 180_000 : 30_000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, refusal ? 1 : 0, result.stderr || "Unexpected " + args[0] + " outcome");
  if (refusal) {
    assert.equal(result.stdout, "");
    assert.match(result.stderr, refusal);
    return;
  }
  return JSON.parse(result.stdout);
}

async function createArchive(db, archive, recipient) {
  const { sha256 } = backupCommand(["create", db, archive, recipient]);
  assert.equal(sha256, createHash("sha256").update(await readFile(archive)).digest("hex"));
  return sha256;
}

async function stageVerificationCopy(dir, incident) {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072 });
  const recipient = join(dir, "fixture-public.pem");
  const recovery = join(dir, "fixture-private.pem");
  await writeFile(recipient, publicKey.export({ type: "spki", format: "pem" }), { flag: "wx", mode: 0o600 });
  await writeFile(recovery, privateKey.export({ type: "pkcs8", format: "pem" }), { flag: "wx", mode: 0o600 });
  const source = join(dir, "before.opb");
  const held = join(dir, "held.sqlite");
  const replacement = join(dir, "after.opb");
  const verified = join(dir, "verification.sqlite");
  const before = await createArchive(join(dir, "source.sqlite"), source, recipient);
  const command = ["incident-restore", source, held, recovery, before, incident.vault];
  backupCommand(command, { refusal: /requires an attended terminal/ });
  await assert.rejects(stat(held), { code: "ENOENT" });
  const receipt = terminal
    ? backupCommand(command, { prompt: true })
    : await restoreVaultBackup(source, held, privateKey, before, incident);
  assert.equal(receipt.sha256, before);
  assert.equal(receipt.hold, "pending");
  assert.equal(receipt.retired.emergencyKits, 1);
  assert.equal(receipt.retired.offlineEnrollments, 1);
  assert.deepEqual(receipt.rekey, {
    vault: incident.vault, revisions: 5, attachments: 2, collections: 1, migrationReceipts: 0, incidents: 0,
    incidentRevisions: 0,
  });
  assert.throws(() => openHumanVault(held), RestoreHoldError);
  const after = await createArchive(held, replacement, recipient);
  assert.notEqual(before, after);
  const restored = backupCommand(["restore", replacement, verified, recovery, after]);
  assert.equal(restored.sha256, after);
  assert.equal(restored.hold, "pending");
  assert.equal(restored.retired.offlineEnrollments, 0);
  backupCommand(["release", verified, before], { refusal: /digest does not match/ });
  assert.throws(() => openHumanVault(verified), RestoreHoldError);
  assert.deepEqual(backupCommand(["release", verified, after]), { sha256: after, hold: "released" });
  assert.throws(() => openHumanVault(held), RestoreHoldError);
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

async function ownerProfile(browser, { origin, issuer }) {
  const context = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true });
  context.setDefaultTimeout(10_000);
  const blocked = [];
  const outside = url => url.origin !== origin && url.origin !== issuer.issuer;
  const deny = route => {
    blocked.push("external");
    return route.abort();
  };
  await context.route(outside, deny);
  return {
    context,
    async disconnect() {
      await context.setOffline(true);
      // In Playwright Firefox, request interception prevents a service worker reload.
      if (engine === "firefox") await context.unroute(outside, deny);
    },
    async reconnect() {
      if (engine === "firefox") await context.route(outside, deny);
      await context.setOffline(false);
    },
    async close() {
      await context.close();
      assert.equal(blocked.length, 0);
    },
  };
}

async function withOwner(browser, fixture, path, exercise) {
  const server = fixture.openVault(path);
  // Browser preconnects can outlive a page without starting an HTTP request.
  // Close those sockets too before opening the next database on this port.
  const sockets = new Set();
  server.on("connection", socket => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });
  let owner;
  try {
    server.listen(fixture.port, "127.0.0.1");
    await once(server, "listening");
    owner = await ownerProfile(browser, fixture);
    const page = await owner.context.newPage();
    await page.goto("/");
    await page.getByRole("link", { name: "Sign in", exact: true }).click();
    return await exercise(page);
  } finally {
    try {
      await owner?.close();
    } finally {
      for (const socket of sockets) socket.destroy();
      await closeHttpsServer(server);
    }
  }
}

async function offlineUnlock(page, value) {
  await page.locator("#passphrase").fill(value);
  await page.locator("#unlock").click();
}

async function enrollBrowser(page, passphrase, previous) {
  let attempts = 0;
  const enrollment = request => request.method() === "POST" &&
    new URL(request.url()).pathname === "/v1/offline-devices";
  page.on("request", request => { if (enrollment(request)) attempts++; });
  await page.goto("/");
  await page.getByRole("link", { name: "Sign in", exact: true }).click();
  await button(page, "Unlock").waitFor();
  await page.goto("/offline/");
  await button(page, "Enable offline access").waitFor();
  if (previous) {
    await offlineUnlock(page, previous);
    await page.getByText(/Could not unlock the offline vault/).waitFor();
    assert.equal(await button(page, title).isVisible(), false);
  }
  assert.equal(attempts, 0, "Enrollment requires an explicit unlock with the current passphrase");
  const [response] = await Promise.all([
    page.waitForResponse(result => enrollment(result.request())), offlineUnlock(page, passphrase),
  ]);
  assert.ok(response.ok());
  await button(page, title).waitFor();
  await page.waitForFunction(() => Boolean(navigator.serviceWorker.controller));
  assert.equal(attempts, 1);
  const { id } = await response.json();
  assert.ok(typeof id === "string" && id.length > 0);
  return id;
}

async function reloadDisconnected(owner, page) {
  await owner.disconnect();
  await page.reload();
  await page.waitForFunction(() => !navigator.onLine && Boolean(navigator.serviceWorker.controller));
}

async function verifyOfflineRevision(owner, page, passphrase, version) {
  await reloadDisconnected(owner, page);
  await button(page, "Unlock offline vault").waitFor();
  await offlineUnlock(page, passphrase);
  await button(page, title).click();
  await button(page, "Show password").click();
  await button(page, "Hide password").waitFor();
  assert.ok(await page.locator("#password").inputValue() === version.value, "Wrong offline login revision");
  await page.close();
  await owner.reconnect();
}

async function prepareOfflineBrowser(t, browser, fixture, passphrase, version) {
  const owner = await ownerProfile(browser, fixture);
  t.after(() => owner.close());
  const { context } = owner;
  const page = await context.newPage();
  const id = await enrollBrowser(page, passphrase);
  await verifyOfflineRevision(owner, page, passphrase, version);
  return { owner, id };
}

async function verifyRetiredBrowser(t, device, previous, replacement, version) {
  const { owner, id } = device;
  const page = await owner.context.newPage();
  const [session] = await Promise.all([
    page.waitForResponse(response => new URL(response.url()).pathname === "/v1/session"),
    page.goto("/offline/"),
  ]);
  assert.equal(session.status(), 401);
  await page.getByText("Sign in to the same vault to continue.", { exact: true }).waitFor();
  assert.equal(await page.locator("#offline-unlock").isVisible(), false);
  await reloadDisconnected(owner, page);
  await page.getByText("Connect and sign in to enable or renew offline access.", { exact: true }).waitFor();
  assert.equal(await page.locator("#offline-unlock").isVisible(), false);
  assert.equal(await button(page, title).isVisible(), false);
  await page.close();

  await owner.reconnect();
  const fresh = await owner.context.newPage();
  const newId = await enrollBrowser(fresh, replacement, previous);
  assert.ok(newId !== id, "The returning browser must receive a new enrollment");
  await verifyOfflineRevision(owner, fresh, replacement, version);
  t.diagnostic("Offline browser retirement passed. The new enrollment opened the restored login offline.");
}

testVaultRecovery(engine + " owner verifies a rekeyed backup and rotates relying service credentials", { timeout: terminal ? 480_000 : 90_000 }, async (t, outage) => {
  const previousPassphrase = terminal ? await privateInput("Disposable original passphrase: ") : synthetic();
  const replacementPassphrase = terminal ? await privateInput("Disposable replacement passphrase: ") : synthetic();
  if (terminal) {
    assert.ok([previousPassphrase, replacementPassphrase].every(value => value.length >= 16 && value.length <= 256)
      && previousPassphrase !== replacementPassphrase, "Use two different disposable passphrases of 16 to 256 characters.");
  }

  const cleanup = new AsyncDisposableStack();
  t.after(() => cleanup.disposeAsync());
  const dir = await mkdtemp(join(tmpdir(), "openpass-rekey-ui-"));
  cleanup.defer(() => rm(dir, { recursive: true, force: true, maxRetries: 3 }));
  const fixture = await createVaultTestHost("incident-ui", outage);
  cleanup.defer(() => fixture.issuer.close());
  const browser = engine === "firefox" ? await firefox.launch() : await chromium.launch({
    channel: engine, args: ["--ignore-certificate-errors-spki-list=" + fixture.fixturePin],
  });
  cleanup.defer(() => browser.close());
  t.diagnostic(engine + " " + browser.version());

  const versions = ["first", "second"].map(name => ({
    value: synthetic(),
    file: { name: name + ".bin", mimeType: "application/octet-stream", buffer: randomBytes(96) },
  }));
  const service = await startIncidentService(t);
  const original = service.issue();
  const { vault, firstKit, device } = await withOwner(browser, fixture, join(dir, "source.sqlite"), async page => {
    const seeded = await seedVault(page, previousPassphrase, versions, outage, original);
    const device = await prepareOfflineBrowser(t, browser, fixture, previousPassphrase, versions[1]);
    return { ...seeded, device };
  });
  t.signal.throwIfAborted();
  const incident = { vault, previousPassphrase, replacementPassphrase };
  const verified = await stageVerificationCopy(dir, incident);
  t.diagnostic((terminal ? "Terminal" : "Library") + " incident restore passed. Both backup digests, holds and release checked.");
  const replacementKit = await withOwner(browser, fixture, verified,
    page => verifyRestored(page, incident, versions, outage));
  assert.ok(replacementKit !== firstKit, "A fresh emergency kit is required");

  // Reopen the isolated verification copy to check the new kit and revision survived restart.
  const next = synthetic();
  await withOwner(browser, fixture, verified, async page => {
    await recoverWithKit(page, replacementKit, next);
    await page.getByLabel("Vault passphrase", { exact: true }).fill(next);
    await button(page, "Unlock").click();
    await button(page, title).click();
    await checkContent(page, versions[0], outage);
    await button(page, "Version history").click();
    await page.getByText("Version 3 · current", { exact: true }).waitFor();

    // Recovering the vault does not change the relying service. Use values read
    // back from the recovered UI, then replace all three through normal edits.
    const retired = await readServiceItems(page);
    await service.verifyCurrent(retired);
    const replacements = service.issue();
    await service.verifyRetired(retired);
    await saveServiceItems(page, replacements);
  });

  // A restarted vault server and owner profile rule out transient editor state.
  await withOwner(browser, fixture, verified, async page => {
    await page.getByLabel("Vault passphrase", { exact: true }).fill(next);
    await button(page, "Unlock").click();
    await service.verifyCurrent(await readServiceItems(page));
    await service.verifyRetired(original);
    await verifyRetiredBrowser(t, device, previousPassphrase, next, versions[0]);
  });
});
