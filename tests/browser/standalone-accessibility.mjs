
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import axe from "axe-core";
import { chromium } from "playwright";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

const origin = "https://127.0.0.1:8443";
const passphrase = randomBytes(24).toString("base64url");
const title = "Keyboard fixture login";
const offlineTitle = "Accessible offline edit";
const password = randomBytes(24).toString("base64url");
const providerAcr = "urn:openpass:test:passkey";
const wcagTags = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

async function assertFocus(locator) {

  await locator.waitFor();
  const expected = await locator.evaluate(element => element === document.activeElement);
  assert.equal(expected, true, "keyboard focus should be on " + locator.toString());
}

async function tabTo(page, locator) {
  // Each key press changes focus for the next observation.
  for (let step = 0; step < 40; step++) {
    if (await locator.evaluate(element => element === document.activeElement)) return;
    await page.keyboard.press("Tab");
  }
  assert.fail("Keyboard focus could not reach the expected control");
}

async function activate(page, locator) {
  await tabTo(page, locator);
  await page.keyboard.press("Enter");
}

async function enterText(page, locator, value) {
  await tabTo(page, locator);
  await page.keyboard.press("ControlOrMeta+A");
  await page.keyboard.insertText(value);
}

async function unlock(page, create = false, value = passphrase) {
  await enterText(page, page.locator("#passphrase"), value);
  if (create) await enterText(page, page.locator("#confirmation"), value);
  await activate(page, page.locator("#unlock"));
  await page.locator("#unlocked").waitFor();
}

async function scan(page, state) {
  await page.evaluate(axe.source);
  const violations = await page.evaluate(async tags => {
    const result = await window.axe.run({ runOnly: { type: "tag", values: tags } });
    return result.violations.map(rule => ({ rule: rule.id, elements: rule.nodes.map(node => node.target) }));
  }, wcagTags);
  assert.deepEqual(violations, [], state + " accessibility scan");
}

async function assertReflow(page) {
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth),
    "the document should reflow within its 320 CSS pixel viewport");
}

async function accessibilityTree(context, page) {
  const devtools = await context.newCDPSession(page);
  try {
    const { nodes } = await devtools.send("Accessibility.getFullAXTree");
    return nodes.filter(node => !node.ignored);
  } finally {
    await devtools.detach();
  }
}

async function startLoginSite(tls) {
  const site = createServer(tls, (request, response) => {
    response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    response.end('<!doctype html><html lang="en"><title>Login fixture</title><main><h1>Login fixture</h1>'
      + '<form method="post"><label>Username<input id="account" autocomplete="username"></label>'
      + '<label>Password<input id="secret" type="password" autocomplete="current-password"></label>'
      + '<button type="submit">Sign in</button></form></main></html>');
  });

  site.listen(0, "127.0.0.2");
  await once(site, "listening");
  return site;
}

async function isolatedExtension(directory) {
  const extension = join(directory, "extension");
  await cp(new URL("../../extensions/chromium/", import.meta.url), extension, { recursive: true });
  const manifestPath = join(extension, "manifest.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  assert.equal(manifest.host_permissions, undefined);
  // Only the disposable loopback site receives this permission so the test can invoke the toolbar handler.
  manifest.host_permissions = ["https://127.0.0.2/*"];
  await writeFile(manifestPath, JSON.stringify(manifest));
  await writeFile(join(extension, "worker.mjs"), `
globalThis.startCheckoutForTest = url => serialize(async () => {
  const tabs = await chrome.tabs.query({ url });
  return beginCheckout(tabs[0]);
});
`, { flag: "a" });
  return extension;
}

async function verifyOnlineVault(context, page, loginOrigin) {
  await page.goto(origin);
  await page.getByRole("link", { name: "Sign in", exact: true }).waitFor();
  await page.keyboard.press("Tab");
  await assertFocus(page.getByRole("link", { name: "Skip to main content" }));
  await page.keyboard.press("Enter");
  await assertFocus(page.getByRole("main"));
  await page.keyboard.press("Tab");
  await assertFocus(page.getByRole("link", { name: "Sign in", exact: true }));
  await scan(page, "sign in");
  await page.keyboard.press("Enter");
  await page.locator("#unlock").waitFor();
  await scan(page, "initial unlock");
  await unlock(page, true);
  await assertFocus(page.getByRole("searchbox", { name: "Search items" }));

  await activate(page, page.getByRole("button", { name: "New item" }));
  await enterText(page, page.locator("#title"), title);
  await enterText(page, page.getByRole("textbox", { name: "Username", exact: true }), "keyboard@example.test");
  await enterText(page, page.getByRole("textbox", { name: "Website", exact: true }), loginOrigin);
  await enterText(page, page.locator("#item-field-password"), password);
  await scan(page, "item editor");
  await activate(page, page.getByRole("button", { name: "Save item" }));
  await assertFocus(page.getByRole("heading", { name: title, exact: true }));

  const search = page.getByRole("searchbox", { name: "Search items" });
  await enterText(page, search, "no such fixture");
  const count = page.locator("#empty-results");
  assert.equal(await count.textContent(), "No matching items.");
  await enterText(page, search, "keyboard");
  assert.equal(await count.textContent(), "1 matching item.");
  const tree = await accessibilityTree(context, page);
  assert.ok(tree.some(node => node.role?.value === "status" &&
    node.properties?.some(property => property.name === "live" && property.value?.value === "polite")),
    "Chromium must expose a polite status region");
  assert.ok(tree.some(node => node.role?.value === "searchbox" && node.name?.value === "Search items"));
  await activate(page, page.getByRole("button", { name: title, exact: true }));
  await assertFocus(page.getByRole("heading", { name: title, exact: true }));

  await activate(page, page.getByRole("button", { name: "Edit" }));
  await activate(page, page.getByRole("button", { name: "Cancel" }));
  await assertFocus(page.getByRole("heading", { name: title, exact: true }));
  const history = page.getByRole("button", { name: "Version history" });
  await activate(page, history);
  await page.getByRole("list", { name: "Versions" }).waitFor();
  assert.equal(await history.getAttribute("aria-expanded"), "true");
  await activate(page, history);
  assert.equal(await history.getAttribute("aria-expanded"), "false");

  page.once("dialog", dialog => dialog.accept());
  await activate(page, page.getByRole("button", { name: "Move to trash" }));
  await assertFocus(page.getByRole("heading", { name: "Deleted item" }));
  await activate(page, page.locator("#restore-item"));
  await assertFocus(page.getByRole("heading", { name: title, exact: true }));

  await page.setViewportSize({ width: 320, height: 750 });
  await scan(page, "narrow vault");
  await assertReflow(page);
  const lock = page.getByRole("button", { name: "Lock vault" });
  assert.ok((await lock.boundingBox()).height >= 44);
  await activate(page, lock);
  await assertFocus(page.locator("#passphrase"));
  await enterText(page, page.locator("#passphrase"), randomBytes(24).toString("base64url"));
  await activate(page, page.locator("#unlock"));
  await page.waitForFunction(() => document.querySelector("#passphrase").getAttribute("aria-invalid") === "true");
  await assertFocus(page.locator("#passphrase"));
  await scan(page, "unlock error");
  assert.ok((await accessibilityTree(context, page)).some(node => node.name?.value === "Vault passphrase" &&
    node.properties?.some(property => property.name === "invalid" && property.value?.value === "true")));
}

async function verifyFill(context, loginOrigin) {
  const worker = context.serviceWorkers()[0] ?? await context.waitForEvent("serviceworker");

  const command = await worker.evaluate(async () =>
    (await chrome.commands.getAll()).find(entry => entry.name === "_execute_action"));
  assert.ok(command && !command.shortcut, "the toolbar action should offer an assignable shortcut");
  const target = await context.newPage();
  await target.goto(loginOrigin);
  const approvalOpened = context.waitForEvent("page");
  assert.equal(await worker.evaluate(url => globalThis.startCheckoutForTest(url), target.url()), true);
  const approval = await approvalOpened;
  await approval.waitForURL(url => url.origin === origin);
  await unlock(approval);
  await assertFocus(approval.locator("#checkout-context"));
  assert.ok((await approval.locator("#checkout-context").textContent()).includes(loginOrigin));
  await activate(approval, approval.getByRole("button", { name: title, exact: true }));
  await scan(approval, "extension approval");
  await activate(approval, approval.getByRole("button", { name: "Fill login" }));
  await approval.getByText("Filled the approved fields on " + loginOrigin + ".").waitFor();
  assert.equal(await target.locator("#account").inputValue(), "keyboard@example.test");
  assert.ok(await target.locator("#secret").inputValue() === password);
  await approval.close();
  await target.close();
}



function assertFields(value, fields) {
  assert.equal(Object.keys(value).length, fields.length);
  assert.ok(fields.every(field => Object.hasOwn(value, field)), "expected only " + fields.join(", "));
}

function assertSealedField(field) {
  assertFields(field, ["data", "iv"]);
  assert.ok(/^[A-Za-z0-9_-]+$/.test(field.data), "envelope data should use base64url");
  assert.equal(Buffer.from(field.iv, "base64url").length, 12);
}

async function verifyOfflineStorage(page, sensitiveValues) {
  const { snapshot, browsingStorage, cachedPaths } = await page.evaluate(async () => {
    const { readOffline } = await import("../assets/offline-cache.mjs");
    const cacheNames = await caches.keys();
    const entries = await Promise.all(cacheNames.map(async name => {
      const cache = await caches.open(name);
      return cache.keys();
    }));
    return {
      snapshot: await readOffline(),
      browsingStorage: [Object.entries(localStorage), Object.entries(sessionStorage)],
      cachedPaths: entries.flat().map(request => new URL(request.url).pathname),
    };
  });
  assertFields(snapshot, ["checkedAt", "device", "drafts", "rows", "travelGeneration", "vault"]);
  assert.equal(snapshot.travelGeneration, 0);
  assertFields(snapshot.device, ["id", "proof"]);
  assert.equal(Buffer.from(snapshot.device.proof, "base64url").length, 32);
  assert.equal(JSON.stringify(browsingStorage).includes(snapshot.device.proof), false);
  assertFields(snapshot.vault, ["id", "key"]);
  assertFields(snapshot.vault.key, ["salt", "wrapped"]);
  assertSealedField(snapshot.vault.key.wrapped);
  assert.equal(Buffer.from(snapshot.vault.key.wrapped.data, "base64url").length, 48);
  assert.equal(snapshot.rows.length, 1);
  assert.equal(snapshot.drafts.length, 1);
  for (const item of [...snapshot.rows, ...snapshot.drafts]) {
    assertFields(item.envelope, ["secret", "summary"]);
    assertSealedField(item.envelope.summary);
    assertSealedField(item.envelope.secret);
  }
  assert.ok(cachedPaths.includes("/offline/"));
  assert.ok(cachedPaths.every(path => path === "/offline/" || path.startsWith("/assets/")));
  const persisted = JSON.stringify({ snapshot, browsingStorage });
  assert.ok(sensitiveValues.every(value => value.length > 0 && !persisted.includes(value)),
    "browser vault storage should contain no plaintext vault values or session credentials");
}

async function verifyOfflineVault(context) {
  const page = await context.newPage();
  await page.goto(origin + "/offline/");
  await page.getByRole("button", { name: "Enable offline access" }).waitFor();
  await scan(page, "offline opt-in");
  await unlock(page);
  await assertFocus(page.getByRole("heading", { name: "Saved logins" }));
  await page.waitForFunction(() => Boolean(navigator.serviceWorker.controller));
  const { csrf } = await page.evaluate(async () => (await fetch("/v1/session", { cache: "no-store" })).json());
  const session = (await context.cookies(origin)).find(cookie => cookie.name === "__Host-openpass-vault");
  assert.ok(session?.value && csrf);
  await context.setOffline(true);
  await page.reload();
  try {
    await page.clock.install();
    await unlock(page);
    await activate(page, page.getByRole("button", { name: title, exact: true }));
    await assertFocus(page.getByRole("textbox", { name: "Title" }));
    await enterText(page, page.getByRole("textbox", { name: "Title" }), offlineTitle);
    await activate(page, page.getByRole("button", { name: "Save local edit" }));
    await page.getByRole("button", { name: "Accessible offline edit · Pending sync" }).waitFor();
    await assertFocus(page.getByRole("heading", { name: "Local edits" }));
    await verifyOfflineStorage(page, [passphrase, title, password, offlineTitle, "keyboard@example.test", csrf, session.value]);
    await page.setViewportSize({ width: 320, height: 750 });
    await scan(page, "offline edit list");
    await assertReflow(page);

    await page.clock.fastForward(240_000);
    await page.evaluate(() => document.dispatchEvent(new KeyboardEvent("keydown", { key: "Tab", bubbles: true })));
    await page.clock.fastForward(61_000);
    await page.getByText("Offline vault locked after inactivity.", { exact: true }).waitFor();
    await assertFocus(page.locator("#passphrase"));
    assert.equal(await page.getByRole("button", { name: "Accessible offline edit · Pending sync" }).count(), 0);
  } finally {
    await context.setOffline(false);
    await page.close();
  }
}



async function expectOldPassphraseRefused(page) {
  await enterText(page, page.locator("#passphrase"), passphrase);
  await activate(page, page.locator("#unlock"));
  await page.locator('#passphrase[aria-invalid="true"]').waitFor();
}

async function createOfflineDraft(context) {
  const page = await context.newPage();
  await page.goto(origin + "/offline/");
  await page.getByRole("button", { name: "Enable offline access" }).waitFor();
  await unlock(page);
  await page.waitForFunction(() => Boolean(navigator.serviceWorker.controller));
  await context.setOffline(true);
  await page.reload();
  await unlock(page);
  await activate(page, page.getByRole("button", { name: title, exact: true }));
  await enterText(page, page.getByRole("textbox", { name: "Title" }), "Second profile draft");
  await activate(page, page.getByRole("button", { name: "Save local edit" }));
  await page.getByRole("button", { name: "Second profile draft · Pending sync" }).waitFor();
  return page;
}

async function changeVaultPassphrase(page, next) {
  await page.goto(origin);
  await unlock(page);
  await activate(page, page.getByText("Change vault passphrase", { exact: true }));
  await enterText(page, page.locator("#rotation-current"), passphrase);
  await enterText(page, page.locator("#rotation-next"), next);
  await enterText(page, page.locator("#rotation-confirmation"), next);
  await scan(page, "passphrase change");
  await activate(page, page.getByRole("button", { name: "Save vault passphrase" }));
  await page.getByText("Vault passphrase changed. Unlock with your new passphrase.", { exact: true }).waitFor();
  await expectOldPassphraseRefused(page);
  await unlock(page, false, next);
  await page.getByRole("button", { name: title, exact: true }).waitFor();
}

async function verifyRotation(page) {
  const browser = await chromium.launch({
    channel: "chromium", headless: true, args: ["--ignore-certificate-errors"],
  });
  try {
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    context.setDefaultTimeout(8000);
    const online = await context.newPage();
    await online.goto(origin);
    await activate(online, online.getByRole("link", { name: "Sign in", exact: true }));
    await unlock(online);
    const offline = await createOfflineDraft(context);

    const next = randomBytes(24).toString("base64url");
    await changeVaultPassphrase(page, next);
    await context.setOffline(false);
    await offline.locator("#offline-unlock").waitFor();
    await expectOldPassphraseRefused(offline);
    await unlock(offline, false, next);
    await offline.getByRole("button", { name: "Second profile draft · Pending sync" }).waitFor();
    await activate(offline, offline.getByRole("button", { name: "Sync with online vault" }));
    await offline.getByText("Synced with the online vault.", { exact: true }).waitFor();

    await page.reload();
    await unlock(page, false, next);
    await page.getByRole("button", { name: "Second profile draft", exact: true }).waitFor();
    return next;
  } finally {
    await browser.close();
  }
}


async function readCachedVault(page) {
  return page.evaluate(async () => {
    const { readOffline } = await import("../assets/offline-cache.mjs");
    return readOffline();
  });
}

async function verifyTrustedBrowsers(ownerContext, value) {
  const browser = await chromium.launch({ channel: "chromium", headless: true, args: ["--ignore-certificate-errors"] });
  const manager = await ownerContext.newPage();
  try {
    const isolated = await browser.newContext({ ignoreHTTPSErrors: true });
    isolated.setDefaultTimeout(8000);
    const device = await isolated.newPage();
    await device.goto(origin);
    await activate(device, device.getByRole("link", { name: "Sign in", exact: true }));
    await unlock(device, false, value);
    await device.goto(origin + "/offline/");
    await device.getByRole("button", { name: "Enable offline access" }).waitFor();
    await expectOldPassphraseRefused(device);
    assert.equal(await readCachedVault(device), undefined);
    await unlock(device, false, value);
    await device.waitForFunction(() => Boolean(navigator.serviceWorker.controller));
    const { device: enrolled } = await readCachedVault(device);

    await isolated.setOffline(true);
    await device.reload();
    await unlock(device, false, value);
    await activate(device, device.getByRole("button", { name: "Second profile draft", exact: true }));
    await enterText(device, device.getByRole("textbox", { name: "Title" }), "Draft before removal");
    await activate(device, device.getByRole("button", { name: "Save local edit" }));
    await device.getByRole("button", { name: "Draft before removal · Pending sync" }).waitFor();

    await manager.goto(origin + "/offline/");
    const remove = manager.getByRole("button", { name: "Remove browser " + enrolled.id.slice(-8), exact: true });
    await remove.waitFor();
    await scan(manager, "trusted browser list");
    manager.once("dialog", dialog => { void dialog.accept(); });
    await activate(manager, remove);
    await remove.waitFor({ state: "hidden" });
    await manager.getByRole("button", { name: /^Remove this browser / }).waitFor();
    assert.equal((await readCachedVault(device)).device.id, enrolled.id);
    await device.getByRole("button", { name: "Draft before removal · Pending sync" }).waitFor();

    await isolated.setOffline(false);
    await device.getByRole("button", { name: "Enroll this browser again" }).waitFor();
    assert.equal(await device.locator("#unlocked").isVisible(), false);
    const suspended = await readCachedVault(device);
    assert.equal(suspended.checkedAt, null);
    assert.equal(suspended.drafts.length, 1);

    await isolated.setOffline(true);
    await device.reload();
    await device.getByText("Connect and sign in to enable or renew offline access.", { exact: true }).waitFor();
    assert.equal(await device.locator("#offline-unlock").isVisible(), false);

    await isolated.setOffline(false);
    await device.getByRole("button", { name: "Enroll this browser again" }).waitFor();
    await unlock(device, false, value);
    assert.notEqual((await readCachedVault(device)).device.id, enrolled.id);
    await device.getByRole("button", { name: "Draft before removal · Pending sync" }).waitFor();
  } finally {
    await manager.close();
    await browser.close();
  }
}

async function verifyIdleLockAndSignOut(context, page, value) {
  const peer = await context.newPage();
  try {
    await peer.clock.install();
    await peer.goto(origin);
    await unlock(peer, false, value);
    await activate(peer, peer.getByRole("button", { name: "Second profile draft", exact: true }));
    await activate(peer, peer.getByRole("button", { name: "Show password", exact: true }));
    await peer.locator("#protected-fields").waitFor();
    await peer.clock.fastForward(240_000);
    await peer.keyboard.press("Tab");
    await peer.clock.fastForward(240_000);
    assert.equal(await peer.locator("#unlocked").isVisible(), true);
    await peer.clock.fastForward(61_000);
    await peer.getByText("Vault locked after inactivity.", { exact: true }).waitFor();
    await assertFocus(peer.locator("#passphrase"));
    assert.equal(await peer.locator("#protected-fields dd").count(), 0);

    await unlock(peer, false, value);
    await activate(page, page.getByRole("button", { name: "Sign out", exact: true }));
    await page.getByText("Signed out of openPass.", { exact: true }).waitFor();
    await peer.getByRole("link", { name: "Sign in", exact: true }).waitFor();
    assert.equal(await peer.locator("#unlocked").isVisible(), false);
    assert.equal(await peer.evaluate(async () => (await fetch("/v1/session", { cache: "no-store" })).status), 401);
  } finally {
    await peer.close();
  }
}

async function activateEmergencyKit(page, passphrase) {
  await activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
  await unlock(page, false, passphrase);
  return saveEmergencyKit(page, passphrase);
}

async function saveEmergencyKit(page, passphrase) {
  await activate(page, page.getByText("Emergency kit", { exact: true }));
  await enterText(page, page.locator("#kit-passphrase"), passphrase);
  await activate(page, page.getByRole("button", { name: "Prepare emergency kit" }));
  await assertFocus(page.getByRole("button", { name: "Download emergency kit" }));
  assert.equal(await page.getByRole("button", { name: "Activate saved kit" }).isEnabled(), false);
  assert.equal(await page.getByText("No emergency kit is active.", { exact: true }).isVisible(), true);
  await scan(page, "emergency kit setup");
  const file = page.waitForEvent("download");
  await activate(page, page.getByRole("button", { name: "Download emergency kit" }));
  const downloaded = await file;
  const text = await readFile(await downloaded.path(), "utf8");
  const code = /^Recovery code: (OP1-[A-Za-z0-9_-]{43})$/m.exec(text)?.[1];
  assert.ok(code, "download should contain a recovery code");
  assert.ok(!text.includes(passphrase) && !text.includes(password), "kit should contain neither vault passphrase nor item password");
  assert.ok(!await page.locator("body").innerText().then(content => content.includes(code)));
  await activate(page, page.getByRole("button", { name: "Activate saved kit" }));
  await page.getByText("An emergency kit is active.", { exact: true }).waitFor();
  return code;
}

async function submitRecovery(page, code, next) {
  await enterText(page, page.locator("#recovery-code"), code);
  await enterText(page, page.locator("#recovery-next"), next);
  await enterText(page, page.locator("#recovery-confirmation"), next);
  await activate(page, page.getByRole("button", { name: "Recover vault", exact: true }));
}

async function verifyEmergencyRecovery(page, passphrase) {
  const code = await activateEmergencyKit(page, passphrase);
  const next = randomBytes(24).toString("base64url");
  const browser = await chromium.launch({ channel: "chromium", headless: true, args: ["--ignore-certificate-errors"] });
  try {
    const replacement = await browser.newContext({ ignoreHTTPSErrors: true });
    replacement.setDefaultTimeout(8000);
    const fresh = await replacement.newPage();
    let recoveryRequests = 0;
    fresh.on("request", request => {
      if (new URL(request.url()).pathname === "/v1/vault/recover") recoveryRequests++;
    });
    await fresh.goto(origin);
    await activate(fresh, fresh.getByRole("link", { name: "Sign in", exact: true }));
    await activate(fresh, fresh.getByText("Forgot your vault passphrase?", { exact: true }));
    await scan(fresh, "emergency recovery");
    await submitRecovery(fresh, "OP1-" + randomBytes(32).toString("base64url"), next);
    await fresh.locator('#recovery-code[aria-invalid="true"]').waitFor();
    await assertFocus(fresh.locator("#recovery-code"));
    assert.equal(recoveryRequests, 0);
    assert.equal(await fresh.locator("#recovery-code").inputValue(), "");
    await submitRecovery(fresh, code, next);
    await fresh.getByText("Vault recovered. Unlock with your new passphrase.", { exact: true }).waitFor();
    await assertFocus(fresh.locator("#passphrase"));
    assert.equal(recoveryRequests, 1);
    assert.equal(await page.evaluate(async () => (await fetch("/v1/session", { cache: "no-store" })).status), 401);
    await enterText(fresh, fresh.locator("#passphrase"), passphrase);
    await activate(fresh, fresh.locator("#unlock"));
    await fresh.locator('#passphrase[aria-invalid="true"]').waitFor();
    await unlock(fresh, false, next);
    await fresh.getByRole("button", { name: "Second profile draft", exact: true }).waitFor();
    await activate(fresh, fresh.getByText("Emergency kit", { exact: true }));
    await fresh.getByText("No emergency kit is active.", { exact: true }).waitFor();
  } finally {
    await browser.close();
  }
}

async function verifyScopedRecovery(issuer, now) {
  const browser = await chromium.launch({ channel: "chromium", headless: true, args: ["--ignore-certificate-errors"] });
  const original = randomBytes(24).toString("base64url");
  const next = randomBytes(24).toString("base64url");
  const item = "Household vault item";
  async function signIn(subject) {
    issuer.setClaims({ sub: subject, acr: providerAcr, auth_time: now, exp: now + 1200 });
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    context.setDefaultTimeout(8000);
    const page = await context.newPage();
    await page.goto(origin);
    await activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
    await page.locator("#unlock").waitFor();
    return page;
  }
  try {
    const member = await signIn("household-member");
    await unlock(member, true, original);
    await activate(member, member.getByRole("button", { name: "New item" }));
    await enterText(member, member.locator("#title"), item);
    await enterText(member, member.locator("#item-field-password"), password);
    await activate(member, member.getByRole("button", { name: "Save item" }));
    await member.getByRole("heading", { name: item, exact: true }).waitFor();
    const code = await saveEmergencyKit(member, original);

    const replacement = await signIn("household-member");
    await activate(replacement, replacement.getByText("Forgot your vault passphrase?", { exact: true }));
    assert.equal(await replacement.locator("#recovery-form").isVisible(), false);
    await activate(replacement, replacement.getByRole("button", { name: "Request recovery approval" }));
    await replacement.getByText("Waiting for recovery approval.", { exact: true }).waitFor();
    await scan(replacement, "pending household recovery");
    assert.equal(await replacement.locator("#recovery-form").isVisible(), false);

    const organizer = await signIn("household-organizer");
    await activate(organizer, organizer.getByText("Recovery approvals", { exact: true }));
    await scan(organizer, "household recovery approvals");
    await activate(organizer, organizer.getByRole("button", { name: "Approve recovery for household-member" }));
    await organizer.getByText("Recovery approved.", { exact: true }).waitFor();
    await organizer.getByText("No pending requests in your recovery group.").waitFor();

    await activate(replacement, replacement.getByRole("button", { name: "Check recovery status" }));
    await replacement.getByText("Recovery approved. Use your emergency kit below.", { exact: true }).waitFor();
    await submitRecovery(replacement, code, next);
    await replacement.getByText("Vault recovered. Unlock with your new passphrase.", { exact: true }).waitFor();
    await unlock(replacement, false, next);
    await replacement.getByRole("button", { name: item, exact: true }).waitFor();
    assert.equal(await member.evaluate(async () => (await fetch("/v1/session", { cache: "no-store" })).status), 401);
  } finally {
    await browser.close();
  }
}

async function verifyTravel(issuer, now) {
  const browser = await chromium.launch({ channel: "chromium", headless: true, args: ["--ignore-certificate-errors"] });
  const passwordForVault = randomBytes(24).toString("base64url");
  const title = "Travel fixture login";
  async function signIn(subject) {
    issuer.setClaims({ sub: subject, acr: providerAcr, auth_time: now, exp: now + 1200 });
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    context.setDefaultTimeout(8000);
    const page = await context.newPage();
    await page.goto(origin);
    await activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
    await page.getByText("Travel settings", { exact: true }).waitFor();
    return page;
  }
  async function confirmAction(page, name) {
    page.once("dialog", dialog => { void dialog.accept(); });
    await activate(page, page.getByRole("button", { name, exact: true }));
  }
  try {
    const device = await signIn("travel-member");
    await unlock(device, true, passwordForVault);
    await activate(device, device.getByRole("button", { name: "New item" }));
    await enterText(device, device.locator("#title"), title);
    await enterText(device, device.locator("#item-field-password"), password);
    await activate(device, device.getByRole("button", { name: "Save item" }));
    await device.getByRole("heading", { name: title, exact: true }).waitFor();
    await activate(device, device.getByRole("button", { name: "Show password", exact: true }));
    await device.locator("#protected-fields").waitFor();

    const offline = await device.context().newPage();
    await offline.goto(origin + "/offline/");
    await unlock(offline, false, passwordForVault);
    await offline.waitForFunction(() => Boolean(navigator.serviceWorker.controller));
    const saved = await readCachedVault(offline);
    assert.ok(saved?.vault?.key?.wrapped && saved.rows.length === 1);
    await device.context().setOffline(true);
    await offline.reload();
    await unlock(offline, false, passwordForVault);
    await activate(offline, offline.getByRole("button", { name: title, exact: true }));
    await enterText(offline, offline.getByRole("textbox", { name: "Title" }), "Unsynced travel draft");
    await activate(offline, offline.getByRole("button", { name: "Save local edit" }));
    await offline.getByRole("button", { name: "Unsynced travel draft · Pending sync" }).waitFor();

    const controller = await signIn("travel-member");
    await unlock(controller, false, passwordForVault);
    await activate(controller, controller.getByRole("button", { name: title, exact: true }));
    await activate(controller, controller.getByRole("button", { name: "Show password", exact: true }));
    await controller.locator("#protected-fields").waitFor();
    const controllerOffline = await controller.context().newPage();
    await controllerOffline.goto(origin + "/offline/");
    await unlock(controllerOffline, false, passwordForVault);
    assert.ok(await readCachedVault(controllerOffline));

    const statusRoute = "**/v1/travel";
    await controller.route(statusRoute, route => route.abort("internetdisconnected"));
    await activate(controller, controller.getByText("Travel settings", { exact: true }));
    await confirmAction(controller, "Turn on personal travel");
    await controller.getByRole("heading", { name: "Vault unavailable during travel" }).waitFor();
    await controller.waitForFunction(async () => {
      const { readOffline } = await import("/assets/offline-cache.mjs");
      return await readOffline() === undefined;
    });
    assert.equal(await controller.locator("#protected-fields dd").count(), 0);
    await controller.unroute(statusRoute);
    await scan(controller, "personal travel restriction");
    assert.equal((await readCachedVault(offline)).drafts.length, 1);

    await device.context().setOffline(false);
    await device.getByRole("heading", { name: "Vault unavailable during travel" }).waitFor();
    await offline.getByText("This vault is unavailable during travel.", { exact: true }).waitFor();
    await offline.waitForFunction(async () => {
      const { readOffline } = await import("../assets/offline-cache.mjs");
      return await readOffline() === undefined;
    });
    assert.equal(await device.locator("#protected-fields dd").count(), 0);
    assert.equal(await offline.getByRole("button", { name: "Unsynced travel draft · Pending sync" }).count(), 0);

    const admin = await signIn("travel-administrator");
    await activate(admin, admin.getByText("Travel settings", { exact: true }));
    await activate(admin, admin.getByText("Managed travel", { exact: true }));
    await confirmAction(admin, "Turn on managed travel for travel-member");
    await admin.getByRole("button", { name: "Turn off managed travel for travel-member", exact: true }).waitFor();
    await activate(controller, controller.getByRole("button", { name: "Turn off personal travel", exact: true }));
    await controller.getByText("Your organization has turned on managed travel for this account.").waitFor();
    assert.equal(await controller.locator("#unlock").isVisible(), false);

    await activate(admin, admin.getByRole("button", { name: "Turn off managed travel for travel-member", exact: true }));
    await admin.getByRole("button", { name: "Turn on managed travel for travel-member", exact: true }).waitFor();
    await controller.reload();
    await unlock(controller, false, passwordForVault);
    await controller.getByRole("button", { name: title, exact: true }).waitFor();
    await offline.reload();
    await offline.getByRole("button", { name: "Enable offline access", exact: true }).waitFor();
    await unlock(offline, false, passwordForVault);
    const restored = await readCachedVault(offline);
    assert.notEqual(restored.device.id, saved.device.id);
    assert.equal(restored.travelGeneration, 2);
    assert.equal(restored.drafts.length, 0);
    await device.close();

    const peer = await offline.context().newPage();
    await peer.goto(origin + "/offline/");
    await unlock(peer, false, passwordForVault);
    await activate(peer, peer.getByRole("button", { name: title, exact: true }));
    await activate(peer, peer.getByRole("button", { name: "Show password", exact: true }));
    assert.equal(await peer.locator("#password").inputValue(), password);
    await peer.route(statusRoute, route => route.abort("internetdisconnected"));

    await confirmAction(admin, "Turn on managed travel for travel-member");
    await admin.getByRole("button", { name: "Turn off managed travel for travel-member", exact: true }).waitFor();
    await activate(admin, admin.getByRole("button", { name: "Turn off managed travel for travel-member", exact: true }));
    await admin.getByRole("button", { name: "Turn on managed travel for travel-member", exact: true }).waitFor();
    const vaultRoute = "**/v1/vault";
    await offline.route(vaultRoute, route => route.abort("internetdisconnected"));
    await activate(offline, offline.locator("#sync"));
    await offline.getByText(/The previous offline copy was removed/).waitFor();
    await peer.locator("#locked").waitFor();
    assert.equal(await peer.locator("#password").inputValue(), "");
    assert.equal(await readCachedVault(offline), undefined);
    await peer.close();
    await offline.unroute(vaultRoute);
    await offline.reload();
    await offline.getByRole("button", { name: "Enable offline access", exact: true }).waitFor();
    await unlock(offline, false, passwordForVault);

    await activate(offline, offline.getByRole("button", { name: title, exact: true }));
    await activate(offline, offline.getByRole("button", { name: "Show password", exact: true }));
    assert.equal(await offline.locator("#password").inputValue(), password);
    await offline.route(statusRoute, route => route.abort("internetdisconnected"));
    await confirmAction(admin, "Turn on managed travel for travel-member");
    await admin.getByRole("button", { name: "Turn off managed travel for travel-member", exact: true }).waitFor();
    await activate(admin, admin.getByRole("button", { name: "Turn off managed travel for travel-member", exact: true }));
    await admin.getByRole("button", { name: "Turn on managed travel for travel-member", exact: true }).waitFor();
    const onlinePeer = await offline.context().newPage();
    await onlinePeer.goto(origin);
    await onlinePeer.getByText("Travel settings", { exact: true }).waitFor();
    await offline.locator("#locked").waitFor();
    assert.equal(await offline.locator("#password").inputValue(), "");
    assert.equal(await readCachedVault(offline), undefined);
    await onlinePeer.close();
    await offline.unroute(statusRoute);
    await offline.reload();
    await offline.getByRole("button", { name: "Enable offline access", exact: true }).waitFor();
    await unlock(offline, false, passwordForVault);

    const previous = await offline.evaluate(async () => (await fetch("/v1/travel", { cache: "no-store" })).json());
    let policyReads = 0;
    await offline.route("**/v1/travel", route => {
      policyReads++;
      return policyReads === 1 ? route.fulfill({ json: previous }) : route.abort("internetdisconnected");
    });
    await offline.route("**/v1/vault", async route => {
      const response = await route.fetch();
      const headers = { ...response.headers() };
      delete headers["x-openpass-travel-vault"];
      delete headers["x-openpass-travel-generation"];
      await route.fulfill({ response, headers });
    });
    await activate(controller, controller.getByText("Travel settings", { exact: true }));
    await confirmAction(controller, "Turn on personal travel");
    await controller.getByRole("heading", { name: "Vault unavailable during travel" }).waitFor();
    const failedStatus = offline.waitForEvent("requestfailed", request => new URL(request.url()).pathname === "/v1/travel");
    await offline.reload();
    await failedStatus;
    await offline.waitForFunction(async () => {
      const { readOffline } = await import("../assets/offline-cache.mjs");
      return (await readOffline())?.checkedAt === null;
    });
    assert.ok(policyReads >= 2);
    await offline.unrouteAll();
    await offline.context().setOffline(true);
    await offline.reload();
    await offline.getByText("Connect and sign in to enable or renew offline access.", { exact: true }).waitFor();
    assert.equal(await offline.locator("#offline-unlock").isVisible(), false);
  } finally {
    await browser.close();
  }
}

async function verifyCredentialHealth(issuer, now) {
  const browser = await chromium.launch({ channel: "chromium", headless: true, args: ["--ignore-certificate-errors"] });
  const fixturePassword = "password123!";
  const firstTitle = "Health fixture expired";
  const secondTitle = "Health fixture expiring";
  const cleanTitle = "Health fixture unrelated site";
  const archivedTitle = "Health fixture archived";
  const catalog = {
    version: 1, asOf: "2025-12-31",
    sites: [{ host: "health.example.test", breachedOn: "2025-01-30", mfa: true, passkeys: true }],
  };
  try {
    issuer.setClaims({ sub: "health-owner", acr: providerAcr, auth_time: now, exp: now + 1200 });
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    context.setDefaultTimeout(8000);
    const page = await context.newPage();
    await page.goto(origin);
    assert.equal(await page.getByText("Credential health", { exact: true }).isVisible(), false);
    await activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
    await unlock(page, true);
    const nearDate = await page.evaluate(() => {
      const date = new Date();
      date.setDate(date.getDate() + 10);
      return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 10);
    });
    async function createLogin(title, website, password, expiresOn = "") {
      await activate(page, page.getByRole("button", { name: "New item" }));
      await enterText(page, page.locator("#title"), title);
      await enterText(page, page.getByLabel("Website", { exact: true }), website);
      if (expiresOn) await page.getByLabel("Password expires on (optional)").fill(expiresOn);
      await enterText(page, page.locator("#item-field-password"), password);
      await activate(page, page.getByRole("button", { name: "Save item" }));
      await page.getByRole("heading", { name: title, exact: true }).waitFor();
    }
    await createLogin(firstTitle, "https://health.example.test/profile", fixturePassword, "2025-01-01");
    await createLogin(secondTitle, "https://other.example.test", fixturePassword, nearDate);
    await createLogin(cleanTitle, "https://health.example.test.other.example.test", password);
    await createLogin(archivedTitle, "https://health.example.test", fixturePassword);
    await activate(page, page.getByRole("button", { name: "Archive item" }));
    await page.getByText("Item archived.", { exact: true }).waitFor();

    await activate(page, page.getByText("Credential health", { exact: true }));
    const scanButton = page.getByRole("button", { name: "Scan logins" });
    const report = page.getByRole("list", { name: "Credential findings" });
    await activate(page, scanButton);
    await page.locator("#health-summary").getByText("Logins with findings: 2.").waitFor();
    assert.equal(await report.getByText(/Site breach reported/).count(), 0);
    await page.getByText("Site checks require a catalog.").waitFor();

    const catalogInput = page.getByLabel("Site catalog (optional)");
    await catalogInput.setInputFiles({ name: "invalid.json", mimeType: "application/json",
      buffer: Buffer.from(JSON.stringify({ ...catalog, sites: [...catalog.sites, ...catalog.sites] })) });
    await activate(page, scanButton);
    await page.getByText("Choose a valid version 1 site catalog up to 1 MiB.").waitFor();
    assert.equal(await report.getByRole("button").count(), 0);

    await catalogInput.setInputFiles({ name: "sites.json", mimeType: "application/json",
      buffer: Buffer.from(JSON.stringify(catalog)) });
    const requests = [];
    const observe = request => requests.push({ url: request.url(), method: request.method(), body: request.postData() });
    page.on("request", observe);
    await activate(page, scanButton);
    await page.locator("#health-summary").getByText("Logins with findings: 2.").waitFor();
    page.off("request", observe);
    assert.equal(requests.some(({ url }) => /\/v1\/vault\/[\w-]+\/items$/.test(url)), true);
    assert.ok(requests.every(({ url, method, body }) => new URL(url).origin === origin &&
      !new URL(url).search && method === "GET" && body === null &&
      (/\/v1\/vault\/[\w-]+\/items$/.test(url) || new URL(url).pathname === "/v1/travel")));

    const first = report.locator(":scope > li").filter({ has: page.getByRole("button", { name: firstTitle, exact: true }) });
    const second = report.locator(":scope > li").filter({ has: page.getByRole("button", { name: secondTitle, exact: true }) });
    for (const text of [/Weak password/, /Reused password/, /expiry date has passed/, /Site breach reported/,
      /MFA support/, /passkey support/]) await first.getByText(text).waitFor();
    for (const text of [/Weak password/, /Reused password/, /expires within 30 days/]) await second.getByText(text).waitFor();
    assert.equal(await report.getByRole("button", { name: cleanTitle, exact: true }).count(), 0);
    assert.equal(await report.getByRole("button", { name: archivedTitle, exact: true }).count(), 0);
    assert.ok(!(await report.innerText()).includes(fixturePassword));
    await scan(page, "credential health report");

    await activate(page, report.getByRole("button", { name: firstTitle, exact: true }));
    await page.getByRole("heading", { name: firstTitle, exact: true }).waitFor();
    assert.equal(await page.locator("#protected-fields").isVisible(), false);
    await activate(page, page.getByRole("button", { name: "Edit", exact: true }));
    assert.equal(await page.getByLabel("Password expires on (optional)").inputValue(), "2025-01-01");
    await enterText(page, page.locator("#item-field-password"), randomBytes(24).toString("base64url"));
    await activate(page, page.getByRole("button", { name: "Save item" }));
    await page.getByRole("heading", { name: firstTitle, exact: true }).waitFor();
    assert.equal(await report.getByRole("button").count(), 0);
    await activate(page, scanButton);
    await first.getByText(/expiry date has passed/).waitFor();
    assert.equal(await report.getByText(/Reused password/).count(), 0);

    const itemList = "**/v1/vault/*/items";
    let resume;
    const pending = new Promise(resolve => { resume = resolve; });
    await page.route(itemList, async route => {
      await pending;
      await route.continue();
    });
    const scanRequest = page.waitForRequest(request => /\/v1\/vault\/[\w-]+\/items$/.test(request.url()));
    await activate(page, scanButton);
    await scanRequest;
    try {
      await page.getByRole("button", { name: "Lock vault", exact: true }).click();
      assert.equal(await page.locator("#locked").isVisible(), true);
      assert.equal(await report.getByRole("button", { includeHidden: true }).count(), 0);
      assert.equal(await catalogInput.inputValue(), "");
    } finally {
      resume();
    }
    await page.unrouteAll({ behavior: "wait" });
    assert.equal(await page.locator("#health-summary").textContent(), "");
  } finally {
    await browser.close();
  }
}

test("Chromium standalone vault supports accessible sign-in, lock, and item workflows", { timeout: 120_000 }, async () => {
  const tempRoot = resolve(tmpdir());
  const directory = await mkdtemp(join(tempRoot, "openpass-v11-browser-"));
  assert.equal(dirname(resolve(directory)), tempRoot);
  let issuer;
  let vault;
  let site;
  let context;
  try {
    const tls = await createOidcTls();
    const identities = await createIdentityFixture();

    issuer = await startOidcIssuer(tls, origin + "/auth/callback", identities);
    const now = Math.floor(Date.now() / 1000);
    issuer.setClaims({ acr: providerAcr, auth_time: now, exp: now + 1200 });
    vault = createVaultServer({
      dbPath: join(directory, "vault.sqlite"), tls, origin, oidc: { ...issuer, requiredAcrValues: [providerAcr] }, jwks: identities.operatorJwks,
      oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
      accounts: [{ subject: identities.ids.operatorSubject, tenant: "synthetic-accessibility" },
        { subject: "household-member", tenant: "synthetic-household",
          recoveryScope: { kind: "household", id: "home", role: "member" } },
        { subject: "household-organizer", tenant: "synthetic-household",
          recoveryScope: { kind: "household", id: "home", role: "approver" } },
        { subject: "health-owner", tenant: "synthetic-health" },
        { subject: "travel-member", tenant: "synthetic-travel",
          managedTravel: { organization: "team", role: "member" } },
        { subject: "travel-administrator", tenant: "synthetic-travel",
          managedTravel: { organization: "team", role: "administrator" } }],
    });
    vault.listen(8443, "127.0.0.1");
    await once(vault, "listening");
    site = await startLoginSite(tls);
    const loginOrigin = "https://127.0.0.2:" + site.address().port;
    const extension = await isolatedExtension(directory);
    context = await chromium.launchPersistentContext(join(directory, "profile"), {
      channel: "chromium", headless: true, ignoreHTTPSErrors: true,
      args: ["--ignore-certificate-errors", "--disable-extensions-except=" + extension, "--load-extension=" + extension],
    });
    context.setDefaultTimeout(8000);
    const page = context.pages()[0] ?? await context.newPage();
    await verifyOnlineVault(context, page, loginOrigin);
    await verifyFill(context, loginOrigin);
    await verifyOfflineVault(context);
    const next = await verifyRotation(page);
    await verifyTrustedBrowsers(context, next);
    await verifyIdleLockAndSignOut(context, page, next);
    await verifyEmergencyRecovery(page, next);
    await verifyScopedRecovery(issuer, now);
    await verifyTravel(issuer, now);
    await verifyCredentialHealth(issuer, now);
  } finally {
    await context?.close();
    if (site?.listening) await closeHttpsServer(site);
    if (vault?.listening) await closeHttpsServer(vault);
    await issuer?.close();
    await rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});
