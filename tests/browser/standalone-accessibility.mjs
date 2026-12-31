
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { getCACertificates, setDefaultCACertificates } from "node:tls";
import { backup, DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { chromium, devices, firefox } from "playwright";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createKey, openIncidentRecord, openItemSecret, openItemSummary, sealIncidentRecord, unlockKey } from "../../src/human-vault/web/crypto.mjs";
import { changeIncidentInbox, reconcileValidatedIncident } from "../../src/human-vault/web/incident-response.mjs";
import { accessibilityTree, activate, assertFocus, enterText, scan, tabTo } from "../fixtures/browser-accessibility.mjs";
import { desktopSession, exerciseClientRecovery } from "../fixtures/desktop-app.mjs";
import { createDesktopVaultFixture, desktopFixturePin, testVaultRecovery, testWithWalletUnavailable } from "../fixtures/desktop-vault.mjs";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";
import { providerCredential, providerPasskeyAcr, providerPasskeyInteraction } from "../fixtures/provider-passkey.ts";
import { unreachableWallet } from "../fixtures/unreachable-wallet.mjs";
import { setBackground, useInstalledAndroidDisplayMode } from "../fixtures/mobile-display.mjs";
import { openFixtureKey } from "../fixtures/vault-key.ts";

const origin = "https://127.0.0.1:8443";
const passphrase = randomBytes(24).toString("base64url");
const title = "Keyboard fixture login";
const offlineTitle = "Accessible offline edit";
const password = randomBytes(24).toString("base64url");
const providerAcr = "urn:openpass:test:passkey";
const braveExecutable = process.env.OPENPASS_TEST_BRAVE_PATH;
const browserSource = braveExecutable ? { executablePath: braveExecutable } : { channel: "chromium" };

const chromiumClient = braveExecutable ? "Brave" : "Chromium";
const browserNames = new Map([["chromium", chromiumClient], ["msedge", "Edge"], ["firefox", "Firefox"]]);
const walletBrowser = process.env.OPENPASS_TEST_WALLET_BROWSER ?? "chromium";
const offlineBrowser = process.env.OPENPASS_TEST_OFFLINE_BROWSER ?? "chromium";
assert.ok(browserNames.has(walletBrowser), "Unsupported wallet browser");
assert.ok(browserNames.has(offlineBrowser), "Unsupported offline browser");
const walletClient = browserNames.get(walletBrowser);

async function launchTestBrowser(t, engine) {
  const browser = engine === "firefox"
    ? await firefox.launch({ headless: true })
    : await chromium.launch({
      ...(engine === "msedge" ? { channel: "msedge" } : browserSource),
      headless: true, args: ["--ignore-certificate-errors"],
    });
  t.diagnostic(browserNames.get(engine) + " " + browser.version());
  return browser;
}

async function restoreLoopbackOnlineState(page) {
  return page.evaluate(async () => {
    if (navigator.onLine) return false;
    // An isolated browser can keep reporting offline after loopback traffic resumes.
    const response = await fetch("/v1/session", { cache: "no-store", signal: AbortSignal.timeout(4000) });
    if (!response.ok && response.status !== 401 && response.status !== 403) {
      throw new Error("The loopback vault did not respond to the reconnect fixture.");
    }
    Object.defineProperty(navigator, "onLine", { configurable: true, value: true });
    window.dispatchEvent(new Event("online"));
    return true;
  });
}

async function unlock(page, create = false, value = passphrase) {
  if (create) await activate(page, page.getByRole("button", { name: "Create personal vault", exact: true }));
  await enterText(page, page.locator("#passphrase"), value);
  if (create) await enterText(page, page.locator("#confirmation"), value);
  await activate(page, page.locator("#unlock"));
  await page.locator("#unlocked").waitFor();
}

async function assertReflow(page) {
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth),
    "the document should reflow within its 320 CSS pixel viewport");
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
  const popupWorker = join(extension, "vault-popup-worker.mjs");
  const workerSource = await readFile(popupWorker, "utf8");
  // Playwright renders the real action document as a tab. Keep the fixture's source tab explicit.
  await writeFile(popupWorker, workerSource.replace("async function activeTab(windowId) {",
    "async function activeTab(windowId) { if (globalThis.popupTestSite) return chrome.tabs.get(globalThis.popupTestSite);")
    .replace("await extensionApi.action.openPopup({ windowId: sender.tab.windowId });",
      "globalThis.popupOpenRequests = (globalThis.popupOpenRequests ?? 0) + 1;"));
  await writeFile(join(extension, "worker.mjs"), `
globalThis.startCheckoutForTest = async url => {
  const tabs = await chrome.tabs.query({ url });
  return beginCheckout(tabs[0]);
};
`, { flag: "a" });
  return extension;
}

async function verifyOnlineVault(page, loginOrigin) {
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
  await page.locator("#locked").waitFor();
  await scan(page, "initial unlock");
  await unlock(page, true);
  await assertFocus(page.getByRole("searchbox", { name: "Search items" }));

  await activate(page, page.getByRole("button", { name: "New item" }));
  await enterText(page, page.locator("#title"), title);
  await enterText(page, page.getByRole("textbox", { name: "Username", exact: true }), "keyboard@example.test");
  await enterText(page, page.getByRole("textbox", { name: "Website", exact: true }), loginOrigin);
  await enterText(page, page.locator("#item-field-password"), password);
  await scan(page, "item editor");
  const heading = page.getByRole("heading", { name: title, exact: true });
  const saveItem = page.getByRole("button", { name: "Save item" });
  const revisedPassword = randomBytes(24).toString("base64url");
  async function writeVersion(control, previousVersion) {
    // A lock can hide the editor during keyboard navigation. Arm the listener only at submission.
    await tabTo(page, control);
    const [reply] = await Promise.all([
      page.waitForResponse(candidate => {
        const request = candidate.request();
        return request.method() === "PUT" && /^\/v1\/vault\/[^/]+\/items\/[^/]+$/.test(new URL(candidate.url()).pathname);
      }),
      page.keyboard.press("Enter"),
    ]);
    assert.ok(reply.ok(), "the vault must accept the version write");
    const payload = reply.request().postDataJSON();
    assert.equal(payload.expectedVersion, previousVersion);
    const requestBody = JSON.stringify(payload);
    assert.ok(!requestBody.includes(password) && !requestBody.includes(revisedPassword),
      "the vault must receive encrypted values");
    return new URL(reply.url()).pathname;
  }
  const itemPath = await writeVersion(saveItem, 0);
  await assertFocus(heading);

  const search = page.getByRole("searchbox", { name: "Search items" });
  await enterText(page, search, "no such fixture");
  const count = page.locator("#empty-results");
  assert.equal(await count.textContent(), "No matching items.");
  await page.waitForFunction(() => document.querySelector("#search-announcement").textContent === "No matching items.");
  await enterText(page, search, "keyboard");
  assert.equal(await count.textContent(), "1 matching item.");
  await page.waitForFunction(() => document.querySelector("#search-announcement").textContent === "1 matching item.");
  const tree = await accessibilityTree(page);
  assert.ok(tree.some(node => node.role?.value === "status" &&
    node.properties?.some(property => property.name === "live" && property.value?.value === "polite") &&
    tree.some(child => child.parentId === node.nodeId && child.name?.value === "1 matching item.")),
    "Chromium must expose the current search count in a polite status region");
  assert.ok(tree.some(node => node.role?.value === "searchbox" && node.name?.value === "Search items"));
  await activate(page, page.getByRole("button", { name: title, exact: true }));
  await assertFocus(heading);

  const protectedFields = page.locator("#protected-fields");
  const showPassword = page.getByRole("button", { name: "Show password", exact: true });
  async function assertProtectedValue(expected) {
    assert.equal(await protectedFields.textContent(), "");
    await activate(page, showPassword);
    const hidePassword = page.getByRole("button", { name: "Hide password", exact: true });
    await hidePassword.waitFor();
    assert.ok(await protectedFields.locator("dd").last().textContent() === expected,
      "the reveal must show the expected password");
    await activate(page, hidePassword);
    assert.equal(await protectedFields.textContent(), "");
  }
  await assertProtectedValue(password);

  const edit = page.getByRole("button", { name: "Edit", exact: true });
  await activate(page, edit);
  await activate(page, page.getByRole("button", { name: "Cancel" }));
  await assertFocus(heading);
  await activate(page, edit);
  await enterText(page, page.locator("#item-field-password"), revisedPassword);
  assert.equal(await writeVersion(saveItem, 1), itemPath);
  await assertFocus(heading);
  await assertProtectedValue(revisedPassword);

  const history = page.getByRole("button", { name: "Version history" });
  await activate(page, history);
  const versions = page.getByRole("list", { name: "Versions" });
  await versions.getByText("Version 2 · current", { exact: true }).waitFor();
  await versions.getByRole("button", { name: "Restore version 1", exact: true }).waitFor();
  assert.equal(await history.getAttribute("aria-expanded"), "true");
  await activate(page, history);
  assert.equal(await history.getAttribute("aria-expanded"), "false");

  page.once("dialog", dialog => dialog.accept());
  assert.equal(await writeVersion(page.getByRole("button", { name: "Move to trash" }), 2), itemPath);
  await assertFocus(page.getByRole("heading", { name: "Deleted item" }));
  assert.equal(await showPassword.isVisible(), false);
  assert.equal(await protectedFields.textContent(), "");
  assert.equal(await writeVersion(page.locator("#restore-item"), 3), itemPath);
  await assertFocus(heading);
  await assertProtectedValue(revisedPassword);
  await activate(page, history);
  await versions.getByText("Version 4 · current", { exact: true }).waitFor();
  await versions.getByText("Version 3 · deleted", { exact: true }).waitFor();
  assert.equal(await writeVersion(versions.getByRole("button", { name: "Restore version 1", exact: true }), 4), itemPath);
  await heading.and(page.locator(":focus")).waitFor();
  await assertProtectedValue(password);
  await activate(page, history);
  await versions.getByText("Version 5 · current", { exact: true }).waitFor();
  await activate(page, history);

  await page.setViewportSize({ width: 320, height: 750 });
  await scan(page, "narrow vault");
  const accountMenu = page.getByRole("button", { name: "Account menu", exact: true });
  await activate(page, accountMenu);
  await scan(page, "personal account menu");
  await activate(page, page.getByRole("button", { name: "Vaults", exact: true }));
  await page.getByRole("dialog", { name: "Vaults" }).waitFor();
  await scan(page, "Personal organization picker");
  await page.keyboard.press("Escape");
  await assertFocus(accountMenu);
  await activate(page, accountMenu);
  await activate(page, page.getByRole("button", { name: "Account", exact: true }));
  await page.getByRole("dialog", { name: "Account" }).waitFor();
  await scan(page, "personal account details");
  await activate(page, page.getByRole("button", { name: "Close account" }));
  await assertFocus(accountMenu);
  await assertReflow(page);
  const lock = page.getByRole("button", { name: "Lock vault" });
  assert.ok((await lock.boundingBox()).height >= 44);
  await activate(page, lock);
  assert.equal(await page.locator("#search-announcement").textContent(), "");
  await assertFocus(page.locator("#passphrase"));
  await enterText(page, page.locator("#passphrase"), randomBytes(24).toString("base64url"));
  await activate(page, page.locator("#unlock"));
  await page.waitForFunction(() => document.querySelector("#passphrase").getAttribute("aria-invalid") === "true");
  await assertFocus(page.locator("#passphrase"));
  await scan(page, "unlock error");
  assert.ok((await accessibilityTree(page)).some(node => node.name?.value === "Vault passphrase" &&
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



async function verifyLoginPopup(context, vault, loginOrigin, otherOrigin) {
  const worker = context.serviceWorkers()[0];
  const extensionOrigin = new URL(worker.url());
  const popupUrl = extensionOrigin.protocol + "//" + extensionOrigin.host + "/popup.html";
  assert.equal(await worker.evaluate(() => chrome.action.getPopup({})), popupUrl);

  const site = await context.newPage();
  await site.goto(loginOrigin);
  const useSite = page => worker.evaluate(async url => {
    const [tab] = await chrome.tabs.query({ url: url.split("#")[0] });
    globalThis.popupTestSite = tab.id;
  }, page.url());
  await useSite(site);

  let popup;
  async function openPopup() {
    popup = await context.newPage();
    await popup.goto(popupUrl);
    await popup.locator("#state-label").getByText("Vault unlocked").waitFor();
    await popup.locator("#origin").getByText(loginOrigin, { exact: true }).waitFor();
  }

  const account = "popup-fixture@example.test";
  const secret = randomBytes(24).toString("base64url");
  const nextSecret = randomBytes(24).toString("base64url");
  const editPassword = async (page, value) => {
    await page.locator("#secret").fill("");
    await page.locator("#secret").pressSequentially(value);
  };
  const button = name => popup.getByRole("button", { name, exact: true });
  const confirmation = () => popup.locator("#confirmation");
  const status = value => popup.getByText(value, { exact: true }).waitFor();
  let writes = 0;
  const countItemWrite = request => {
    const url = new URL(request.url());
    if (url.origin === origin && /^\/v1\/vault\/[^/]+\/items(?:\/|$)/.test(url.pathname) &&
        !["GET", "HEAD"].includes(request.method())) writes++;
  };

  context.on("request", countItemWrite);
  try {
    await unlock(vault);
    await openPopup();
    await scan(popup, "Chromium toolbar popup");
    await activate(popup, button("Vaults"));
    const directory = vault.getByRole("dialog", { name: "Vaults", exact: true });
    await directory.getByRole("button", { name: /Personal.*Selected/ }).waitFor();
    await scan(vault, "Vault picker opened from Chromium");
    await vault.keyboard.press("Escape");
    await directory.waitFor({ state: "hidden" });
    assert.equal(await vault.innerText("#current-state"), "Unlocked");
    await popup.bringToFront();
    assert.equal(await worker.evaluate(() => chrome.action.getBadgeText({})), "ON");
    await site.locator("#account").fill(account);
    await editPassword(site, secret);
    assert.equal(await confirmation().isVisible(), false);
    assert.equal(writes, 0);

    await activate(popup, popup.getByRole("switch", { name: "Save prompts for this site", checked: false }));
    await popup.getByRole("switch", { name: "Save prompts for this site", checked: true }).waitFor();
    assert.equal(await popup.locator("#approval-state").textContent(), "On");
    await popup.close();
    await openPopup();
    await popup.getByRole("switch", { name: "Save prompts for this site", checked: true }).waitFor();
    await editPassword(site, secret);
    await button("Save login").waitFor();
    await status("Account: " + account);
    assert.ok(!(await popup.locator("body").innerText()).includes(secret));
    assert.equal(writes, 0, "Opening the save confirmation must not write an item");
    await popup.close();
    assert.equal(writes, 0, "Closing the confirmation must not write an item");
    await openPopup();
    await button("Save login").click();
    await status("Login saved.");
    assert.equal(writes, 1, "One Save confirmation must perform one write");
    await vault.getByRole("button", { name: "127.0.0.2", exact: true }).waitFor();

    await popup.close();
    await openPopup();
    await site.reload();
    await site.locator("#account").fill(account);
    await editPassword(site, nextSecret);
    await button("Update login").waitFor();
    assert.equal(writes, 1, "Opening the update confirmation must not write another revision");
    await button("Update login").click();
    await status("Login updated.");
    assert.equal(writes, 2, "One Update confirmation must write one revision");
    await vault.getByRole("button", { name: "Version history" }).click();
    await vault.getByText("Version 2 · current", { exact: true }).waitFor();
    assert.equal(await vault.getByRole("button", { name: "127.0.0.2", exact: true }).count(), 1);

    await site.reload();
    const inline = site.locator("[data-openpass-fill]");
    await inline.waitFor();
    const [field, icon] = await Promise.all([site.locator("#secret").boundingBox(), inline.boundingBox()]);
    assert.ok(icon.x >= field.x + field.width, "the fill icon should sit outside the password field");
    await site.mouse.click(icon.x + icon.width / 2, icon.y + icon.height / 2);
    await popup.getByRole("heading", { name: "Fill a saved login" }).waitFor();
    assert.equal(await worker.evaluate(() => globalThis.popupOpenRequests), 1);
    assert.deepEqual((await popup.locator("#fill-items .result-name").allTextContents()).sort(),
      ["127.0.0.2", "Keyboard fixture login"]);
    const search = popup.getByRole("searchbox");
    await search.fill("Keyboard fixture login");
    assert.deepEqual(await popup.locator("#fill-items .result-name").allTextContents(), ["Keyboard fixture login"]);
    await tabTo(popup, popup.getByRole("radio", { name: /Keyboard fixture login/ }));
    await popup.keyboard.press("Space");
    await popup.locator("#detail-title").getByText("Keyboard fixture login", { exact: true }).waitFor();
    await search.fill("no matching test login");
    await status("No matching logins.");
    assert.equal(await button("Autofill").isVisible(), false);
    await search.fill(account);
    assert.deepEqual(await popup.locator("#fill-items .result-account").allTextContents(), [account]);
    await popup.locator("label.result").filter({ hasText: account }).click();
    await popup.locator("#detail-username").getByText(account, { exact: true }).waitFor();
    await popup.locator("#fill-origin").getByText(loginOrigin, { exact: true }).waitFor();
    await button("Autofill").click();
    await status("Login filled.");
    assert.equal(await site.locator("#account").inputValue(), account);
    assert.ok(await site.locator("#secret").inputValue() === nextSecret);
    assert.equal(await confirmation().isVisible(), false, "an extension fill must not offer to recapture");
    assert.equal(writes, 2, "Autofill must not write a vault item");

    await site.evaluate(() => {
      window.detachedLoginFixture = document.querySelector("form");
      window.detachedLoginFixture.remove();
    });
    await inline.waitFor({ state: "hidden" });
    await button("Choose a saved login").waitFor({ state: "hidden" });
    await site.evaluate(() => document.querySelector("main").append(window.detachedLoginFixture));
    await inline.waitFor();
    await button("Choose a saved login").waitFor();

    await site.evaluate(() => history.pushState(null, "", "#updated-login"));
    await site.waitForURL(url => url.hash === "#updated-login");
    await useSite(site);
    await button("Choose a saved login").click();
    await popup.getByRole("heading", { name: "Fill a saved login" }).waitFor();
    await button("Close picker").click();

    await popup.close();
    const devtools = await context.newCDPSession(site);
    try {
      const { targetInfos } = await devtools.send("Target.getTargets");
      const extensionWorker = targetInfos.find(target => target.type === "service_worker" && target.url === worker.url());
      assert.ok(extensionWorker, "the browser exposes the active extension worker");
      await devtools.send("Target.closeTarget", { targetId: extensionWorker.targetId });
      await inline.waitFor({ state: "hidden" });
      await inline.waitFor();
      // Playwright keeps the worker handle across a Manifest V3 restart.
      assert.equal(await worker.evaluate(() => globalThis.popupOpenRequests), undefined);
    } finally {
      await devtools.detach();
    }
    await useSite(site);
    await openPopup();
    await popup.getByRole("heading", { name: "Fill a saved login" }).or(button("Choose a saved login")).waitFor();
    await inline.waitFor();
    await site.locator("#account").fill("lock-fixture@example.test");
    await editPassword(site, secret);
    await status("Account: lock-fixture@example.test");
    await button("Lock").click();
    await inline.waitFor({ state: "hidden" });
    await confirmation().waitFor({ state: "hidden" });
    assert.equal(writes, 2, "Locking a pending capture must not write an item");
    await unlock(vault);

    await site.reload();
    await site.locator("#account").fill("replacement-fixture@example.test");
    await editPassword(site, secret);
    await status("Account: replacement-fixture@example.test");
    await site.evaluate(() => {
      const previous = document.querySelector("#secret");
      previous.replaceWith(previous.cloneNode());
    });
    await button("Save login").click();
    await status("The form or vault changed. Return to the populated login page and start again.");
    assert.equal(writes, 2, "Replacing the form must invalidate the write");
    const stored = await worker.evaluate(async () =>
      JSON.stringify([await chrome.storage.local.get(null), await chrome.storage.session.get(null)]));
    assert.ok(!stored.includes(secret) && !stored.includes(nextSecret) && !stored.includes(account));

    const sibling = await context.newPage();
    try {
      await sibling.goto(otherOrigin);
      await useSite(sibling);
      await editPassword(sibling, secret);
      await popup.getByText(otherOrigin, { exact: true }).waitFor();
      await popup.getByRole("switch", { name: "Save prompts for this site", checked: false }).waitFor();
      assert.equal(await confirmation().isVisible(), false);
    } finally {
      await sibling.close();
      await useSite(site);
    }

    await popup.getByRole("switch", { name: "Save prompts for this site", checked: true }).click();
    await popup.getByRole("switch", { name: "Save prompts for this site", checked: false }).waitFor();
    assert.equal(await popup.locator("#approval-state").textContent(), "Off");
    await site.reload();
    await button("Open form tools in vault").waitFor();
    const approvalOpened = context.waitForEvent("page");
    await button("Open form tools in vault").click();
    const approval = await approvalOpened;
    await approval.waitForURL(url => url.origin === origin);
    await unlock(approval);
    await approval.getByRole("button", { name: "127.0.0.2", exact: true }).click();
    await approval.getByRole("button", { name: "Fill login" }).click();
    await approval.getByText("Filled the approved fields on " + loginOrigin + ".").waitFor();
    assert.equal(await site.locator("#account").inputValue(), account);
    assert.ok(await site.locator("#secret").inputValue() === nextSecret);
    // Closing the approval tab doesn't select a different vault for the extension.
    await site.bringToFront();
    await approval.close();
    await vault.bringToFront();
    await status("Vault unlocked");

    await vault.getByRole("button", { name: "127.0.0.2", exact: true }).click();
    vault.once("dialog", dialog => dialog.accept());
    await vault.getByRole("button", { name: "Move to trash" }).click();
    await vault.getByRole("heading", { name: "Deleted item" }).waitFor();
    const writesBeforeLock = writes;
    await popup.bringToFront();
    await button("Lock").click();
    await status("Vault locked");
    await vault.locator("#locked").waitFor();
    assert.equal(await vault.locator("#unlocked").isVisible(), false);
    assert.equal(writes, writesBeforeLock, "Locking the original vault must not write a login");
    assert.equal(await worker.evaluate(() => chrome.action.getBadgeText({})), "");
    assert.equal(await confirmation().isVisible(), false);
  } finally {
    context.off("request", countItemWrite);
    await popup?.close();
    await site.close();
  }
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
  await assertFocus(page.getByRole("heading", { name: "Saved items" }));
  await page.waitForFunction(() => Boolean(navigator.serviceWorker.controller));
  const { csrf } = await page.evaluate(async () => (await fetch("/v1/session", { cache: "no-store" })).json());
  const session = (await context.cookies(origin)).find(cookie => cookie.name === "__Host-openpass-vault");
  assert.ok(session?.value && csrf);
  await context.setOffline(true);
  await page.reload();
  try {
    await page.locator("#passphrase").waitFor();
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


async function reconnectOfflinePage(page) {
  await page.context().setOffline(false);
  if (offlineBrowser === "firefox") {
    // Playwright Firefox can restore networking without emitting "online".
    // Exercise the real device check rather than injecting a reconnect event.
    await page.waitForFunction(() => navigator.onLine);
    await page.clock.fastForward(30_000);
  } else {
    await restoreLoopbackOnlineState(page);
  }
}

async function expectSessionOffline(page) {
  // Drop any loopback hint only after the browser really loses access.
  assert.ok(await page.evaluate(() => fetch("/v1/session", { cache: "no-store" }).then(() => false, () => true)));
  await page.evaluate(() => Reflect.deleteProperty(navigator, "onLine"));
  await page.waitForFunction(() => !navigator.onLine);
}

async function expectSessionOnline(page) {
  await restoreLoopbackOnlineState(page);
  await page.waitForFunction(() => navigator.onLine);
  assert.equal(await page.evaluate(async () => (await fetch("/v1/session", { cache: "no-store" })).status), 200);
}

async function verifyMissedReconnect(page, draft, snapshot) {
  await page.addInitScript(() => {
    window.addEventListener("online", event => event.stopImmediatePropagation(), { capture: true });
  });
  await page.clock.install();
  await page.context().setOffline(true);
  await page.reload();
  await expectSessionOffline(page);
  await unlock(page);
  await draft.click();
  await page.getByRole("button", { name: "Show password", exact: true }).click();
  const revealed = page.getByLabel("Password", { exact: true });
  assert.ok(await revealed.inputValue() === password, "The authorized offline edit kept its password");
  await page.context().setOffline(false);
  await expectSessionOnline(page);
  assert.ok(await revealed.isVisible(), "The password is still visible before the periodic check");
  await page.clock.fastForward(30_000);
  await page.locator("#offline-unlock").waitFor();
  assert.equal(await page.locator("#unlocked").isVisible(), false);
  assert.equal(await revealed.count(), 0);
  const after = await readCachedVault(page);
  assert.deepEqual(after.drafts, snapshot.drafts);
  assert.equal(after.checkedAt, snapshot.checkedAt, "Reconnection cannot extend the offline lease");
  await unlock(page);
  await draft.waitFor();

  // With the notification still blocked, Sync must lock before it can write.
  await page.context().setOffline(true);
  await expectSessionOffline(page);
  await draft.click();
  await page.context().setOffline(false);
  await expectSessionOnline(page);
  let attemptedWrites = 0;
  const countWrite = request => { if (request.method() === "PUT") attemptedWrites++; };
  page.on("request", countWrite);
  try {
    await page.getByRole("button", { name: "Sync with online vault", exact: true }).click();
    await page.locator("#offline-unlock").waitFor();
    assert.equal(attemptedWrites, 0);
    assert.deepEqual((await readCachedVault(page)).drafts, snapshot.drafts);
  } finally {
    page.off("request", countWrite);
  }
  await unlock(page);
  await draft.waitFor();
}

for (const disconnected of [false, true]) {
  const scenario = disconnected ? "with an unreachable openWallet" : "without openWallet";
  test("standalone " + browserNames.get(offlineBrowser) +
    " online-only policy suspends browser copies and requires fresh offline enrollment " + scenario,
    { timeout: 60_000 }, t => verifyOfflinePolicy(t, disconnected));
}

async function verifyOfflinePolicy(t, disconnected) {
  const site = "https://offline.example";
  const outage = disconnected ? unreachableWallet(site) : undefined;
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const vaultOrigin = "https://127.0.0.1:" + port;
  const offlineUrl = vaultOrigin + "/offline/";
  const issuer = await startOidcIssuer(tls, vaultOrigin + "/auth/callback", identities);
  const directory = await mkdtemp(join(tmpdir(), "openpass-online-only-"));
  const fixtureTitle = "Online-only policy fixture";
  const draftTitle = "Unsynced policy fixture";
  let vault, browser;
  const disabledNotice = "Offline access is disabled for this deployment. Open the online vault to continue.";

  async function start(browserOfflineAccess) {
    if (vault?.listening) await closeHttpsServer(vault);
    vault = createVaultServer({
      dbPath: join(directory, "vault.sqlite"), tls, origin: vaultOrigin, oidc: issuer, jwks: identities.operatorJwks,
      oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]), browserOfflineAccess,
      walletLookup: outage?.adapter,
      accounts: [{ subject: identities.ids.operatorSubject, tenant: "online-only-fixture" }],
    });
    vault.listen(port, "127.0.0.1");
    await once(vault, "listening");
  }

  async function signIn(page) {
    await page.goto(vaultOrigin);
    await page.getByRole("link", { name: "Sign in", exact: true }).click();
    await page.locator("#locked").waitFor();
  }

  async function offlineStatuses(page, snapshot) {
    const { vault: { id }, device: { proof }, drafts: [draft] } = snapshot;
    return page.evaluate(async ({ id, proof, draft }) => {
      const session = await (await fetch("/v1/session", { cache: "no-store" })).json();
      const scope = { "x-openpass-vault": id };
      const write = { "x-csrf-token": session.csrf, "content-type": "application/json" };
      const get = (path, headers) => fetch(path, { cache: "no-store", headers }).then(reply => reply.status);
      return {
        disabled: session.browserOfflineAccessDisabled === true,
        current: await get("/v1/offline-devices/current", { ...scope, "x-openpass-device": proof }),
        enroll: await fetch("/v1/offline-devices", {
          method: "POST", headers: { ...scope, ...write }, body: "{}",
        }).then(reply => reply.status),
        sync: await fetch("/v1/vault/" + id + "/items/" + draft.id, {
          method: "PUT", headers: { ...write, "x-openpass-device": proof, "x-openpass-write": "offline" },
          body: JSON.stringify({ expectedVersion: draft.expectedVersion, envelope: draft.envelope }),
        }).then(reply => reply.status),
        online: await get("/v1/vault/" + id + "/items", {}),
      };
    }, { id, proof, draft });
  }

  try {
    await start();
    browser = await launchTestBrowser(t, offlineBrowser);
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    context.setDefaultTimeout(offlineBrowser === "firefox" ? 15_000 : 8000);
    const owner = await context.newPage();
    await signIn(owner);
    await unlock(owner, true);
    await owner.getByRole("button", { name: "New item", exact: true }).click();
    await owner.locator("#title").fill(fixtureTitle);
    await owner.locator("#item-field-website").fill(site + "/login");
    await owner.locator("#item-field-password").fill(password);
    await owner.getByRole("button", { name: "Save item", exact: true }).click();
    await owner.getByRole("heading", { name: fixtureTitle, exact: true }).waitFor();

    await outage?.verifyLookup(owner);
    const offline = await context.newPage();
    await offline.goto(offlineUrl);
    await offline.getByRole("button", { name: "Enable offline access", exact: true }).waitFor();
    await unlock(offline);
    await offline.waitForFunction(() => Boolean(navigator.serviceWorker.controller));
    await context.setOffline(true);
    await offline.reload();
    await offline.waitForFunction(() => !navigator.onLine);
    await unlock(offline);
    await offline.getByRole("button", { name: fixtureTitle, exact: true }).click();
    await offline.locator("#title").fill(draftTitle);
    await offline.getByRole("button", { name: "Save local edit", exact: true }).click();
    const draft = offline.getByRole("button", { name: draftTitle + " · Pending sync", exact: true });
    await draft.waitFor();
    const enrolled = await readCachedVault(offline);
    assert.equal(enrolled.drafts.length, 1);
    await verifyMissedReconnect(offline, draft, enrolled);

    await start(false);
    await signIn(owner);
    await unlock(owner);
    await owner.getByRole("button", { name: fixtureTitle, exact: true }).waitFor();
    assert.deepEqual(await offlineStatuses(owner, enrolled), { disabled: true, current: 403, enroll: 403, sync: 403, online: 200 });
    await offline.reload();
    await offline.getByText(disabledNotice, { exact: true }).waitFor();
    assert.equal(await offline.locator("#offline-unlock").isVisible(), false);
    const suspended = await readCachedVault(offline);
    assert.equal(suspended.checkedAt, null);
    assert.deepEqual(suspended.drafts, enrolled.drafts);

    const fresh = await browser.newContext({ ignoreHTTPSErrors: true });
    try {
      const unregistered = await fresh.newPage();
      await signIn(unregistered);
      await unregistered.goto(offlineUrl);
      await unregistered.getByText(disabledNotice, { exact: true }).waitFor();
      assert.equal(await unregistered.locator("#offline-unlock").isVisible(), false);
      assert.equal(await readCachedVault(unregistered), undefined);
    } finally {
      await fresh.close();
    }

    await context.setOffline(true);
    await offline.reload();
    await offline.getByText("Connect and sign in to enable or renew offline access.", { exact: true }).waitFor();
    assert.equal(await offline.locator("#offline-unlock").isVisible(), false);
    await context.setOffline(false);

    await start(true);
    await signIn(owner);
    await offline.reload();
    await offline.getByRole("button", { name: "Enroll this browser again", exact: true }).waitFor();
    await unlock(offline);
    const { device } = await readCachedVault(offline);
    assert.notEqual(device.id, enrolled.device.id);
    assert.ok(device.proof && device.proof !== enrolled.device.proof, "Re-enrollment must replace the device proof");
    await draft.waitFor();

    // Compare the server-side proof in memory. Never print the header, even on failure.
    const writes = [];
    vault.on("request", request => {
      if (request.method === "PUT") writes.push({
        offline: request.headers["x-openpass-write"] === "offline",
        current: request.headers["x-openpass-device"] === device.proof,
      });
    });
    await offline.getByRole("button", { name: "Sync with online vault", exact: true }).click();
    await offline.getByText("Synced with the online vault.", { exact: true }).waitFor();
    assert.deepEqual(writes, [{ offline: true, current: true }]);
    const synced = await readCachedVault(offline);
    assert.equal(synced.drafts.length, 0);
    assert.deepEqual(synced.rows.map(row => [row.id, row.version]), [[enrolled.drafts[0].id, 2]]);

    await unlock(owner);
    await owner.getByRole("button", { name: draftTitle, exact: true }).click();
    await outage?.verifyLookup(owner);
    await owner.getByRole("button", { name: "Show password", exact: true }).click();
    await owner.getByRole("button", { name: "Hide password", exact: true }).waitFor();
    assert.ok(await owner.locator("#protected-fields dd").textContent() === password,
      "Sync must preserve the original password");
  } finally {
    await browser?.close();
    if (vault?.listening) await closeHttpsServer(vault);
    await issuer.close();
    await rm(directory, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 });
  }
}

test("standalone " + browserNames.get(offlineBrowser) + " syncs offline items and recovers documents with conflicting attachments",
  { timeout: 60_000 }, async t => {
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const vaultOrigin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, vaultOrigin + "/auth/callback", identities);
  const directory = await mkdtemp(join(tmpdir(), "openpass-typed-offline-"));
  const vault = createVaultServer({
    dbPath: join(directory, "vault.sqlite"), tls, origin: vaultOrigin, oidc: issuer, jwks: identities.operatorJwks,
    oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
    accounts: [{ subject: identities.ids.operatorSubject, tenant: "typed-offline" }],
  });
  const documentTitle = "Document draft fixture";
  const copyTitle = "Recovered offline document";
  const attachedTitle = "Edited attached note";
  const localNote = randomBytes(24).toString("base64url");
  const remoteNote = randomBytes(24).toString("base64url");
  const syncedEmail = "changed-" + randomBytes(8).toString("hex") + "@example.test";
  const fixture = name => ({ name, mimeType: "text/plain", buffer: Buffer.from(randomBytes(24).toString("base64url")) });
  const originalFile = fixture("original-document.txt");
  const localFile = fixture("offline-document.txt");
  const remoteFile = fixture("online-document.txt");
  const noteFile = fixture("retained-note.txt");
  let browser;
  try {
    vault.listen(port, "127.0.0.1");
    await once(vault, "listening");
    browser = await launchTestBrowser(t, offlineBrowser);
    async function signIn(create = false) {
      const context = await browser.newContext({ ignoreHTTPSErrors: true });
      context.setDefaultTimeout(offlineBrowser === "firefox" ? 15_000 : 8000);
      const page = await context.newPage();
      await page.goto(vaultOrigin);
      await activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
      await unlock(page, create);
      return page;
    }
    const owner = await signIn(true);
    async function seed(type, title, field, value, attachment) {
      await activate(owner, owner.getByRole("button", { name: "New item", exact: true }));
      await owner.locator("#item-type").selectOption(type);
      await enterText(owner, owner.locator("#title"), title);
      await enterText(owner, owner.locator(field), value);
      if (attachment) await owner.locator("#attachment").setInputFiles(attachment);
      await activate(owner, owner.getByRole("button", { name: "Save item", exact: true }));
      await owner.getByRole("heading", { name: title, exact: true }).waitFor();
    }
    async function assertDownload(page, expected) {
      const result = page.waitForEvent("download");
      await activate(page, page.getByRole("button", { name: "Download attachment", exact: true }));
      const download = await result;
      assert.equal(download.suggestedFilename(), expected.name);
      assert.ok((await readFile(await download.path())).equals(expected.buffer));
      await download.delete();
    }
    await seed("document", documentTitle, "#item-field-notes", "Original fixture notes", originalFile);
    await seed("identity", "Offline identity fixture", "#item-field-email", "original@example.test");
    await seed("one-time-code", "Offline one-time code fixture", "#item-field-setupKey", "JBSWY3DPEHPK3PXP");
    await seed("secure-note", "Attached note fixture", "#item-field-note", "Attached record", noteFile);
    const peer = await signIn();

    const offline = await owner.context().newPage();
    await offline.goto(vaultOrigin + "/offline/");
    await offline.getByRole("button", { name: "Enable offline access", exact: true }).waitFor();
    await unlock(offline);
    await offline.waitForFunction(() => Boolean(navigator.serviceWorker.controller));
    if (offlineBrowser === "firefox") await offline.clock.install();
    await owner.context().setOffline(true);
    await offline.reload();
    await unlock(offline);
    const saveLocal = offline.getByRole("button", { name: "Save local edit", exact: true });
    const showProtected = offline.getByRole("button", { name: "Show protected fields", exact: true });
    await activate(offline, offline.getByRole("button", { name: documentTitle, exact: true }));
    await assertDownload(offline, originalFile);
    assert.equal(await offline.locator("#notes").count(), 0);
    await activate(offline, showProtected);
    await enterText(offline, offline.locator("#notes"), localNote);
    await enterText(offline, offline.locator("#title"), copyTitle);
    await offline.locator("#offline-attachment").setInputFiles(localFile);
    await activate(offline, saveLocal);
    const pendingDocument = offline.getByRole("button", { name: copyTitle + " · Pending sync", exact: true });
    await pendingDocument.waitFor();
    await activate(offline, offline.getByRole("button", { name: "Attached note fixture", exact: true }));
    await enterText(offline, offline.locator("#title"), attachedTitle);
    await activate(offline, saveLocal);
    await offline.getByRole("button", { name: attachedTitle + " · Pending sync", exact: true }).waitFor();
    await activate(offline, offline.getByRole("button", { name: "Offline identity fixture", exact: true }));
    await activate(offline, showProtected);
    await enterText(offline, offline.locator("#email"), syncedEmail);
    await activate(offline, saveLocal);
    await offline.getByRole("button", { name: "Offline identity fixture · Pending sync", exact: true }).waitFor();
    await activate(offline, offline.getByRole("button", { name: "Offline one-time code fixture", exact: true }));
    await activate(offline, showProtected);
    await offline.locator("#digits").selectOption("8");
    await activate(offline, saveLocal);
    await offline.getByRole("button", { name: "Offline one-time code fixture · Pending sync", exact: true }).waitFor();
    const pending = await readCachedVault(offline);
    assert.equal(pending.rows.length, 4);
    assert.equal(pending.drafts.length, 4);
    assert.equal(pending.rows.filter(row => row.attachment).length, 2);
    assert.equal(pending.drafts.filter(draft => draft.attachment).length, 2);
    const fileMarkers = [originalFile, localFile, noteFile].flatMap(file => [file.name, file.buffer.toString()]);
    const stored = JSON.stringify(pending);
    assert.ok([documentTitle, copyTitle, localNote, syncedEmail, ...fileMarkers].every(value => !stored.includes(value)));
    await activate(offline, pendingDocument);
    await activate(offline, showProtected);
    assert.ok(await offline.locator("#notes").inputValue() === localNote);
    await activate(offline, offline.getByRole("button", { name: "Lock offline vault", exact: true }));
    await offline.locator("#locked").waitFor();
    assert.equal(await offline.locator("#notes").count(), 0);
    await unlock(offline);
    await pendingDocument.waitFor();

    await activate(peer, peer.getByRole("button", { name: documentTitle, exact: true }));
    await activate(peer, peer.getByRole("button", { name: "Edit", exact: true }));
    await activate(peer, peer.locator("#load-edit-fields"));
    await enterText(peer, peer.locator("#item-field-notes"), remoteNote);
    await peer.locator("#attachment").setInputFiles(remoteFile);
    await activate(peer, peer.getByRole("button", { name: "Save item", exact: true }));
    await peer.getByRole("heading", { name: documentTitle, exact: true }).waitFor();

    await reconnectOfflinePage(offline);
    await offline.locator("#offline-unlock").waitFor();
    await unlock(offline);
    const sync = offline.getByRole("button", { name: "Sync with online vault", exact: true });
    await activate(offline, sync);
    const conflict = offline.getByRole("button", { name: copyTitle + " · Conflict", exact: true });
    await conflict.waitFor();
    await activate(offline, conflict);
    await activate(offline, showProtected);
    await offline.locator("#notes").waitFor();
    assert.ok(await offline.locator("#notes").inputValue() === localNote);
    await assertDownload(offline, localFile);
    await activate(offline, offline.getByRole("button", { name: "Keep as separate item", exact: true }));
    await offline.getByRole("button", { name: copyTitle + " · Pending sync", exact: true }).waitFor();
    await activate(offline, sync);
    await offline.getByText("Synced with the online vault.", { exact: true }).waitFor();
    const synced = await readCachedVault(offline);
    assert.equal(synced.drafts.length, 0);
    assert.deepEqual(synced.rows.map(row => row.version).sort(), [1, 2, 2, 2, 2]);

    await peer.reload();
    await unlock(peer);
    for (const [title, expected, file] of [[documentTitle, remoteNote, remoteFile], [copyTitle, localNote, localFile],
      [attachedTitle, "Attached record", noteFile], ["Offline identity fixture", syncedEmail]]) {
      await activate(peer, peer.getByRole("button", { name: title, exact: true }));
      await activate(peer, peer.getByRole("button", { name: "Reveal protected fields", exact: true }));
      await peer.locator("#protected-fields").waitFor();
      assert.ok((await peer.locator("#protected-fields dd").allTextContents()).includes(expected));
      if (file) await assertDownload(peer, file);
    }
    await activate(peer, peer.getByRole("button", { name: "Offline one-time code fixture", exact: true }));
    await activate(peer, peer.getByRole("button", { name: "Edit", exact: true }));
    await activate(peer, peer.locator("#load-edit-fields"));
    assert.equal(await peer.locator("#item-field-digits").inputValue(), "8");
  } finally {
    await browser?.close();
    if (vault.listening) await closeHttpsServer(vault);
    await issuer.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test(chromiumClient + " keeps browser breach notices off until this installation is chosen",
  { timeout: 150_000 }, async () => {
    await withAccessibilityVault(async ({ issuer, now }) => {
      const browser = await chromium.launch({ ...browserSource, headless: true,
        args: ["--ignore-certificate-errors"] });
      try {
        issuer.setClaims({ sub: "health-owner", acr: providerAcr, auth_time: now, exp: now + 1200 });
        const context = await browser.newContext({ ignoreHTTPSErrors: true });
        await context.grantPermissions(["notifications"], { origin });
        const page = await context.newPage();
        const catalog = [{ Name: "Example", Title: "Example Service", Domain: "example.test",
          BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
          ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"],
          IsVerified: true, IsFabricated: false, IsSensitive: false,
          IsRetired: false, IsSpamList: false, IsMalware: false, IsStealerLog: false },
        { Name: "BrowserReturn", Title: "Browser Return", Domain: "third.test",
          BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
          ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"],
          IsVerified: true, IsFabricated: false, IsSensitive: false,
          IsRetired: false, IsSpamList: false, IsMalware: false, IsStealerLog: false },
        { Name: "AndroidExample", Title: "Android Service", Domain: "second.test",
          BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
          ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"],
          IsVerified: true, IsFabricated: false, IsSensitive: false,
          IsRetired: false, IsSpamList: false, IsMalware: false, IsStealerLog: false }];
        const sourceRequests = [];
        await page.route("https://haveibeenpwned.com/api/v3/breaches", route => {
          sourceRequests.push(route.request().url());
          return route.fulfill({ status: 200, contentType: "application/json",
            headers: { "access-control-allow-origin": "*" }, body: JSON.stringify(catalog) });
        });
        await page.goto(origin);
        await page.getByRole("link", { name: "Sign in", exact: true }).click();
        await unlock(page, true);
        await seedPersonalItem(page, "Incident fixture", "https://example.test", "owner@example.test");
        await page.getByText("Security incident history", { exact: true }).click();
        await page.getByText("Turn on automatic local checks before choosing device notices.")
          .waitFor();
        assert.equal(await page.getByRole("button", { name: "Turn on notices on this device" })
          .isDisabled(), true);
        await page.getByRole("button", { name: "Run full Personal audit" }).click();
        await page.getByRole("heading", { name: "example.test — new" }).waitFor();
        assert.equal(sourceRequests.length, 1);
        await page.getByLabel("Enable automatic local checks").check();
        await page.getByRole("button", { name: "Save monitoring settings" }).click();
        await page.getByText("Device notices are off. Choosing them will request notification permission.")
          .waitFor();
        await page.getByRole("button", { name: "Turn on notices on this device" }).click();
        await page.getByText("Generic notices are enabled for this device.")
          .waitFor();
        const chosen = await page.evaluate(async secret => {
          const { unlockKey, openBreachMonitoring } = await import("/assets/crypto.mjs");
          const vault = await (await fetch("/v1/vault")).json();
          const row = await (await fetch("/v1/vault/" + vault.id + "/breach-monitoring")).json();
          const key = await unlockKey(vault.id, vault.key, secret);
          const registration = await navigator.serviceWorker.getRegistration("/");
          return { policy: await openBreachMonitoring(key, vault.id, row.version, row.sealed),
            ciphertext: JSON.stringify(row), worker: registration?.active?.scriptURL };
        }, passphrase);
        assert.equal(chosen.policy.alertTargets.length, 1);
        assert.equal(chosen.policy.alertTargets[0].channel, "browser");
        assert.equal(chosen.ciphertext.includes(chosen.policy.alertTargets[0].id), false);
        assert.equal(new URL(chosen.worker).pathname, "/incident-worker.js");
        let receipt;
        for (let attempt = 0; attempt < 120 && !receipt; attempt++) {
          receipt = await page.evaluate(async secret => {
            const { unlockKey, openIncidentRecord } = await import("/assets/crypto.mjs");
            const vault = await (await fetch("/v1/vault")).json();
            const rows = await (await fetch("/v1/vault/" + vault.id + "/incidents")).json();
            if (rows.length !== 1) return null;
            const key = await unlockKey(vault.id, vault.key, secret);
            const record = await openIncidentRecord(key, vault.id, rows[0].id,
              rows[0].version, rows[0].sealed);
            return record.externalDelivery?.[0]?.state === "delivered" ?
              record.externalDelivery[0].receipt : null;
          }, passphrase);
          if (!receipt) await new Promise(resolve => setTimeout(resolve, 250));
        }
        assert.match(receipt, /^[A-Za-z0-9_-]{8,128}$/);
        const shown = await page.evaluate(async () => {
          const registration = await navigator.serviceWorker.getRegistration("/");
          const list = await registration.getNotifications();
          return list.map(notice => ({ title: notice.title, body: notice.body, tag: notice.tag }));
        });
        // Headless Chromium can discard an accepted OS notice immediately.
        // The versioned receipt above proves acceptance; inspect its visible
        // content only when the test browser retains it.
        assert.ok(shown.length <= 1);
        if (shown.length) {
          assert.equal(shown[0].title, "openPass");
          assert.equal(shown[0].body, "openPass has a security notice to review.");
          assert.match(shown[0].tag, /^openpass-security-[0-9a-f-]{36}$/);
          assert.equal(JSON.stringify(shown).includes("example.test"), false);
        }
        assert.equal(sourceRequests.length, 1, "notice catch-up reuses the current public catalog");
        await page.getByRole("button", { name: "Lock vault", exact: true }).click();
        await page.goto(origin + "/?security=review");
        assert.equal(new URL(page.url()).search, "", "the generic notice hint leaves the URL");
        await page.getByRole("heading", { name: "Security notice" }).waitFor();
        assert.equal(await page.getByRole("button", { name: "Review Personal history" }).isDisabled(), true);
        assert.equal(await page.getByRole("heading", { name: "example.test — new" }).count(), 0,
          "a notice tap cannot expose history while Personal is locked");
        await unlock(page);
        assert.equal(await page.locator("#incident-history-panel").evaluate(panel => panel.open), false,
          "a generic notice cannot choose an incident after unlock");
        await page.getByRole("button", { name: "Review Personal history" }).click();
        await page.getByRole("heading", { name: "example.test — new" }).waitFor();
        assert.equal(await page.locator("#incident-history-panel").evaluate(panel => panel.open), true,
          "an explicit Personal choice checks current consent, catalog and scope");
        assert.equal(sourceRequests.length, 1, "review reuses the current public catalog");
        await page.getByRole("button", { name: "Incident fixture", exact: true }).click();
        await page.getByRole("button", { name: "Archive item", exact: true }).click();
        await page.getByText("Item archived.", { exact: true }).waitFor();
        await page.getByRole("button", { name: "Lock vault", exact: true }).click();
        await page.goto(origin + "/?security=review");
        assert.equal(new URL(page.url()).search, "");
        await unlock(page);
        await page.getByRole("button", { name: "Review Personal history" }).click();
        assert.equal(await page.locator("#incident-history-panel").evaluate(panel => panel.open), false,
          "an old delivered notice cannot reopen history after the matched login is archived");
        await page.getByText("Personal incident history could not be opened. Check access and refresh incident history.")
          .waitFor();
        assert.equal(sourceRequests.length, 1, "revoked scope cannot trigger a new public fetch");
        await page.getByText("Security incident history", { exact: true }).click();
        await seedPersonalItem(page, "Second incident fixture", "https://third.test",
          "second@example.test");
        await page.getByRole("button", { name: "Run full Personal audit" }).click();
        await page.getByRole("heading", { name: "third.test — new" }).waitFor();
        let secondReceipt;
        for (let attempt = 0; attempt < 120 && !secondReceipt; attempt++) {
          secondReceipt = await page.evaluate(async secret => {
            const { unlockKey, openIncidentRecord } = await import("/assets/crypto.mjs");
            const vault = await (await fetch("/v1/vault")).json();
            const key = await unlockKey(vault.id, vault.key, secret);
            const rows = await (await fetch("/v1/vault/" + vault.id + "/incidents")).json();
            for (const row of rows) {
              const record = await openIncidentRecord(key, vault.id, row.id, row.version, row.sealed);
              if (record.report.host === "third.test") {
                return record.externalDelivery?.find(delivery => delivery.state === "delivered")?.receipt;
              }
            }
            return null;
          }, passphrase);
          if (!secondReceipt) await new Promise(resolve => setTimeout(resolve, 250));
        }
        assert.match(secondReceipt, /^[A-Za-z0-9_-]{8,128}$/);
        await page.getByRole("button", { name: "Lock vault", exact: true }).click();
        // The old first notice has the same generic return URL as the current second notice.
        await page.goto(origin + "/?security=review");
        await page.getByRole("heading", { name: "Security notice" }).waitFor();
        await unlock(page);
        assert.equal(await page.locator("#incident-history-panel").evaluate(panel => panel.open), false,
          "an old notice cannot automatically open another current case");
        await page.getByRole("button", { name: "Review Personal history" }).click();
        await page.getByRole("heading", { name: "third.test — new" }).waitFor();
        assert.equal(await page.locator("#incident-history-panel").evaluate(panel => panel.open), true,
          "the owner can explicitly choose a currently authorized review");
        await page.getByRole("button", { name: "Turn off notices on this device" }).click();
        await page.getByText("Device notices are off. Choosing them will request notification permission.")
          .waitFor();
        await page.getByRole("button", { name: "Lock vault", exact: true }).click();
        await page.goto(origin + "/?security=review");
        await unlock(page);
        await page.getByRole("button", { name: "Review Personal history" }).click();
        assert.equal(await page.locator("#incident-history-panel").evaluate(panel => panel.open), false,
          "a Personal choice cannot open history after consent is withdrawn");
        const off = await page.evaluate(async secret => {
          const { unlockKey, openBreachMonitoring } = await import("/assets/crypto.mjs");
          const vault = await (await fetch("/v1/vault")).json();
          const row = await (await fetch("/v1/vault/" + vault.id + "/breach-monitoring")).json();
          return openBreachMonitoring(await unlockKey(vault.id, vault.key, secret), vault.id,
            row.version, row.sealed);
        }, passphrase);
        assert.deepEqual(off.alertTargets, []);
        assert.equal(off.externalAlerts, false);
        await context.close();

        // A separate installation simulates the Android WebView bridge. Its
        // notification tap still requires a fresh Personal unlock and a
        // non-prompting OS permission-status read before protected review.
        const androidContext = await browser.newContext({ ignoreHTTPSErrors: true });
        await androidContext.addInitScript(() => {
          const target = "22222222-2222-4222-8222-222222222222";
          const bridge = {
            postMessage(data) {
              const request = JSON.parse(data);
              window.__noticeActions.push(request.action);
              const value = request.action === "target" ? { target } :
                ["permission", "status"].includes(request.action) ? { permission: "granted" } :
                  { receipt: "receipt_android_123" };
              queueMicrotask(() => bridge.onmessage?.({ data: JSON.stringify({
                request: request.request, value,
              }) }));
            },
          };
          window.__noticeActions = [];
          window.openPassNotice = bridge;
        });
        const androidPage = await androidContext.newPage();
        await androidPage.route("https://haveibeenpwned.com/api/v3/breaches", route =>
          route.fulfill({ status: 200, contentType: "application/json",
            headers: { "access-control-allow-origin": "*" }, body: JSON.stringify(catalog) }));
        await androidPage.goto(origin);
        await androidPage.getByRole("link", { name: "Sign in", exact: true }).click();
        await unlock(androidPage);
        await seedPersonalItem(androidPage, "Android incident fixture", "https://second.test",
          "android@example.test");
        await androidPage.getByText("Security incident history", { exact: true }).click();
        await androidPage.getByRole("button", { name: "Run full Personal audit" }).click();
        await androidPage.getByRole("heading", { name: "second.test — new" }).waitFor();
        await androidPage.getByRole("button", { name: "Turn on notices on this device" }).click();
        await androidPage.getByText("Generic notices are enabled for this device.").waitFor();
        let androidReceipt;
        for (let attempt = 0; attempt < 120 && !androidReceipt; attempt++) {
          androidReceipt = await androidPage.evaluate(async secret => {
            const { unlockKey, openIncidentRecord } = await import("/assets/crypto.mjs");
            const vault = await (await fetch("/v1/vault")).json();
            const rows = await (await fetch("/v1/vault/" + vault.id + "/incidents")).json();
            const key = await unlockKey(vault.id, vault.key, secret);
            for (const row of rows) {
              const record = await openIncidentRecord(key, vault.id, row.id, row.version, row.sealed);
              if (record.report.host === "second.test") {
                return record.externalDelivery?.find(delivery => delivery.state === "delivered" &&
                  delivery.target === "22222222-2222-4222-8222-222222222222")?.receipt;
              }
            }
            return null;
          }, passphrase);
          if (!androidReceipt) await new Promise(resolve => setTimeout(resolve, 250));
        }
        assert.equal(androidReceipt, "receipt_android_123");
        await androidPage.getByRole("button", { name: "Lock vault", exact: true }).click();
        await androidPage.goto(origin + "/?security=review");
        assert.equal(new URL(androidPage.url()).search, "");
        await androidPage.getByRole("heading", { name: "Security notice" }).waitFor();
        assert.equal(await androidPage.getByRole("heading", { name: "second.test — new" }).count(), 0);
        await unlock(androidPage);
        assert.equal(await androidPage.locator("#incident-history-panel").evaluate(panel => panel.open), false);
        await androidPage.getByRole("button", { name: "Review Personal history" }).click();
        await androidPage.getByRole("heading", { name: "second.test — new" }).waitFor();
        assert.deepEqual(await androidPage.evaluate(() => ({
          status: window.__noticeActions.includes("status"),
          permissionPrompt: window.__noticeActions.includes("permission"),
        })), { status: true, permissionPrompt: false });
        await androidPage.getByRole("button", { name: "Android incident fixture", exact: true }).click();
        await androidPage.getByRole("button", { name: "Archive item", exact: true }).click();
        await androidPage.getByText("Item archived.", { exact: true }).waitFor();
        await androidPage.getByRole("button", { name: "Lock vault", exact: true }).click();
        await androidPage.goto(origin + "/?security=review");
        await unlock(androidPage);
        await androidPage.getByRole("button", { name: "Review Personal history" }).click();
        assert.equal(await androidPage.locator("#incident-history-panel").evaluate(panel => panel.open), false,
          "an old Android notice cannot reopen history after the matched login is archived");
        await androidPage.getByText("Personal incident history could not be opened. Check access and refresh incident history.")
          .waitFor();
      } finally {
        await browser.close();
      }
    });
  });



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
  await activate(page, page.locator("#vault-key-settings").getByText("Change vault passphrase", { exact: true }));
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
    ...browserSource, headless: true, args: ["--ignore-certificate-errors"],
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
    await restoreLoopbackOnlineState(offline);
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
  const browser = await chromium.launch({ ...browserSource, headless: true, args: ["--ignore-certificate-errors"] });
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
    await restoreLoopbackOnlineState(device);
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
    await restoreLoopbackOnlineState(device);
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
    await activate(page, page.getByRole("button", { name: "Account menu", exact: true }));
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
  await activate(page, page.locator("#kit-settings > summary"));
  await enterText(page, page.locator("#kit-passphrase"), passphrase);
  await activate(page, page.getByRole("button", { name: "Generate emergency kit" }));
  await assertFocus(page.getByRole("button", { name: "View recovery code" }));
  assert.equal(await page.getByRole("button", { name: "Activate saved kit" }).isEnabled(), false);
  assert.equal(await page.getByText("Kit generated", { exact: true }).isVisible(), true);
  await scan(page, "emergency kit setup");
  const file = page.waitForEvent("download");
  await activate(page, page.getByRole("button", { name: "Download emergency kit" }));
  const downloaded = await file;
  const text = await readFile(await downloaded.path(), "utf8");
  const code = /^Recovery code: (OP1-[A-Za-z0-9_-]{43})$/m.exec(text)?.[1];
  assert.ok(code, "download should contain a recovery code");
  const id = /^Kit ID: ([A-F0-9]{4}(?:-[A-F0-9]{4}){3})$/m.exec(text)?.[1];
  assert.ok(id, "download should identify the saved kit");
  assert.ok((await page.innerText("#kit-proposed-id")).includes(id));
  assert.ok(!text.includes(passphrase) && !text.includes(password), "kit should contain neither vault passphrase nor item password");
  assert.ok(!await page.locator("body").innerText().then(content => content.includes(code)));
  const savedCopy = page.getByRole("checkbox", { name: "I saved this kit where I can reach it without openPass." });
  await tabTo(page, savedCopy);
  await page.keyboard.press("Space");
  assert.equal(await savedCopy.isChecked(), true);
  await activate(page, page.getByRole("button", { name: "Activate saved kit" }));
  await page.getByText("An emergency kit is active.", { exact: true }).waitFor();
  assert.equal(await page.innerText("#kit-active-id"), "Active kit ID: " + id);
  assert.equal(await page.textContent("#kit-proposed-id"), "");
  return code;
}

async function submitRecovery(page, code, next) {
  await enterText(page, page.locator("#recovery-code"), code);
  await enterText(page, page.locator("#recovery-next"), next);
  await enterText(page, page.locator("#recovery-confirmation"), next);
  await activate(page, page.getByRole("button", { name: "Recover vault", exact: true }));
}

for (const disconnected of [false, true]) {
  const scenario = disconnected ? "with an unreachable openWallet" : "without openWallet";
  test("standalone " + chromiumClient + " signs in with a provider-verified passkey and recovers the owner's vault " + scenario,
    { timeout: 60_000 }, () => verifyProviderRecovery(disconnected));
}

async function verifyProviderRecovery(disconnected) {
  const outage = disconnected ? unreachableWallet("https://recovery.example") : undefined;
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const vaultOrigin = "https://127.0.0.1:" + port;
  const ownerCredential = providerCredential(identities.ids.operatorSubject);
  const foreignCredential = providerCredential("foreign-recovery-holder");
  const issuer = await startOidcIssuer(tls, vaultOrigin + "/auth/callback", identities, undefined,
    providerPasskeyInteraction([ownerCredential.publicRecord, foreignCredential.publicRecord]));
  const directory = await mkdtemp(join(tmpdir(), "openpass-provider-passkey-"));
  const vault = createVaultServer({
    walletLookup: outage?.adapter,
    dbPath: join(directory, "vault.sqlite"), tls, origin: vaultOrigin, jwks: identities.operatorJwks,
    oidc: { ...issuer, requiredAcrValues: [providerPasskeyAcr] }, oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
    accounts: [
      { subject: ownerCredential.publicRecord.subject, tenant: "provider-passkey-owner" },
      { subject: foreignCredential.publicRecord.subject, tenant: "provider-passkey-foreign" },
    ],
  });
  let browser;
  const recoveryPath = "/v1/vault/recover";
  try {
    vault.listen(port, "127.0.0.1");
    await once(vault, "listening");
    browser = await chromium.launch({ ...browserSource, headless: true, args: ["--ignore-certificate-errors"] });
    async function signIn(credential, privateKey = credential.privateKey) {
      const context = await browser.newContext({ ignoreHTTPSErrors: true });
      context.setDefaultTimeout(8000);
      const page = await context.newPage();
      const devtools = await context.newCDPSession(page);
      await devtools.send("WebAuthn.enable");
      const { authenticatorId } = await devtools.send("WebAuthn.addVirtualAuthenticator", {
        options: { protocol: "ctap2", transport: "internal", hasResidentKey: true,
          hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
      });
      const { credentialId, userHandle, signCount } = credential.publicRecord;
      const binary = value => Buffer.from(value, "base64url").toString("base64");
      await devtools.send("WebAuthn.addCredential", {
        authenticatorId,
        credential: { credentialId: binary(credentialId), userHandle: binary(userHandle),
          rpId: "localhost", isResidentCredential: true, signCount, privateKey },
      });
      await page.goto(vaultOrigin);
      await activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
      await page.waitForURL(issuer.issuer + "/authorize?**");
      await activate(page, page.getByRole("button", { name: "Sign in with provider passkey", exact: true }));
      return page;
    }
    const denied = await signIn(ownerCredential, foreignCredential.privateKey);
    await denied.getByText("access_denied").waitFor();
    assert.equal(issuer.tokenAttempts.length, 0);
    assert.equal(ownerCredential.publicRecord.signCount, 0);
    await denied.context().close();

    const owner = await signIn(ownerCredential);
    await unlock(owner, true);
    await activate(owner, owner.getByRole("button", { name: "New item", exact: true }));
    await enterText(owner, owner.locator("#title"), title);
    if (outage) await enterText(owner, owner.locator("#item-field-website"), "https://recovery.example/login");
    await enterText(owner, owner.locator("#item-field-password"), password);
    await activate(owner, owner.getByRole("button", { name: "Save item", exact: true }));
    await owner.getByRole("heading", { name: title, exact: true }).waitFor();
    await outage?.verifyLookup(owner);
    const code = await saveEmergencyKit(owner, passphrase);

    const outsider = await signIn(foreignCredential);
    await outsider.locator("#create-personal").waitFor();
    assert.equal(await outsider.evaluate(async () => (await fetch("/v1/session", { cache: "no-store" })).status), 200);
    const fresh = await signIn(ownerCredential);
    await fresh.locator("#passphrase").waitFor();
    assert.equal(issuer.tokenAttempts.length, 3);
    assert.ok(issuer.tokenAttempts.every(attempt => attempt.validPkce));
    assert.equal(ownerCredential.publicRecord.signCount, 2);
    assert.equal(foreignCredential.publicRecord.signCount, 1);
    await activate(fresh, fresh.getByText("Forgot your vault passphrase?", { exact: true }));
    const next = randomBytes(24).toString("base64url");
    let capture;
    const captured = new Promise(resolve => { capture = resolve; });
    await fresh.route(vaultOrigin + recoveryPath, route => capture(route), { times: 1 });
    await submitRecovery(fresh, code, next);
    const recovery = await captured;
    try {
      const status = await outsider.evaluate(async ({ path, payload }) => {
        const { csrf } = await (await fetch("/v1/session", { cache: "no-store" })).json();
        return (await fetch(path, { method: "POST", headers: { "content-type": "application/json", "x-csrf-token": csrf },
          body: JSON.stringify(payload) })).status;
      }, { path: recoveryPath, payload: recovery.request().postDataJSON() });
      assert.equal(status, 403);
    } finally {
      await recovery.continue();
    }
    const recoveryMessage = "Vault recovered. Unlock with your new passphrase.";
    await fresh.getByText(recoveryMessage, { exact: true }).waitFor();
    const field = fresh.locator("#passphrase");
    await assertFocus(field);
    const passphraseDescription = async () => {
      const devtools = await fresh.context().newCDPSession(fresh);
      try {
        const { root } = await devtools.send("DOM.getDocument");
        const { nodeId } = await devtools.send("DOM.querySelector", { nodeId: root.nodeId, selector: "#passphrase" });
        const { nodes } = await devtools.send("Accessibility.getPartialAXTree", { nodeId, fetchRelatives: false });
        return nodes[0]?.description?.value;
      } finally {
        await devtools.detach();
      }
    };
    const help = "This account already has an encrypted vault. Sign-in confirms your account. Unlock separately to read your items. To switch accounts, sign out first.";
    assert.equal(await passphraseDescription(), help + " " + recoveryMessage);
    assert.equal(await owner.evaluate(async () => (await fetch("/v1/session", { cache: "no-store" })).status), 401);
    await enterText(fresh, field, passphrase);
    assert.equal(await passphraseDescription(), help);
    await activate(fresh, fresh.locator("#unlock"));
    await fresh.locator('#passphrase[aria-invalid="true"]').waitFor();
    await assertFocus(field);
    assert.equal(await passphraseDescription(), help + " Could not unlock the vault. Check your vault passphrase and try again.");
    await enterText(fresh, field, next);
    assert.equal(await passphraseDescription(), help);
    assert.equal(await field.getAttribute("aria-invalid"), null);
    await activate(fresh, fresh.locator("#unlock"));
    await fresh.locator("#unlocked").waitFor();
    await activate(fresh, fresh.getByRole("button", { name: title, exact: true }));
    await outage?.verifyLookup(fresh);
    await activate(fresh, fresh.getByRole("button", { name: "Show password", exact: true }));
    const protectedFields = fresh.locator("#protected-fields");
    await protectedFields.waitFor();
    assert.ok((await protectedFields.locator("dd").allTextContents()).includes(password));
    await activate(fresh, fresh.locator("#kit-settings > summary"));
    assert.equal(await fresh.getByText("An emergency kit is active.", { exact: true }).count(), 0);
  } finally {
    await browser?.close();
    if (vault.listening) await closeHttpsServer(vault);
    await issuer.close();
    await rm(directory, { recursive: true, force: true });
  }
}

async function verifyEmergencyRecovery(page, passphrase) {
  const code = await activateEmergencyKit(page, passphrase);
  const next = randomBytes(24).toString("base64url");
  const browser = await chromium.launch({ ...browserSource, headless: true, args: ["--ignore-certificate-errors"] });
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
    await activate(fresh, fresh.locator("#kit-settings > summary"));
    assert.equal(await fresh.locator("#kit-badge").getAttribute("data-active"), "false");
  } finally {
    await browser.close();
  }
}

async function verifyScopedRecovery(issuer, now) {
  const browser = await chromium.launch({ ...browserSource, headless: true, args: ["--ignore-certificate-errors"] });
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
    await page.locator("#locked").waitFor();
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
  const browser = await chromium.launch({ ...browserSource, headless: true, args: ["--ignore-certificate-errors"] });
  const passwordForVault = randomBytes(24).toString("base64url");
  const title = "Travel fixture login";
  async function signIn(subject) {
    issuer.setClaims({ sub: subject, acr: providerAcr, auth_time: now, exp: now + 1200 });
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    context.setDefaultTimeout(8000);
    const page = await context.newPage();
    await page.goto(origin);
    const start = () => activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
    if (subject === "travel-administrator") {
      // Hold startup between reading travel policy and establishing the locked view.
      const release = Promise.withResolvers();
      await page.route("**/v1/vault", async route => {
        await release.promise;
        await route.continue();
      }, { times: 1 });
      try {
        await Promise.all([page.waitForRequest("**/v1/vault"), start()]);
        assert.equal(await page.locator("#travel-settings").isVisible(), false,
          "Travel settings must wait for the initial session lock");
      } finally {
        release.resolve();
      }
    } else {
      await start();
    }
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
    await Promise.all([restoreLoopbackOnlineState(device), restoreLoopbackOnlineState(offline)]);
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
    await peer.getByText(/The previous offline copy was removed/).waitFor();
    await peer.locator("#locked").waitFor();
    assert.equal(await peer.locator("#password").count(), 0);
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
    assert.equal(await offline.locator("#password").count(), 0);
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
  const browser = await chromium.launch({ ...browserSource, headless: true, args: ["--ignore-certificate-errors"] });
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



async function createSharedVault(page) {
  await activate(page, page.getByText("Create a shared vault", { exact: true }));
  await activate(page, page.getByRole("button", { name: "Generate unlock code" }));
  const code = await page.getByLabel("New unlock code", { exact: true }).inputValue();
  assert.match(code, /^[A-Za-z0-9_-]{43}$/);
  await activate(page, page.getByRole("button", { name: "Create shared vault", exact: true }));
  await page.getByText("Shared vault created. Enter its unlock code to open it.").waitFor();
  assert.equal(await page.getByLabel("New unlock code", { exact: true }).inputValue(), "");
  return { code, id: await page.getByLabel("Shared vault", { exact: true }).inputValue() };
}

async function openSharedVault(page, { id, code }) {
  await page.getByLabel("Shared vault", { exact: true }).selectOption(id);
  await enterText(page, page.getByLabel("Shared vault unlock code", { exact: true }), code);
  await activate(page, page.getByRole("button", { name: "Unlock shared vault", exact: true }));
  await page.locator("#unlocked").waitFor();
}

async function grantSharedVault(page, subject, role) {
  await enterText(page, page.getByLabel("Account subject"), subject);
  await page.getByLabel("Role", { exact: true }).selectOption(role);
  await activate(page, page.getByRole("button", { name: "Save member role" }));
  await page.getByText("Member role saved.").waitFor();
}


async function verifySharedVaults(issuer, now, dbPath) {
  const browser = await chromium.launch({ ...browserSource, headless: true, args: ["--ignore-certificate-errors"] });
  const firstTitle = "Shared login fixture";
  const editedTitle = "Shared login edited";
  const sharedPassword = randomBytes(24).toString("base64url");
  const route = "/v1/shared-vaults";
  async function signIn(subject, guest = false) {
    issuer.setClaims({ sub: subject, acr: providerAcr, auth_time: now, exp: now + 1200 });
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    context.setDefaultTimeout(8000);
    const page = await context.newPage();
    await page.goto(origin);
    await activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
    if (!guest) {
      await activate(page, page.getByRole("button", { name: "Account menu", exact: true }));
      await activate(page, page.getByRole("button", { name: "Vaults", exact: true }));
      await activate(page, page.getByRole("link", { name: "Shared vaults", exact: true }));
    }
    await page.waitForURL("**/shared/");
    await page.getByRole("heading", { name: "Shared vaults", exact: true }).waitFor();
    return page;
  }

  async function request(page, path, method = "GET", payload) {
    return page.evaluate(async ({ path, method, payload }) => {
      const { csrf } = await (await fetch("/v1/session")).json();
      const headers = method === "GET" ? {} : { "content-type": "application/json", "x-csrf-token": csrf };
      const result = await fetch(path, { method, headers, body: payload === undefined ? undefined : JSON.stringify(payload) });
      return { status: result.status, value: await result.json() };
    }, { path, method, payload });
  }

  try {
    const owner = await signIn("shared-owner");
    const shared = await createSharedVault(owner);
    const unrelated = await createSharedVault(owner);
    assert.notEqual(shared.id, unrelated.id);
    const sharedPath = route + "/" + shared.id;
    const unrelatedPath = route + "/" + unrelated.id;
    await owner.getByLabel("Shared vault", { exact: true }).selectOption(shared.id);
    await enterText(owner, owner.getByLabel("Shared vault unlock code"), unrelated.code);
    await activate(owner, owner.getByRole("button", { name: "Unlock shared vault" }));
    await owner.getByText("Could not unlock the shared vault. Check its unlock code.").waitFor();
    await openSharedVault(owner, shared);
    await activate(owner, owner.getByText("Manage members", { exact: true }));
    await grantSharedVault(owner, "shared-editor", "editor");
    await grantSharedVault(owner, "shared-viewer", "viewer");
    await grantSharedVault(owner, "shared-guest", "guest");
    assert.equal((await request(owner, unrelatedPath + "/members", "PUT", { subject: "shared-guest", role: "guest" })).status, 409);
    assert.equal((await request(owner, sharedPath + "/members", "PUT", { subject: "shared-guest", role: "editor" })).status, 403);
    assert.equal((await request(owner, sharedPath + "/members", "PUT", { subject: "shared-foreign", role: "viewer" })).status, 403);

    await activate(owner, owner.getByRole("button", { name: "New shared login" }));
    await enterText(owner, owner.getByLabel("Title", { exact: true }), firstTitle);
    await enterText(owner, owner.getByLabel("Password", { exact: true }), sharedPassword);
    await activate(owner, owner.getByRole("button", { name: "Save shared login" }));
    await owner.getByText("Shared login saved.").waitFor();

    const editor = await signIn("shared-editor");
    await openSharedVault(editor, shared);
    await activate(editor, editor.getByRole("button", { name: firstTitle, exact: true }));
    await activate(editor, editor.getByRole("button", { name: "Edit shared login" }));
    await enterText(editor, editor.getByLabel("Title", { exact: true }), editedTitle);
    await activate(editor, editor.getByRole("button", { name: "Save shared login" }));
    await editor.getByText("Shared login saved.").waitFor();
    assert.equal(await editor.getByText("Manage members", { exact: true }).isVisible(), false);
    const { value: [item] } = await request(editor, sharedPath + "/items");
    assert.equal(item.version, 2);
    const write = { expectedVersion: 1, envelope: item.envelope };
    const itemPath = sharedPath + "/items/" + item.id;
    assert.equal((await request(editor, itemPath, "PUT", write)).status, 409);
    assert.equal((await request(editor, sharedPath + "/members", "PUT", { subject: "shared-viewer", role: "editor" })).status, 403);

    const incidentId = randomUUID();
    const { value: incidentVault } = await request(owner, sharedPath);
    const incidentKey = await unlockKey(shared.id, incidentVault.key, shared.code);
    const incidentRecord = reconcileValidatedIncident(null, shared.id,
      { source: "synthetic-source", notice: "shared-notice", revision: 1,
        reportedOn: "2026-12-01", host: "example.test", state: "active", types: ["credentials"] },
      [{ itemId: item.id, itemVersion: 2, origin: "https://example.test", relationship: "affected" }]).record;
    const incidentPath = sharedPath + "/incidents/" + incidentId;
    const incidentWrite = { item: item.id, expectedItemVersion: 2,
      keyGeneration: incidentVault.keyGeneration };
    assert.equal((await request(owner, incidentPath, "PUT", { ...incidentWrite, expectedVersion: 0,
      sealed: await sealIncidentRecord(incidentKey, shared.id, incidentId, 1, incidentRecord) })).status, 200);
    const updatedIncident = changeIncidentInbox(incidentRecord, { kind: "read" });
    assert.equal((await request(owner, incidentPath, "PUT", { ...incidentWrite, expectedVersion: 1,
      sealed: await sealIncidentRecord(incidentKey, shared.id, incidentId, 2, updatedIncident) })).status, 200);
    await activate(owner, owner.locator("#incidents summary"));
    await activate(owner, owner.getByRole("button", { name: "Load incident history" }));
    await owner.locator("#incident-history").getByText("example.test").waitFor();
    await activate(owner, owner.getByRole("button", { name: "Load source updates" }));
    await owner.getByText("Complete source update history for this incident.").waitFor();

    const viewer = await signIn("shared-viewer");
    await openSharedVault(viewer, shared);
    await activate(viewer, viewer.getByRole("button", { name: editedTitle, exact: true }));
    assert.equal(await viewer.locator("#edit").isVisible(), false);
    await activate(viewer, viewer.getByRole("button", { name: "Reveal password", exact: true }));
    await viewer.locator("#secret").waitFor();
    assert.equal(await viewer.locator("#revealed").textContent(), sharedPassword);
    assert.equal((await request(viewer, itemPath, "PUT", { ...write, expectedVersion: 2 })).status, 403);
    assert.equal((await request(viewer, "/v1/travel/personal", "PUT", { enabled: true })).status, 200);
    assert.equal((await request(viewer, sharedPath + "/items")).status, 423);
    assert.equal((await request(viewer, "/v1/travel/personal", "PUT", { enabled: false })).status, 200);

    const guest = await signIn("shared-guest", true);
    assert.equal(await guest.getByRole("link", { name: "Personal vault" }).isVisible(), false);
    assert.deepEqual((await request(guest, route)).value, [{ id: shared.id, role: "guest" }]);
    for (const url of ["/v1/vault", "/v1/recovery-requests", "/v1/travel/managed", unrelatedPath, unrelatedPath + "/items"]) {
      assert.equal((await request(guest, url)).status, 403);
    }
    const { value: { key: wrappedKey } } = await request(owner, sharedPath);
    assert.equal((await request(guest, route + "/" + crypto.randomUUID(), "PUT", wrappedKey)).status, 403);
    await openSharedVault(guest, shared);
    await activate(guest, guest.getByRole("button", { name: editedTitle, exact: true }));
    await activate(guest, guest.getByRole("button", { name: "Reveal password", exact: true }));
    await guest.locator("#secret").waitFor();
    assert.equal(await guest.locator("#revealed").textContent(), sharedPassword);
    assert.equal((await request(guest, itemPath, "PUT", { ...write, expectedVersion: 2 })).status, 403);
    await activate(guest, guest.locator("#incidents summary"));
    await activate(guest, guest.getByRole("button", { name: "Load incident history" }));
    await guest.locator("#incident-history").getByText("example.test").waitFor();
    await scan(guest, "shared guest login");

    let capturedReply;
    const captured = new Promise(resolve => { capturedReply = resolve; });
    let releaseReply;
    const heldReply = new Promise(resolve => { releaseReply = resolve; });
    await guest.route("**" + sharedPath + "/incidents", async route => {
      const response = await route.fetch();
      assert.equal(response.status(), 200);
      capturedReply();
      await heldReply;
      await route.fulfill({ response });
    });
    await guest.getByRole("button", { name: "Load incident history" }).click();
    await captured;

    const foreign = await signIn("shared-foreign");
    assert.deepEqual((await request(foreign, route)).value, []);
    assert.equal((await request(foreign, sharedPath)).status, 403);
    assert.equal((await request(foreign, sharedPath + "/items")).status, 403);

    const removed = owner.getByRole("button", { name: "Remove shared-guest", exact: true });
    owner.once("dialog", dialog => { void dialog.accept(); });
    await activate(owner, removed);
    await owner.getByText("Member access removed.").waitFor();
    releaseReply();
    await guest.getByText("Shared vault locked because access could not be confirmed.").waitFor({ timeout: 5000 });
    assert.equal(await guest.locator("#revealed").textContent(), "");
    assert.equal(await guest.locator("#incident-history").innerText(), "");
    assert.deepEqual((await request(guest, route)).value, []);
    assert.equal((await request(guest, sharedPath)).status, 403);
    assert.equal((await request(guest, sharedPath + "/items")).status, 403);
    assert.equal((await request(guest, incidentPath + "/revisions/0")).status, 403);

    const snapshotPath = join(dirname(dbPath), "shared-storage-snapshot.sqlite");
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const count = db.prepare(`
        SELECT COUNT(*) FROM shared_vault_audit WHERE action = ? AND actor = ? AND vault = ? AND status = ?
      `);
      const event = (action, actor, id, status) => Object.values(count.get(action, actor, id, status))[0];
      assert.equal(event("set_shared_member", "shared-owner", shared.id, 200), 3);
      assert.equal(event("write_shared_item", "shared-editor", shared.id, 201), 1);
      assert.equal(event("write_shared_item", "shared-viewer", shared.id, 403), 1);
      assert.equal(event("write_shared_item", "shared-guest", shared.id, 403), 1);
      assert.equal(event("remove_shared_member", "shared-owner", shared.id, 200), 1);
      assert.equal(event("list_shared_items", "shared-guest", shared.id, 403), 1);
      const removal = db.prepare("SELECT target FROM shared_vault_audit WHERE action = 'remove_shared_member'").get();
      assert.equal(removal.target, "shared-guest");
      assert.deepEqual(db.prepare(`
        SELECT target, role FROM shared_vault_audit WHERE action = 'set_shared_member' AND status = 200 ORDER BY target
      `).all().map(row => [row.target, row.role]), [
        ["shared-editor", "editor"], ["shared-guest", "guest"], ["shared-viewer", "viewer"],
      ]);
      assert.ok(await backup(db, snapshotPath) > 0);
    } finally {
      db.close();
    }

    const snapshot = new DatabaseSync(snapshotPath, { readOnly: true });
    try {
      assert.equal(snapshot.prepare("PRAGMA quick_check").get().quick_check, "ok");
      const storedKey = JSON.parse(snapshot.prepare("SELECT key FROM shared_vaults WHERE id = ?").get(shared.id).key);
      const row = snapshot.prepare("SELECT version, envelope FROM shared_vault_items WHERE vault = ? AND id = ?")
        .get(shared.id, item.id);
      assert.deepEqual(storedKey, wrappedKey);
      assert.equal(row.version, 2);
      const revision = { version: row.version, envelope: JSON.parse(row.envelope) };
      assert.deepEqual(revision.envelope, item.envelope);
      await assert.rejects(unlockKey(shared.id, storedKey, unrelated.code));
      const key = await unlockKey(shared.id, storedKey, shared.code);
      assert.equal(key.extractable, false);
      assert.equal((await openItemSummary(key, shared.id, item.id, revision)).title, editedTitle);
      assert.ok((await openItemSecret(key, shared.id, item.id, revision, "login")).password === sharedPassword);
      await assert.rejects(openItemSummary(key, unrelated.id, item.id, revision));
      await assert.rejects(openItemSummary(key, shared.id, crypto.randomUUID(), revision));
      await assert.rejects(openItemSummary(key, shared.id, item.id, { ...revision, version: 1 }));
      await assert.rejects(openItemSecret(key, shared.id, item.id, {
        ...revision, envelope: { ...revision.envelope, secret: revision.envelope.summary },
      }, "login"));

      const raw = await openFixtureKey(shared.id, storedKey, shared.code);
      try {
        const protectedValues = [shared.code, unrelated.code, sharedPassword, firstTitle, editedTitle,
          raw, raw.toString("hex"), raw.toString("base64"), raw.toString("base64url")];
        for (const [label, path] of [["database", dbPath], ["write-ahead log", dbPath + "-wal"], ["backup", snapshotPath]]) {
          const bytes = await readFile(path);
          assert.ok(protectedValues.every(value => !bytes.includes(value)), "shared vault data leaked into " + label);
        }
      } finally {
        raw.fill(0);
      }
    } finally {
      snapshot.close();
    }

    await owner.locator("#rotation-needed").waitFor();
    assert.equal(await owner.getByRole("button", { name: "New shared login" }).isVisible(), false);
    const oldKey = await unlockKey(shared.id, wrappedKey, shared.code);
    const oldWrite = { ...write, expectedVersion: item.version, keyGeneration: 1 };
    // Wait until this member has observed the removal epoch before checking an old-key read.
    await editor.locator("#rotation-needed").waitFor({ timeout: 20_000 });
    await activate(editor, editor.getByRole("button", { name: editedTitle, exact: true }));
    await activate(editor, editor.getByRole("button", { name: "Reveal password", exact: true }));
    await editor.locator("#secret").waitFor();
    assert.ok(await editor.locator("#revealed").textContent() === sharedPassword);
    assert.equal((await request(editor, itemPath, "PUT", oldWrite)).status, 409);
    const { value: held } = await request(owner, sharedPath);
    const rotationPin = { expectedKeyGeneration: held.keyGeneration,
      expectedRotationEpoch: held.rotationEpoch };
    const prepared = await createKey(shared.id, randomBytes(32).toString("base64url"));
    const { value: { stageKeyDigest } } = await request(owner, sharedPath + "/rotation/start", "POST", {
      ...rotationPin, salt: prepared.salt, wrapped: prepared.wrapped,
    });
    assert.equal((await request(editor, sharedPath + "/rotation/reset", "POST",
      { ...rotationPin, stageKeyDigest })).status, 403);
    assert.equal((await request(owner, sharedPath + "/rotation/reset", "POST", {
      ...rotationPin, expectedRotationEpoch: held.rotationEpoch - 1, stageKeyDigest,
    })).status, 409);
    assert.equal((await request(owner, sharedPath + "/rotation/reset", "POST",
      { ...rotationPin, stageKeyDigest })).status, 200);
    await activate(owner, owner.locator("#rotation summary"));
    await activate(owner, owner.getByRole("button", { name: "Generate replacement code" }));
    const replacement = await owner.locator("#replacement-code").inputValue();
    assert.ok(replacement && replacement !== shared.code);
    assert.equal(await owner.getByRole("button", { name: "Rotate key", exact: true }).isEnabled(), false);
    await owner.locator("#replacement-saved").check();
    await activate(owner, owner.getByRole("button", { name: "Rotate key", exact: true }));
    await owner.getByText("Shared vault key rotated. Share the saved replacement code with current members.").waitFor();
    const { value: newState } = await request(owner, sharedPath);
    assert.equal(newState.keyGeneration, 2);
    assert.equal(newState.rotationRequired, false);
    assert.equal(await owner.locator("#replacement-code").inputValue(), "");
    await assert.rejects(unlockKey(shared.id, newState.key, shared.code));
    const newKey = await unlockKey(shared.id, newState.key, replacement);
    const { value: [rotated] } = await request(owner, sharedPath + "/items");
    assert.equal(rotated.id, item.id);
    assert.equal(rotated.version, item.version);
    await assert.rejects(openItemSummary(oldKey, shared.id, item.id, rotated));
    await assert.rejects(openItemSecret(oldKey, shared.id, item.id, rotated, "login"));
    assert.equal((await openItemSummary(newKey, shared.id, item.id, rotated)).title, editedTitle);
    assert.ok((await openItemSecret(newKey, shared.id, item.id, rotated, "login")).password === sharedPassword);
    const { value: [rotatedCase] } = await request(owner, sharedPath + "/incidents");
    assert.equal(rotatedCase.id, incidentId);
    assert.equal(rotatedCase.version, 2);
    assert.deepEqual(await openIncidentRecord(newKey, shared.id, incidentId, 2, rotatedCase.sealed), updatedIncident);
    await assert.rejects(openIncidentRecord(oldKey, shared.id, incidentId, 2, rotatedCase.sealed));
    const { value: archivedCase } = await request(owner, incidentPath + "/revisions/0");
    assert.equal(archivedCase.revisions.length, 1);
    assert.deepEqual(await openIncidentRecord(newKey, shared.id, incidentId, 1,
      archivedCase.revisions[0].sealed), incidentRecord);
    await assert.rejects(openIncidentRecord(oldKey, shared.id, incidentId, 1,
      archivedCase.revisions[0].sealed));
    assert.equal((await request(editor, itemPath, "PUT", oldWrite)).status, 409);
    assert.equal((await request(guest, sharedPath)).status, 403);
    assert.equal(await owner.getByRole("button", { name: "New shared login" }).isVisible(), true);

    await editor.locator("#refresh-items").evaluate(button => {
      if (button.offsetParent) button.click();
    });
    await editor.getByText("The shared vault key changed. Unlock with the replacement code.").waitFor();
    assert.equal(await editor.locator("#revealed").textContent(), "");
    assert.equal(await editor.locator("#unlocked").isVisible(), false);
    await editor.getByLabel("Shared vault", { exact: true }).selectOption(shared.id);
    await enterText(editor, editor.getByLabel("Shared vault unlock code", { exact: true }), shared.code);
    await activate(editor, editor.getByRole("button", { name: "Unlock shared vault", exact: true }));
    await editor.getByText("Could not unlock the shared vault. Check its unlock code.").waitFor();
    assert.equal(await editor.locator("#unlocked").isVisible(), false);

    await openSharedVault(editor, { id: shared.id, code: replacement });
    await activate(editor, editor.getByRole("button", { name: editedTitle, exact: true }));
    await activate(editor, editor.getByRole("button", { name: "Edit shared login" }));
    const postRotationTitle = "Shared login edited after rotation";
    await enterText(editor, editor.getByLabel("Title", { exact: true }), postRotationTitle);
    await activate(editor, editor.getByRole("button", { name: "Save shared login", exact: true }));
    await editor.getByText("Shared login saved.").waitFor();
    const { value: [updated] } = await request(owner, sharedPath + "/items");
    assert.equal(updated.id, item.id);
    assert.equal(updated.version, rotated.version + 1);
    await assert.rejects(openItemSummary(oldKey, shared.id, item.id, updated));
    await assert.rejects(openItemSecret(oldKey, shared.id, item.id, updated, "login"));
    assert.equal((await openItemSummary(newKey, shared.id, item.id, updated)).title, postRotationTitle);
    assert.ok((await openItemSecret(newKey, shared.id, item.id, updated, "login")).password === sharedPassword);
    assert.equal((await request(guest, sharedPath + "/items")).status, 403);

    const personal = await owner.context().newPage();
    await personal.goto(origin);
    await unlock(personal, true);
    await activate(personal, personal.getByRole("button", { name: "New item", exact: true }));
    await enterText(personal, personal.locator("#title"), title);
    await enterText(personal, personal.locator("#item-field-password"), password);
    await activate(personal, personal.getByRole("button", { name: "Save item", exact: true }));
    await personal.getByRole("heading", { name: title, exact: true }).waitFor();

    const offline = await createOfflineDraft(owner.context());
    const beforeSignOut = await readCachedVault(offline);
    assert.equal(Number.isSafeInteger(beforeSignOut.checkedAt), true);
    assert.equal(beforeSignOut.drafts.length, 1);
    await offline.close();
    await owner.context().setOffline(false);
    await activate(owner, owner.getByRole("button", { name: "Sign out", exact: true }));
    await owner.getByText("Signed out of openPass.", { exact: true }).waitFor();
    await personal.getByRole("link", { name: "Sign in", exact: true }).waitFor();
    const afterSignOut = await readCachedVault(personal);
    assert.equal(afterSignOut.checkedAt, null);
    assert.deepEqual(afterSignOut.drafts, beforeSignOut.drafts);

    await owner.context().setOffline(true);
    const reopened = await owner.context().newPage();
    await reopened.goto(origin + "/offline/");
    await reopened.getByText("Connect and sign in to enable or renew offline access.", { exact: true }).waitFor();
    assert.equal(await reopened.locator("#offline-unlock").isVisible(), false);
  } finally {
    await browser.close();
  }
}

const sharedLoginSite = "https://share-fixture.example.test";

async function verifyItemLinks(t, { issuer, now, dbPath, setClock }, outage) {
  const browser = await launchTestBrowser(t, offlineBrowser);
  const originalTitle = "Item link fixture login";
  const laterTitle = "Updated item link fixture";
  const originalPassword = randomBytes(24).toString("base64url");
  const revisedPassword = randomBytes(24).toString("base64url");
  const sharePath = "/v1/item-links/";
  const recipient = "item-link-recipient";
  const ownerSubject = "item-link-owner";
  const denial = "This link is unavailable for your account. It may have expired or been revoked.";

  async function newProfile(device) {
    const context = await browser.newContext({ ...device, ignoreHTTPSErrors: true });
    context.setDefaultTimeout(offlineBrowser === "firefox" ? 15_000 : 8000);
    return context;
  }

  async function signIn(subject, context) {
    issuer.setClaims({ sub: subject, acr: providerAcr, auth_time: now, exp: now + 1200 });
    const page = await context.newPage();
    await page.goto(origin);
    await activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
    await activate(page, page.getByRole("button", { name: "Account menu", exact: true }));
    await activate(page, page.getByRole("button", { name: "Vaults", exact: true }));
    await page.getByRole("link", { name: "Shared vaults", exact: true }).waitFor();
    await page.keyboard.press("Escape");
    return page;
  }

  async function request(page, path, method = "GET", payload) {
    return page.evaluate(async ({ path, method, payload }) => {
      const { csrf } = await (await fetch("/v1/session")).json();
      const headers = method === "GET" ? {} : { "content-type": "application/json", "x-csrf-token": csrf };
      const reply = await fetch(path, { method, headers, body: payload === undefined ? undefined : JSON.stringify(payload) });
      return { status: reply.status, value: await reply.json() };
    }, { path, method, payload });
  }

  async function createLogin(page, title, password, website) {
    await activate(page, page.getByRole("button", { name: "New item", exact: true }));
    await enterText(page, page.locator("#title"), title);
    await enterText(page, page.getByLabel("Website", { exact: true }), website);
    await enterText(page, page.locator("#item-field-username"), "synthetic-recipient-login");
    await enterText(page, page.locator("#item-field-password"), password);
    await activate(page, page.getByRole("button", { name: "Save item", exact: true }));
    await page.getByRole("heading", { name: title, exact: true }).waitFor();
  }

  async function createLink(page) {
    const panel = page.locator("#item-links");
    if (await panel.getAttribute("open") === null) {
      const history = panel.getByRole("list", { name: "Item link history", includeHidden: true });
      const before = await history.evaluateHandle(list => list.firstElementChild);
      try {
        await activate(page, panel.getByText("Item links", { exact: true }));
        // Opening the panel loads history and temporarily owns the vault's action lock.
        await page.waitForFunction(previous =>
          document.querySelector("#item-link-history").firstElementChild !== previous, before);
      } finally {
        await before.dispose();
      }
    }
    await enterText(page, page.getByLabel("Recipient account subject", { exact: true }), recipient);
    await page.getByLabel("Link expires in", { exact: true }).selectOption("300");
    await activate(page, page.getByRole("button", { name: "Create item link", exact: true }));
    const field = page.getByLabel("New item link", { exact: true });
    await field.waitFor();
    const url = await field.inputValue();
    const [id, code] = new URL(url).hash.slice(1).split(".");
    assert.ok(/^[A-Za-z0-9_-]{43}$/.test(code));
    return { url, id, code };
  }

  async function checkHidden(page, message = denial) {
    if (message) await page.getByText(message, { exact: true }).waitFor();
    assert.equal(await page.isVisible("#detail"), false);
    for (const field of ["title", "username", "website", "password"]) {
      assert.ok(await page.textContent("#" + field) === "", field + " must be cleared");
    }
  }

  async function followLink(page, link, expectedStatus) {
    await page.goto(link.url);
    await page.waitForFunction(() => !location.hash);
    await checkHidden(page, "");
    assert.equal(await page.textContent("#status"), "");
    const delivery = page.waitForResponse(origin + sharePath + link.id + "/open");
    await activate(page, page.getByRole("button", { name: "Reveal shared login" }));
    const response = await delivery;
    assert.equal(response.status(), expectedStatus);
    if (expectedStatus === 403) {
      await checkHidden(page);
      const denied = await request(page, sharePath + link.id + "/open", "POST", {});
      assert.equal(denied.status, 403);
      assert.equal(Object.hasOwn(denied.value, "sealed"), false);
      return;
    }
    await page.getByRole("heading", { name: laterTitle, exact: true }).waitFor();
    assert.equal(await page.textContent("#username"), "synthetic-recipient-login");
    assert.equal(await page.textContent("#website"), sharedLoginSite);
    assert.ok(await page.textContent("#password") === revisedPassword);
  }

  async function duringDelivery(page, link, interrupt) {
    const endpoint = origin + sharePath + link.id + "/open";
    const pending = Promise.withResolvers();
    await page.route(endpoint, route => pending.resolve(route), { times: 1 });
    await page.click("#open");
    const route = await pending.promise;
    const response = await route.fetch();
    assert.equal(response.status(), 200);
    try {
      await interrupt();
    } finally {
      const arrived = page.waitForResponse(endpoint);
      await route.fulfill({ response });
      await (await arrived).finished();
    }
  }

  async function checkLateDelivery(page, current, retired) {
    await page.click("#hide");
    await duringDelivery(page, current, () => followLink(page, retired, 403));
    await scan(page, "replacement link after delayed delivery");
    await checkHidden(page);
  }

  async function hiddenOnFocus(page) {
    return page.evaluate(() => {
      window.dispatchEvent(new Event("focus"));
      return document.querySelector("#detail").hidden;
    });
  }

  async function checkPhoneResume(link) {
    const phone = await newProfile(devices["Pixel 7"]);
    try {
      const page = await signIn(recipient, phone);
      const { value: { expires } } = await request(page, "/v1/session");
      // Simulate a recipient with less time on their session than on the link.
      await page.clock.install({ time: new Date(expires - 60_000) });
      await page.goto(link.url);
      await page.waitForFunction(() => !location.hash);
      await useInstalledAndroidDisplayMode(page);
      const reveal = page.getByRole("button", { name: "Reveal shared login" });
      const background = "Shared login hidden in the background.";
      const tapToReveal = async () => {
        await reveal.tap();
        await page.getByRole("heading", { name: laterTitle, exact: true }).waitFor();
        assert.ok(await page.textContent("#password") === revisedPassword);
      };
      await tapToReveal();
      await setBackground(page, true);
      await checkHidden(page, background);
      await setBackground(page, false);
      await checkHidden(page, background);
      await duringDelivery(page, link, () => setBackground(page, true));
      await setBackground(page, false);
      await scan(page, "shared login after mobile resume");
      await checkHidden(page, background);
      await tapToReveal();
      await page.clock.setSystemTime(expires);
      assert.equal(await hiddenOnFocus(page), true);
      await checkHidden(page);
      assert.equal((await request(page, sharePath + link.id)).status, 200);
      t.diagnostic("Emulated Android Home Screen cleared visible and pending shares on background and enforced the session deadline");
    } finally {
      await phone.close();
    }
  }

  async function checkLinkResume(context, link, expiry) {
    // One tab has already revealed the login. A second tab is waiting for
    // a real, authorized delivery. Simulate sleep without firing browser timers.
    setClock(expiry - 30_000);
    const shown = await context.newPage();
    await followLink(shown, link, 200);
    assert.equal(await hiddenOnFocus(shown), false);
    const waiting = await context.newPage();
    await waiting.goto(link.url);
    await waiting.waitForFunction(() => !location.hash);
    let clearedOnFocus;
    await duringDelivery(waiting, link, async () => {
      setClock(expiry - 1);
      assert.equal((await request(shown, sharePath + link.id)).status, 200);
      setClock(expiry);
      await shown.clock.setSystemTime(await shown.evaluate(() => Date.now() + 30_000));
      clearedOnFocus = await hiddenOnFocus(shown);
    });
    await waiting.waitForFunction(() => document.querySelector("#status").textContent ||
      !document.querySelector("#detail").hidden);
    assert.deepEqual({ clearedOnFocus, lateReplyHidden: !await waiting.isVisible("#detail") },
      { clearedOnFocus: true, lateReplyHidden: true });
    await checkHidden(shown);
    await checkHidden(waiting);
    await shown.close();
    await waiting.close();
    t.diagnostic("Link expiry on resume cleared a visible login and suppressed a delayed delivery");
  }

  async function restoreSource(owner, mode) {
    if (mode === "archive") {
      await owner.getByLabel("Show", { exact: true }).selectOption("archive");
      await activate(owner, owner.getByRole("button", { name: laterTitle, exact: true }));
    }
    await activate(owner, owner.getByRole("button", { name: "Restore item", exact: true }));
    if (mode === "archive") {
      await owner.getByText("Item restored from archive.", { exact: true }).waitFor();
      await owner.getByLabel("Show", { exact: true }).selectOption("items");
      await activate(owner, owner.getByRole("button", { name: laterTitle, exact: true }));
    }
    await owner.getByRole("heading", { name: laterTitle, exact: true }).waitFor();
  }

  async function checkRetirement(owner, receiving, history, mode) {
    const link = await createLink(owner);
    await followLink(receiving, link, 200);
    if (mode === "archive") {
      await activate(owner, owner.getByRole("button", { name: "Archive item", exact: true }));
      await owner.getByText("Item archived.", { exact: true }).waitFor();
    } else {
      owner.once("dialog", dialog => { void dialog.accept(); });
      await activate(owner, owner.getByRole("button", { name: "Move to trash", exact: true }));
      await owner.getByRole("heading", { name: "Deleted item", exact: true }).waitFor();
    }
    await receiving.clock.fastForward(15_000);
    await checkHidden(receiving);
    assert.equal((await request(receiving, sharePath + link.id + "/open", "POST", {})).status, 403);
    const readRecord = async () => (await request(owner, history)).value.find(row => row.id === link.id);
    const retired = await readRecord();
    assert.equal(retired.status, "revoked");
    assert.equal(retired.version, 2);
    assert.equal(retired.openCount, 1);
    assert.ok(Number.isFinite(retired.revokedAt));
    await restoreSource(owner, mode);
    await followLink(receiving, link, 403);
    assert.deepEqual(await readRecord(), retired);
    return link;
  }

  try {
    const owner = await signIn(ownerSubject, await newProfile());
    await unlock(owner, true);
    await createLogin(owner, originalTitle, originalPassword, sharedLoginSite);
    await outage?.verifyLookup(owner);
    const { value: { id: vault } } = await request(owner, "/v1/vault");
    const { value: [source] } = await request(owner, "/v1/vault/" + vault + "/items");
    const history = sharePath + "owned/" + source.id;
    const first = await createLink(owner);

    await activate(owner, owner.getByRole("button", { name: "Edit", exact: true }));
    await enterText(owner, owner.locator("#title"), laterTitle);
    await enterText(owner, owner.locator("#item-field-password"), revisedPassword);
    await activate(owner, owner.getByRole("button", { name: "Save item", exact: true }));
    await owner.getByRole("heading", { name: laterTitle, exact: true }).waitFor();
    assert.equal(await owner.getByLabel("New item link", { exact: true }).inputValue(), "");

    await createLogin(owner, "Another personal item", randomBytes(24).toString("base64url"), "https://example.test");
    const { value: rows } = await request(owner, "/v1/vault/" + vault + "/items");
    const otherHistory = sharePath + "owned/" + rows.find(row => row.id !== source.id).id;
    assert.deepEqual((await request(owner, otherHistory)).value, []);
    assert.equal((await request(owner, otherHistory + "/" + first.id, "DELETE")).status, 403);
    assert.equal((await request(owner, sharePath + first.id + "/open", "POST", {})).status, 403);

    const wrong = await signIn("item-link-other", await newProfile());
    const foreign = await signIn("item-link-foreign", await newProfile());
    for (const denied of [wrong, foreign]) {
      assert.equal((await request(denied, sharePath + first.id + "/open", "POST", {})).status, 403);
      assert.equal((await request(denied, history + "/" + first.id, "DELETE")).status, 403);
    }

    const recipientContext = await newProfile();
    const receiving = await recipientContext.newPage();
    await receiving.clock.install();
    const requests = [];
    recipientContext.on("request", outgoing => {
      const url = new URL(outgoing.url());
      requests.push(url.origin + url.pathname + url.search + " " + (outgoing.postData() ?? "") +
        " " + (outgoing.headers()["referer"] ?? ""));
    });
    await receiving.goto(first.url);
    await receiving.waitForFunction(() => !location.hash);
    await activate(receiving, receiving.getByRole("button", { name: "Reveal shared login" }));
    await receiving.getByText("Sign in with the receiving account, then return to this tab.").waitFor();
    issuer.setClaims({ sub: recipient, acr: providerAcr, auth_time: now, exp: now + 1200 });
    const openedTab = recipientContext.waitForEvent("page");
    await activate(receiving, receiving.getByRole("link", { name: "Sign in in a new tab" }));
    const login = await openedTab;
    await activate(login, login.getByRole("button", { name: "Account menu", exact: true }));
    await activate(login, login.getByRole("button", { name: "Vaults", exact: true }));
    await login.getByRole("link", { name: "Shared vaults", exact: true }).waitFor();
    await login.keyboard.press("Escape");
    await receiving.bringToFront();
    await activate(receiving, receiving.getByRole("button", { name: "Reveal shared login" }));
    await receiving.getByRole("heading", { name: originalTitle, exact: true }).waitFor();
    assert.ok(await receiving.locator("#password").textContent() === originalPassword);
    assert.equal(await receiving.locator("#website").textContent(), sharedLoginSite);
    await scan(receiving, "recipient item link");
    const { value: [record] } = await request(owner, history);
    assert.equal(record.recipient, recipient);
    assert.equal(record.version, 1);
    assert.equal(record.openCount, 1);
    assert.equal(Object.hasOwn(record, "sealed"), false);
    assert.ok(Number.isFinite(record.lastOpenedAt));

    await activate(owner, owner.getByRole("button", { name: laterTitle, exact: true }));
    await activate(owner, owner.getByText("Item links", { exact: true }));
    const revoke = owner.getByRole("button", { name: "Revoke link for " + recipient + " (" + first.id.slice(-8) + ")" });
    await revoke.waitFor();
    owner.once("dialog", dialog => { void dialog.accept(); });
    await activate(owner, revoke);
    await owner.getByText("Item link revoked.", { exact: true }).waitFor();
    assert.equal((await request(owner, history)).value[0].status, "revoked");
    assert.equal((await request(receiving, sharePath + first.id + "/open", "POST", {})).status, 403);
    await receiving.clock.fastForward(15_000);
    await checkHidden(receiving);

    const archived = await checkRetirement(owner, receiving, history, "archive");
    const trashed = await checkRetirement(owner, receiving, history, "trash");
    // Confirm that access still works with a new share of the restored revision.
    const expiring = await createLink(owner);
    const ownerHistory = owner.getByRole("list", { name: "Item link history" });
    await ownerHistory.getByText(/active · revision 4 ·/).waitFor();
    assert.equal(await ownerHistory.getByText(/revoked · revision 2 · .*deliveries 1$/).count(), 2);
    await followLink(receiving, expiring, 200);
    await receiving.goto(origin + "/share/#main");
    assert.ok(await receiving.textContent("#password") === revisedPassword);
    // A malformed replacement cannot leave the old fields or its reveal action.
    await receiving.goto(origin + "/share/#incomplete");
    await checkHidden(receiving, "Open the complete link provided by the sender.");
    assert.equal(await receiving.isVisible("#open"), false);
    await receiving.waitForFunction(() => !location.hash);
    await followLink(receiving, expiring, 200);
    await checkLateDelivery(receiving, expiring, archived);
    await followLink(receiving, expiring, 200);
    const { value: entries } = await request(owner, history);
    const current = entries.find(entry => entry.id === expiring.id);
    assert.equal(current.version, 4);
    assert.equal(current.openCount, 4);
    const expiry = current.expiresAt;
    if (offlineBrowser === "chromium" && !braveExecutable) await checkPhoneResume(expiring);
    await checkLinkResume(recipientContext, expiring, expiry);
    await receiving.clock.fastForward(15_000);
    await checkHidden(receiving);
    assert.equal((await request(receiving, sharePath + expiring.id + "/open", "POST", {})).status, 403);
    assert.equal((await request(owner, history)).value.find(row => row.id === expiring.id).status, "expired");

    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      assert.equal(db.prepare("SELECT COUNT(*) AS total FROM item_links WHERE sealed IS NOT NULL").get().total, 0);
      const audit = db.prepare("SELECT subject, action, status FROM vault_audit WHERE item = ?").all(first.id);
      for (const [subject, action, code] of [
        [ownerSubject, "create_item_link", 201], [recipient, "open_item_link", 200], [ownerSubject, "revoke_item_link", 200],
        ["item-link-other", "open_item_link", 403], [recipient, "open_item_link", 403],
      ]) assert.ok(audit.some(row => row.subject === subject && row.action === action && row.status === code));
      const persisted = JSON.stringify([db.prepare("SELECT * FROM item_links").all(), audit]);
      for (const value of [first.code, archived.code, trashed.code, expiring.code, originalTitle, originalPassword,
        laterTitle, revisedPassword, sharedLoginSite, "synthetic-recipient-login"]) {
        assert.ok(requests.every(entry => !entry.includes(value)));
        assert.equal(persisted.includes(value), false);
      }
    } finally {
      db.close();
    }
  } finally {
    setClock(undefined);
    await browser.close();
  }
}


async function openMigrationPanel(page) {
  if (await page.locator("#migration").getAttribute("open") === null) {
    await activate(page, page.getByText("Vault migration", { exact: true }));
  }
}

async function assertMigrationReport(page, expected, count) {
  await page.locator("#migration-result").getByText(expected, { exact: true }).waitFor();
  const rows = await page.getByRole("list", { name: "Migration outcomes" }).getByRole("listitem").allTextContents();
  assert.equal(rows.length, count);
  return rows;
}


testWithWalletUnavailable(walletClient + " migrates standalone records", "https://example.test",
  { timeout: 60_000 }, verifyMigration);

async function verifyMigration(t, outage) {
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const origin = "https://127.0.0.1:" + port;
  const directory = await mkdtemp(join(tmpdir(), "openpass-migration-"));
  const dbPath = join(directory, "vault.sqlite");
  const now = Math.floor(Date.now() / 1000);
  let issuer, vaultServer, browser, firstRequest;
  const transport = [];
  const unexpected = new Set();
  const password = randomBytes(24).toString("base64url");
  const x = randomBytes(20).toString("base64url");
  const csvSecret = 'fixture,"name"\r\n' + x;
  const replacementPassword = randomBytes(24).toString("base64url");
  const anchor = "Migration fixture login";
  const changed = "Migration fixture edited";
  const copied = { summary: { type: "login", title: anchor, username: "fixture@example.test", website: outage.website,
    passwordExpiresOn: "2030-12-31", tags: ["fixture", "migration"], favorite: true }, secret: { password } };
  const note = { summary: { type: "secure-note", title: "Migration note" }, secret: { note: "Synthetic note " + x } };
  const otp = { summary: { type: "one-time-code", title: "Migration OTP" },
    secret: { setupKey: "JBSWY3DPEHPK3PXP", algorithm: "SHA-1", digits: "6", period: "30" } };
  const archived = { summary: { type: "secure-note", title: "Migration archived note" }, secret: { note: "Archive fixture" } };
  const recovered = { summary: { type: "recovery-codes", title: "Interrupted recovery codes" },
    secret: { codes: "fixture-code-" + x + "\nfixture-second-code" } };
  const skipped = { summary: { type: "passkey", title: "Fixture passkey" }, secret: { privateKey: "synthetic-passkey-placeholder" } };
  const format = "openpass-vault-migration";
  const jsonFile = items => Buffer.from(JSON.stringify({ format, version: 1, items }));
  const csv = [
    "Title,Website,Username,Password,Favorite,Archived,Tags,Notes,Passkey",
    ['"CSV, fixture"', "https://csv.example.test", "csv-user", '"' + csvSecret.replaceAll('"', '""') + '"',
      "true", "false", '"fixture,csv"', "", ""].join(","),
    "Archived CSV,https://archive.example.test,archived,fixture-archived,false,true,,,",
    "CSV unsupported,https://notes.example.test,notes,fixture-notes,false,false,,Some notes,",
    "CSV passkey,https://passkey.example.test,passkey,,false,false,,,synthetic-passkey-csv",
  ].join("\r\n");
  const csvItem = { summary: { type: "login", title: "CSV, fixture", username: "csv-user", website: "https://csv.example.test",
    tags: ["fixture", "csv"], favorite: true }, secret: { password: csvSecret } };

  async function openVault(subject) {
    issuer.setClaims({ sub: subject, acr: providerAcr, auth_time: now, exp: now + 1200 });
    const context = await browser.newContext({ ignoreHTTPSErrors: true, acceptDownloads: true });
    context.setDefaultTimeout(8500);
    const allowed = new Set([origin, issuer.issuer]);
    await context.route(url => !allowed.has(url.origin), route => {
      unexpected.add(new URL(route.request().url()).origin);
      return route.abort();
    });
    const page = await context.newPage();
    page.on("request", request => {
      if (!/\/migration(?:\/(export|marker))?$/.test(new URL(request.url()).pathname)) return;
      const payload = request.postData();
      if (request.method() === "POST" && firstRequest === undefined) firstRequest = payload;
      if (payload) transport.push(payload);
    });
    await page.goto(origin);
    await activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
    await unlock(page, true);
    return page;
  }

  async function importFile(page, bytes, name = "fixture.json") {
    await openMigrationPanel(page);
    // Mixing getByLabel with the full axe scan crashed Playwright Firefox 159.
    // Check the native labels directly, keeping both inputs and the scan covered.
    for (const [id, label] of [["import-file", "Import file"], ["export-passphrase", "Verify vault passphrase"]]) {
      const labels = await page.locator("#" + id).evaluate(input => Array.from(input.labels, node => node.textContent.trim()));
      assert.deepEqual(labels, [label]);
    }
    await page.locator("#import-file").setInputFiles({
      name, mimeType: name.endsWith(".csv") ? "text/csv" : "application/json", buffer: bytes,
    });
    await activate(page, page.getByRole("button", { name: "Import vault records", exact: true }));
  }

  async function startExport(page, value = passphrase) {
    await openMigrationPanel(page);
    await enterText(page, page.locator("#export-passphrase"), value);
    await activate(page, page.getByRole("button", { name: "Download plaintext JSON", exact: true }));
  }

  async function exportFile(page) {
    const pending = page.waitForEvent("download");
    await startExport(page);
    const file = await pending;
    assert.equal(file.suggestedFilename(), "openpass-personal-vault.json");
    return JSON.parse(await readFile(await file.path(), "utf8"));
  }

  async function duringExport(page, view, update) {
    // Hold a real response while the owner changes the vault or locks it.
    const endpoint = "**/v1/vault/*/migration/" + view;
    const pending = Promise.withResolvers();
    await page.route(endpoint, route => pending.resolve(route), { times: 1 });
    await startExport(page);
    const intercepted = await pending.promise;
    const response = await intercepted.fetch();
    assert.equal(response.status(), 200);
    try {
      await update();
    } finally {
      const delivered = page.waitForResponse(endpoint);
      await intercepted.fulfill({ response });
      await (await delivered).finished();
      await page.bringToFront();
    }
  }

  async function changeDuringExport(page, update) {
    await duringExport(page, "export", update);
    await page.waitForFunction(() => document.querySelector("#migration-result").textContent ||
      document.querySelector("#status").textContent);
    assert.equal(await page.textContent("#migration-result"), "", "Stale items must not be exported");
    assert.equal(await page.textContent("#status"), "Vault contents changed. Review your items and try the export again.");
    assert.equal(await page.locator("#export-passphrase").inputValue(), "");
    assert.equal(await page.locator("#migration-report li").count(), 0);
  }

  async function checkImportedLogin(page, name) {
    await activate(page, page.getByRole("button", { name, exact: true }));
    await page.getByRole("heading", { name, exact: true }).waitFor();
    await outage.verifyLookup(page);
  }

  try {
    issuer = await startOidcIssuer(tls, origin + "/auth/callback", identities);
    vaultServer = createVaultServer({
      dbPath, tls, origin, oidc: { ...issuer, requiredAcrValues: [providerAcr] }, jwks: identities.operatorJwks,
      oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]), walletLookup: outage.adapter,
      accounts: [{ subject: "migration-owner", tenant: "synthetic-migration" },
        { subject: "migration-receiver", tenant: "synthetic-migration" }],
    });
    vaultServer.listen(port, "127.0.0.1");
    await once(vaultServer, "listening");
    browser = await launchTestBrowser(t, walletBrowser);
    const owner = await openVault("migration-owner");
    const { id: vault } = await owner.evaluate(async () => (await fetch("/v1/vault")).json());
    const route = "/v1/vault/" + vault + "/migration";
    const mixed = jsonFile([copied, note, otp, skipped, { summary: { type: "document", title: "Excluded file" },
      secret: { notes: "" } }, { summary: { type: "login", title: "Invalid" }, secret: {} }, copied, archived]);
    await importFile(owner, mixed);
    let outcomes = await assertMigrationReport(owner, "4 of 8 records imported.", 8);
    assert.match(outcomes[3], /openWallet/);
    assert.match(outcomes[4], /Unsupported/);
    assert.match(outcomes[5], /Invalid/);
    assert.match(outcomes[6], /Already imported/);
    await scan(owner, "migration import outcomes");

    await importFile(owner, Buffer.from(csv, "utf8"), "fixture.csv");
    outcomes = await assertMigrationReport(owner, "1 of 4 records imported.", 4);
    assert.match(outcomes[1], /Archived in the source/);
    assert.match(outcomes[2], /unsupported CSV fields/);
    assert.match(outcomes[3], /openWallet/);

    const target = "**" + route;
    await owner.route(target, async intercepted => {
      if (intercepted.request().method() !== "POST") return intercepted.continue();
      const committed = await intercepted.fetch();
      assert.equal(committed.status(), 201);
      await intercepted.abort("failed");
    });
    const interruption = jsonFile([recovered, skipped]);
    await importFile(owner, interruption);
    await owner.getByText("Could not confirm the import. Select the same file to retry.", { exact: true }).waitFor();
    outcomes = await assertMigrationReport(owner, "0 of 2 records imported.", 2);
    assert.match(outcomes[0], /unconfirmed/);
    await owner.unroute(target);
    await importFile(owner, interruption);
    outcomes = await assertMigrationReport(owner, "0 of 2 records imported.", 2);
    assert.match(outcomes[0], /Already imported/);
    await owner.getByRole("button", { name: recovered.summary.title, exact: true }).waitFor();

    const stale = await owner.evaluate(async ({ route, payload }) => {
      const { csrf } = await (await fetch("/v1/session")).json();
      return (await fetch(route, { method: "POST", headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" },
        body: payload })).status;
    }, { route, payload: firstRequest });
    assert.equal(stale, 409);

    let downloads = 0;
    owner.on("download", () => downloads++);
    await startExport(owner, "wrong-test-passphrase");
    await owner.getByText("Could not verify the vault passphrase.", { exact: true }).waitFor();
    assert.equal(downloads, 0);

    const peer = await owner.context().newPage();
    await peer.goto(origin);
    await unlock(peer);
    await checkImportedLogin(peer, anchor);
    await activate(peer, peer.getByRole("button", { name: "Edit", exact: true }));
    await enterText(peer, peer.locator("#title"), changed);
    await enterText(peer, peer.locator("#item-field-password"), replacementPassword);
    await owner.bringToFront();
    await changeDuringExport(owner, async () => {
      await peer.bringToFront();
      await activate(peer, peer.getByRole("button", { name: "Save item", exact: true }));
      await peer.getByRole("heading", { name: changed, exact: true }).waitFor();
    });
    assert.equal(downloads, 0);
    await importFile(owner, mixed);
    outcomes = await assertMigrationReport(owner, "0 of 8 records imported.", 8);
    assert.match(outcomes[0], /Already imported/);
    assert.equal(await owner.getByRole("button", { name: anchor, exact: true }).count(), 0);
    await changeDuringExport(owner, async () => {
      await peer.bringToFront();
      await activate(peer, peer.getByRole("button", { name: archived.summary.title, exact: true }));
      await activate(peer, peer.getByRole("button", { name: "Archive item", exact: true }));
      await peer.getByText("Item archived.", { exact: true }).waitFor();
    });
    await peer.close();
    assert.equal(downloads, 0);
    t.diagnostic("Concurrent edit and archive both blocked plaintext export");

    for (const interrupt of [route => route.abort("failed"), route => route.fulfill({ json: {} })]) {
      await owner.route(target + "/marker", interrupt, { times: 1 });
      await startExport(owner);
      await owner.getByText("Could not prepare the export. Check your connection and try again.", { exact: true }).waitFor();
      assert.equal(downloads, 0);
      assert.equal(await owner.textContent("#migration-result"), "");
      assert.equal(await owner.locator("#export-passphrase").inputValue(), "");
    }
    t.diagnostic("Lost final check and missing marker blocked plaintext export");

    await duringExport(owner, "marker", async () => {
      await activate(owner, owner.getByRole("button", { name: "Lock vault", exact: true }));
      await owner.locator("#locked").waitFor();
    });
    await unlock(owner);
    assert.equal(downloads, 0);
    assert.equal(await owner.textContent("#migration-result"), "");
    assert.equal(await owner.locator("#migration-report li").count(), 0);
    t.diagnostic("Lock before the final response prevented a download after unlock");

    const exported = await exportFile(owner);
    await assertMigrationReport(owner, "5 of 6 records exported.", 6);
    assert.equal(downloads, 1);
    assert.equal(exported.format, format);
    assert.equal(exported.version, 1);
    const edited = { summary: { ...copied.summary, title: changed }, secret: { password: replacementPassword } };
    const order = entries => [...entries].sort((a, b) => a.summary.title.localeCompare(b.summary.title));
    assert.deepEqual(order(exported.items), order([edited, note, otp, recovered, csvItem]));

    const receiver = await openVault("migration-receiver");
    const denied = await receiver.evaluate(async path => (await fetch(path)).status, route);
    assert.equal(denied, 403);
    await importFile(receiver, Buffer.from(JSON.stringify(exported)));
    await assertMigrationReport(receiver, "5 of 5 records imported.", 5);
    await checkImportedLogin(receiver, changed);
    const roundTrip = await exportFile(receiver);
    assert.deepEqual(order(roundTrip.items), order(exported.items));

    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const receipts = db.prepare("SELECT vault, sealed FROM migration_receipts").all();
      assert.equal(receipts.filter(row => row.vault === vault).length, 6);
      assert.equal(receipts.filter(row => row.vault !== vault).length, 5);
      const audit = db.prepare("SELECT action, status FROM vault_audit WHERE subject = 'migration-owner'").all();
      assert.ok(audit.some(row => row.action === "import_migration" && row.status === 409));
      const stored = JSON.stringify([receipts, db.prepare("SELECT envelope FROM revisions").all(), audit]);
      assert.deepEqual([...unexpected], [], "Migration must stay on the vault and identity provider");
      for (const secret of [passphrase, password, replacementPassword, x, skipped.secret.privateKey, "synthetic-passkey-csv"]) {
        assert.equal(stored.includes(secret), false);
        assert.ok(transport.every(payload => !payload.includes(secret)));
      }
    } finally {
      db.close();
    }

    await activate(owner, owner.getByRole("button", { name: "Lock vault", exact: true }));
    assert.equal(await owner.getByRole("list", { name: "Migration outcomes", includeHidden: true }).getByRole("listitem", { includeHidden: true }).count(), 0);
    assert.equal(await owner.locator("#export-passphrase").inputValue(), "");
  } finally {
    await browser?.close();
    if (vaultServer?.listening) await closeHttpsServer(vaultServer);
    await issuer?.close();
    await rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}


async function withAccessibilityVault(exercise, walletLookup) {
  const tempRoot = resolve(tmpdir());
  const directory = await mkdtemp(join(tempRoot, "openpass-v11-browser-"));
  assert.equal(dirname(resolve(directory)), tempRoot);
  let issuer;
  let vault;
  try {
    const tls = await createOidcTls();
    const identities = await createIdentityFixture();

    issuer = await startOidcIssuer(tls, origin + "/auth/callback", identities);
    const now = Math.floor(Date.now() / 1000);
    issuer.setClaims({ acr: providerAcr, auth_time: now, exp: now + 1200 });
    let testClock;
    const dbPath = join(directory, "vault.sqlite");
    vault = createVaultServer({
      dbPath, tls, origin, oidc: { ...issuer, requiredAcrValues: [providerAcr] }, jwks: identities.operatorJwks,
      oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
      clock: () => testClock ?? Date.now(), walletLookup,
      accounts: [{ subject: identities.ids.operatorSubject, tenant: "synthetic-accessibility" },
        { subject: "item-link-owner", tenant: "synthetic-item-links" },
        { subject: "item-link-recipient", tenant: "synthetic-item-links" },
        { subject: "item-link-other", tenant: "synthetic-item-links" },
        { subject: "item-link-foreign", tenant: "synthetic-other-item-links" },
        { subject: "household-member", tenant: "synthetic-household",
          recoveryScope: { kind: "household", id: "home", role: "member" } },
        { subject: "household-organizer", tenant: "synthetic-household",
          recoveryScope: { kind: "household", id: "home", role: "approver" } },
        { subject: "health-owner", tenant: "synthetic-health" },
        { subject: "shared-owner", tenant: "synthetic-sharing" },
        { subject: "shared-editor", tenant: "synthetic-sharing" },
        { subject: "shared-viewer", tenant: "synthetic-sharing" },
        { subject: "shared-guest", tenant: "synthetic-sharing", sharedGuest: true },
        { subject: "shared-foreign", tenant: "synthetic-other-sharing" },
        { subject: "travel-member", tenant: "synthetic-travel",
          managedTravel: { organization: "team", role: "member" } },
        { subject: "travel-administrator", tenant: "synthetic-travel",
          managedTravel: { organization: "team", role: "administrator" } }],
    });
    vault.listen(8443, "127.0.0.1");
    await once(vault, "listening");
    await exercise({ directory, dbPath, tls, issuer, now, setClock: value => { testClock = value; } });
  } finally {
    if (vault?.listening) await closeHttpsServer(vault);
    await issuer?.close();
    await rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

async function seedPersonalItem(page, name, website, username) {
  await page.click("#add");
  if (!website) await page.selectOption("#item-type", "secure-note");
  await page.fill("#title", name);
  if (website) {
    await page.fill("#item-field-username", username);
    await page.fill("#item-field-website", website);
    await page.fill("#item-field-password", password);
  } else {
    await page.fill("#item-field-note", password);
  }
  await page.getByRole("button", { name: "Save item", exact: true }).click();
  await page.locator("#item-title").getByText(name, { exact: true }).waitFor();
}

async function checkPersonalDirectory(popup, vault, site) {
  await popup.click("#profile-toggle");
  assert.equal(await popup.locator("#profile-name").innerText(), await vault.locator("#account-name").innerText());
  assert.deepEqual(await popup.locator("#profile-panel button").allTextContents(),
    ["Vaults", "Offline Mode", "Account", "Sign out"]);
  await scan(popup, "Personal account menu");
  await popup.keyboard.press("Escape");
  await assertFocus(popup.locator("#profile-toggle"));
  await popup.click("#search-all");
  const input = popup.locator("#query");
  await input.waitFor();
  await scan(popup, "Search Personal");
  const matches = popup.locator("#directory-items button");
  assert.equal(await matches.count(), 4);
  const visible = await popup.locator("#directory").innerText();
  assert.ok(!visible.includes(password) && !visible.includes("private-path"));
  assert.equal(await popup.isVisible("#fill"), false);
  for (const query of ["other.example", "outside@example.test", "Work login"]) {
    await input.fill(query);
    assert.equal(await matches.count(), 1);
    assert.match(await matches.innerText(), /Work login/);
  }
  await vault.click("#archive-item");
  await vault.getByText("Item archived.", { exact: true }).waitFor();
  await matches.click();
  await popup.getByText(/Could not open the item/).waitFor();
  await popup.click("#close-search");
  await popup.click("#search-all");
  await input.waitFor();
  assert.equal(await matches.count(), 3);
  await input.fill("notes for");
  await matches.click();
  await vault.locator("#item-title").getByText("Notes for travel").waitFor();
  assert.equal(await vault.locator("#protected-fields").innerText(), "");
  assert.equal(await site.locator("#secret").inputValue(), "");
  await popup.click("#close-search");
  assert.equal(await matches.count(), 0);
  assert.equal(await input.inputValue(), "");
}

async function checkInlineSelection(site, popup, worker) {
  await site.bringToFront();
  const menu = site.locator("[data-openpass-suggestions]");
  const icon = site.locator("[data-openpass-fill]");
  await icon.waitFor();
  const submit = await site.locator("button").boundingBox();
  assert.ok((await icon.boundingBox()).x >= submit.x + submit.width, "Leave the sign-in button available");
  await site.click("#account");
  await menu.waitFor();
  assert.equal(await menu.textContent(), "");
  const tree = await accessibilityTree(site);
  const options = tree.filter(node => node.role?.value === "button").map(node => node.name?.value);
  assert.ok(options.some(name => name.includes("ada@example.test")));
  assert.ok(options.some(name => name.includes("sam@example.test")));
  assert.ok(!options.some(name => name.includes("outside@example.test") || name.includes(password)));
  await site.keyboard.press("Escape");
  await menu.waitFor({ state: "hidden" });
  await site.click("#secret");
  await menu.waitFor();
  await site.locator("#secret").evaluate(field => field.toggleAttribute("readonly", true));
  await menu.waitFor({ state: "hidden" });
  await site.locator("#secret").evaluate(field => field.removeAttribute("readonly"));
  await icon.waitFor();
  await site.click("#secret");
  await menu.waitFor();
  await site.keyboard.press("ArrowDown");
  await site.keyboard.press("Enter");
  await menu.waitFor({ state: "hidden" });
  await popup.locator("#fill:enabled").waitFor();
  assert.equal(await worker.evaluate(() => globalThis.popupOpenRequests), 1);
  const chosen = await popup.innerText("#detail-username");
  assert.ok(["ada@example.test", "sam@example.test"].includes(chosen));
  assert.equal(await site.inputValue("#secret"), "");
  await popup.click("#fill");
  await popup.getByText("Login filled.", { exact: true }).waitFor();
  assert.equal(await site.inputValue("#account"), chosen);
  assert.ok(await site.inputValue("#secret") === password);
}

async function verifyPersonalToolbar({ directory, tls }) {
  const server = await startLoginSite(tls);
  let context;
  try {
    const address = "https://127.0.0.2:" + server.address().port;
    const extension = await isolatedExtension(directory);
    context = await chromium.launchPersistentContext(join(directory, "toolbar-profile"), {
      ...browserSource, headless: true, ignoreHTTPSErrors: true,
      args: ["--ignore-certificate-errors", "--disable-extensions-except=" + extension, "--load-extension=" + extension],
    });
    context.setDefaultTimeout(8500);
    const vault = context.pages()[0];
    await vault.goto(origin);
    await vault.locator("#sign-in-link").waitFor();
    const worker = context.serviceWorkers()[0] ?? await context.waitForEvent("serviceworker");
    const site = await context.newPage();
    await site.goto(address);
    const siteId = await worker.evaluate(async url => {
      const [site] = await chrome.tabs.query({ url });
      return globalThis.popupTestSite = site.id;
    }, site.url());
    const popup = await context.newPage();
    await popup.setViewportSize({ width: 480, height: 590 });
    await popup.goto(new URL("popup.html", worker.url()).href);
    const state = label => popup.locator("#state-label").getByText(label, { exact: true }).waitFor();
    await state("Signed out");
    await popup.click("#start");
    await vault.locator("#create-personal").waitFor();
    await state("Vault locked");
    assert.equal(context.pages().length, 3, "Reuse the signed-out vault tab");
    await unlock(vault, true);
    await state("Vault unlocked");
    await site.waitForFunction(() => document.visibilityState === "visible");
    assert.equal(await worker.evaluate(async id => (await chrome.tabs.get(id)).active, siteId), true);
    assert.equal(await site.inputValue("#secret"), "");
    await seedPersonalItem(vault, "Personal login", address, "ada@example.test");
    await seedPersonalItem(vault, "Team login", address, "sam@example.test");
    await seedPersonalItem(vault, "Notes for travel");
    await seedPersonalItem(vault, "Work login", "https://other.example/private-path", "outside@example.test");
    await checkPersonalDirectory(popup, vault, site);
    await popup.click("#approval");
    await popup.locator('#approval[aria-checked="true"]').waitFor();
    await checkInlineSelection(site, popup, worker);

    await popup.click("#search-all");
    await popup.locator("#query").waitFor();
    await popup.click("#lock");
    await state("Vault locked");
    assert.equal(await popup.locator("#directory-items button").count(), 0);
    assert.equal(await popup.isVisible("#search-all"), false);
    await popup.click("#start");
    await vault.waitForFunction(() => document.visibilityState === "visible");
    await site.goto(address + "/changed");
    await unlock(vault);
    await state("Vault unlocked");
    assert.equal(await worker.evaluate(async id => (await chrome.tabs.get(id)).active, siteId), false);
    await popup.click("#choose-vault");
    await vault.locator("#vaults-view[open]").waitFor();
    await vault.keyboard.press("Escape");
    await popup.click("#search-all");
    await popup.locator("#directory-items button").first().waitFor();
    await popup.click("#profile-toggle");
    await popup.click("#vaults");
    await vault.locator("#vaults-view[open]").waitFor();
    assert.equal(await popup.locator("#directory-items button").count(), 0);
    assert.equal(await popup.isVisible("#directory"), false);
    await vault.keyboard.press("Escape");
    const opened = context.waitForEvent("page");
    await popup.click("#profile-toggle");
    await popup.click("#offline");
    const offline = await opened;
    await offline.waitForURL(origin + "/offline/");
    await offline.close();
    await popup.click("#profile-toggle");
    await popup.click("#account-view");
    await vault.locator("#profile-view[open]").waitFor();
    await vault.keyboard.press("Escape");
    await popup.click("#profile-toggle");
    await popup.click("#sign-out");
    await state("Signed out");
    await vault.locator("#sign-in-link").waitFor();
    assert.equal(await popup.isVisible("#profile-toggle"), false);
    assert.equal(await popup.textContent("#profile-name"), "");
  } finally {
    await context?.close();
    await closeHttpsServer(server);
  }
}

test(chromiumClient + " Personal toolbar returns after sign-in, searches all items and confirms inline choices",
  { timeout: 100_000 }, async () => {
    await withAccessibilityVault(verifyPersonalToolbar);
  });

async function verifyPersonalWorkflows({ directory, tls }) {
  let site;
  let siblingSite;
  let context;
  try {
    site = await startLoginSite(tls);
    siblingSite = await startLoginSite(tls);
    const loginOrigin = "https://127.0.0.2:" + site.address().port;
    const otherOrigin = "https://127.0.0.2:" + siblingSite.address().port;
    const extension = await isolatedExtension(directory);
    context = await chromium.launchPersistentContext(join(directory, "profile"), {
      ...browserSource, headless: true, ignoreHTTPSErrors: true,
      args: ["--ignore-certificate-errors", "--disable-extensions-except=" + extension, "--load-extension=" + extension],
    });
    context.setDefaultTimeout(8000);
    const page = context.pages()[0] ?? await context.newPage();
    await verifyOnlineVault(page, loginOrigin);
    if (braveExecutable) {
      assert.equal(await page.evaluate(() => navigator.brave?.isBrave()), true, "Use the pinned Brave build");
    }
    await verifyFill(context, loginOrigin);
    await verifyLoginPopup(context, page, loginOrigin, otherOrigin);
    await verifyOfflineVault(context);
    const next = await verifyRotation(page);
    await verifyTrustedBrowsers(context, next);
    await verifyIdleLockAndSignOut(context, page, next);
    await verifyEmergencyRecovery(page, next);
  } finally {
    await context?.close();
    if (site?.listening) await closeHttpsServer(site);
    if (siblingSite?.listening) await closeHttpsServer(siblingSite);
  }
}

test(chromiumClient + " standalone vault supports accessible sign-in, lock, and item workflows", { timeout: 120_000 }, async () => {
  await withAccessibilityVault(verifyPersonalWorkflows);
});

test(chromiumClient + " standalone vault supports accessible recovery, travel, health and sharing", { timeout: 120_000 }, async () => {
  await withAccessibilityVault(async ({ issuer, now, dbPath }) => {
    await verifyScopedRecovery(issuer, now);
    await verifyTravel(issuer, now);
    await verifyCredentialHealth(issuer, now);
    await verifySharedVaults(issuer, now, dbPath);
  });
});

test(chromiumClient + " keeps incident history scoped to the unlocked Personal vault", { timeout: 60_000 }, async () => {
  await withAccessibilityVault(async ({ issuer, now }) => {
    const browser = await chromium.launch({ ...browserSource, headless: true,
      args: ["--ignore-certificate-errors"] });
    try {
      issuer.setClaims({ sub: "health-owner", acr: providerAcr, auth_time: now, exp: now + 1200 });
      const context = await browser.newContext({ ignoreHTTPSErrors: true });
      const page = await context.newPage();
      await page.goto(origin);
      assert.equal(await page.getByText("Security incident history", { exact: true }).isVisible(), false);
      await page.getByRole("link", { name: "Sign in", exact: true }).click();
      await unlock(page, true);
      await seedPersonalItem(page, "Incident fixture", "https://example.test", "owner@example.test");
      await page.evaluate(async secret => {
        const { unlockKey, sealIncidentRecord } = await import("/assets/crypto.mjs");
        const { reconcileValidatedIncident } = await import("/assets/incident-response.mjs");
        const session = await (await fetch("/v1/session")).json();
        const vault = await (await fetch("/v1/vault")).json();
        const item = (await (await fetch("/v1/vault/" + vault.id + "/items")).json())[0];
        const key = await unlockKey(vault.id, vault.key, secret);
        const report = { source: "Have I Been Pwned", notice: "synthetic-notice-1", revision: 1,
          reportedOn: "2026-12-01", host: "example.test", state: "active",
          types: ["credentials", "sessions"] };
        const match = { itemId: item.id, itemVersion: item.version,
          origin: "https://example.test", relationship: "affected" };
        const record = reconcileValidatedIncident(null, vault.id, report, [match]).record;
        const id = crypto.randomUUID();
        const sealed = await sealIncidentRecord(key, vault.id, id, 1, record);
        const response = await fetch("/v1/vault/" + vault.id + "/incidents/" + id, {
          method: "PUT", headers: { "x-csrf-token": session.csrf, "content-type": "application/json" },
          body: JSON.stringify({ expectedVersion: 0, sealed }),
        });
        if (!response.ok) throw new Error("Could not seed synthetic incident");
      }, passphrase);
      await page.getByText("Security incident history", { exact: true }).click();
      await page.getByRole("heading", { name: "example.test — new" }).waitFor();
      await page.getByText("Potentially affected accounts need review.", { exact: false }).waitFor();
      assert.equal(await page.getByRole("link", { name: "Source: Have I Been Pwned breach catalog" })
        .getAttribute("href"), "https://haveibeenpwned.com/PwnedWebsites");
      await page.getByRole("list", { name: "Current response steps for example.test" })
        .getByText("Change the password for Incident fixture — outstanding").waitFor();
      await page.getByRole("button", { name: "Mark read" }).click();
      await page.getByRole("button", { name: "Mark read" }).waitFor({ state: "detached" });
      await page.getByLabel("Reminder date for example.test").fill("2027-01-01");
      await page.getByRole("button", { name: "Set reminder" }).click();
      await page.getByRole("heading", { name: "example.test — deferred" }).waitFor();
      await page.getByRole("button", { name: "Refresh history" }).click();
      await page.getByRole("heading", { name: "example.test — deferred" }).waitFor();
      await page.getByRole("button", { name: "Clear reminder" }).click();
      await page.getByRole("heading", { name: "example.test — new" }).waitFor();
      await page.getByRole("button", { name: "Dismiss notice" }).click();
      await page.getByRole("heading", { name: "example.test — dismissed" }).waitFor();
      await page.getByRole("button", { name: "Refresh history" }).click();
      await page.getByRole("heading", { name: "example.test — dismissed" }).waitFor();
      await page.getByRole("button", { name: "Reopen notice" }).click();
      await page.getByRole("heading", { name: "example.test — new" }).waitFor();
      const checklist = page.getByRole("list", { name: "Current response steps for example.test" });
      const sessions = checklist.locator("li").filter({ hasText: "Review sessions for Incident fixture" });
      await sessions.getByRole("button", {
        name: "Confirm completed: Review sessions for Incident fixture at example.test",
      }).click();
      await page.getByRole("heading", { name: "example.test — in-progress" }).waitFor();
      await sessions.getByText("owner-reported (owner-confirmed)", { exact: false }).waitFor();
      await checklist.getByText("Change the password for Incident fixture — outstanding", { exact: false })
        .waitFor();
      await page.getByRole("button", { name: "Refresh history" }).click();
      await page.getByRole("heading", { name: "example.test — in-progress" }).waitFor();
      await page.getByRole("button", { name: "Open Incident fixture for manual password change" })
        .click();
      await page.getByRole("heading", { name: "Incident fixture" }).waitFor();
      const reviseNotice = async (revision, types) => {
        await page.evaluate(async ({ secret, revision, types }) => {
          const { unlockKey, openIncidentRecord, sealIncidentRecord } =
            await import("/assets/crypto.mjs");
          const { reconcileValidatedIncident } = await import("/assets/incident-response.mjs");
          const session = await (await fetch("/v1/session")).json();
          const vault = await (await fetch("/v1/vault")).json();
          const [row] = await (await fetch("/v1/vault/" + vault.id + "/incidents")).json();
          const key = await unlockKey(vault.id, vault.key, secret);
          const prior = await openIncidentRecord(key, vault.id, row.id, row.version, row.sealed);
          const report = { ...prior.report, revision,
            state: types.length ? "active" : "retracted", types };
          const next = reconcileValidatedIncident(prior, vault.id, report,
            types.length ? prior.matches : []).record;
          const sealed = await sealIncidentRecord(key, vault.id, row.id, row.version + 1, next);
          const response = await fetch("/v1/vault/" + vault.id + "/incidents/" + row.id, {
            method: "PUT", headers: { "x-csrf-token": session.csrf,
              "content-type": "application/json" },
            body: JSON.stringify({ expectedVersion: row.version, sealed }),
          });
          if (!response.ok) throw new Error("Could not revise synthetic incident");
        }, { secret: passphrase, revision, types });
        await page.getByRole("button", { name: "Refresh history" }).click();
      };
      await reviseNotice(2, ["credentials", "factors"]);
      await page.getByRole("heading", { name: "example.test — updated" }).waitFor();
      await page.getByText("Report revision 2. Reported categories: credentials, factors.")
        .waitFor();
      await checklist.getByText("Replace affected sign-in factors for Incident fixture — outstanding",
        { exact: false }).waitFor();
      await page.getByText("Earlier response steps (1)").click();
      await page.getByRole("list", { name: "Earlier response steps for example.test" })
        .getByText("Review sessions for a previously matched login at example.test — owner-reported",
          { exact: false }).waitFor();
      await page.getByRole("button", { name: "Mark read" }).click();
      await reviseNotice(3, []);
      await page.getByRole("heading", { name: "example.test — updated" }).waitFor();
      await page.getByText("The source retracted this notice.", { exact: false }).waitFor();
      await page.getByText("Report revision 3. Reported categories: none in the current notice.")
        .waitFor();
      assert.equal(await checklist.locator("li").count(), 0,
        "retraction retires current advice without erasing prior work");
      await page.getByText("Earlier response steps (4)").click();
      await page.getByRole("list", { name: "Earlier response steps for example.test" })
        .getByText("Review sessions for a previously matched login at example.test — owner-reported",
          { exact: false }).waitFor();
      await page.getByRole("button", { name: "Mark read" }).click();
      await page.getByRole("heading", { name: "example.test — retracted" }).waitFor();
      await page.getByRole("button", { name: "Lock vault", exact: true }).click();
      assert.equal(await page.locator("#incident-history-list").innerText(), "");
      assert.equal(await page.locator("#incident-history-status").innerText(), "");
      assert.equal(await page.getByText("example.test — new").count(), 0);
    } finally {
      await browser.close();
    }
  });
});

test(chromiumClient + " keeps same-site incident responses separate", { timeout: 60_000 }, async () => {
  await withAccessibilityVault(async ({ issuer, now }) => {
    const browser = await chromium.launch({ ...browserSource, headless: true,
      args: ["--ignore-certificate-errors"] });
    try {
      issuer.setClaims({ sub: "health-owner", acr: providerAcr, auth_time: now, exp: now + 1200 });
      const page = await browser.newPage({ ignoreHTTPSErrors: true });
      await page.goto(origin);
      await page.getByRole("link", { name: "Sign in", exact: true }).click();
      await unlock(page, true);
      await seedPersonalItem(page, "Incident fixture", "https://example.test", "owner@example.test");
      await page.evaluate(async () => {
        const vault = await (await fetch("/v1/vault")).json();
        const [item] = await (await fetch(`/v1/vault/${vault.id}/items`)).json();
        window.affectedItemId = item.id;
      });
      await seedPersonalItem(page, "Reuse fixture", "https://other.test", "owner@other.test");
      await page.evaluate(async secret => {
        const { unlockKey, sealIncidentRecord } = await import("/assets/crypto.mjs");
        const { reconcileValidatedIncident } = await import("/assets/incident-response.mjs");
        const session = await (await fetch("/v1/session")).json();
        const vault = await (await fetch("/v1/vault")).json();
        const items = await (await fetch(`/v1/vault/${vault.id}/items`)).json();
        const item = items.find(entry => entry.id === window.affectedItemId);
        const reusedItem = items.find(entry => entry.id !== window.affectedItemId);
        if (!item || !reusedItem || items.length !== 2) throw new Error("Invalid incident fixture items");
        const key = await unlockKey(vault.id, vault.key, secret);
        const match = { itemId: item.id, itemVersion: item.version,
          origin: "https://example.test", relationship: "affected" };
        for (const notice of ["synthetic-a", "synthetic-b"]) {
          const report = { source: "Have I Been Pwned", notice, revision: 1,
            reportedOn: "2026-12-01", host: "example.test", state: "active", types: ["credentials", "sessions"] };
          const reusedMatch = { itemId: reusedItem.id, itemVersion: reusedItem.version,
            origin: "https://other.test", relationship: "reused" };
          const record = reconcileValidatedIncident(null, vault.id, report, [match, reusedMatch]).record;
          const id = crypto.randomUUID();
          const sealed = await sealIncidentRecord(key, vault.id, id, 1, record);
          const response = await fetch(`/v1/vault/${vault.id}/incidents/${id}`, {
            method: "PUT", headers: { "x-csrf-token": session.csrf, "content-type": "application/json" },
            body: JSON.stringify({ expectedVersion: 0, sealed }),
          });
          if (!response.ok) throw new Error("Could not seed separate synthetic incidents");
        }
      }, passphrase);
      await page.getByText("Security incident history", { exact: true }).click();
      const rows = page.locator("#incident-history-list > li");
      const first = rows.filter({ hasText: "Source notice: synthetic-a." });
      const second = rows.filter({ hasText: "Source notice: synthetic-b." });
      await first.getByText("Review sessions for Incident fixture — outstanding", { exact: false }).waitFor();
      await second.getByText("Review sessions for Incident fixture — outstanding", { exact: false }).waitFor();
      assert.equal(await rows.count(), 2);
      await first.getByText(
        "Incident fixture (owner@example.test): saved service was matched to this report. This source has not confirmed account exposure.",
        { exact: true }).waitFor();
      await first.getByText(
        "Reuse fixture (owner@other.test): linked only by password reuse in this record; this login's service was not reported in this notice.",
        { exact: true }).waitFor();
      assert.match(await first.innerText(), /Reported 2026-12-01 by Have I Been Pwned/);
      const opened = await page.evaluate(async () => {
        const vault = await (await fetch("/v1/vault")).json();
        const [items, incidents] = await Promise.all([
          fetch(`/v1/vault/${vault.id}/items`).then(response => response.json()),
          fetch(`/v1/vault/${vault.id}/incidents`).then(response => response.json()),
        ]);
        return { itemVersions: items.map(item => item.version),
          incidentVersions: incidents.map(incident => incident.version).sort() };
      });
      assert.deepEqual(opened, { itemVersions: [1, 1], incidentVersions: [1, 1] },
        "opening a response checklist does not write the saved login or either incident");
      const guidedIncident = first.getByRole("list", {
        name: "Current response steps for example.test",
      }).locator("li").filter({ hasText: "Change the password for Incident fixture" });
      await guidedIncident.getByRole("button", { name: "Start guided website change" }).click();
      await first.getByText("Change the password for Incident fixture — pending", { exact: false })
        .waitFor();
      await first.getByText("Change the password for Reuse fixture — outstanding", { exact: false })
        .waitFor();
      const siteLink = first.getByRole("link", { name: "Open saved HTTPS site in a new tab" });
      assert.equal(await siteLink.getAttribute("href"), "https://example.test");
      assert.equal(await siteLink.getAttribute("target"), "_blank");
      assert.match(await siteLink.getAttribute("rel"), /noopener noreferrer/);
      assert.equal(await siteLink.getAttribute("referrerpolicy"), "no-referrer");
      const afterHandoff = await page.evaluate(async () => {
        const vault = await (await fetch("/v1/vault")).json();
        const [items, incidents] = await Promise.all([
          fetch(`/v1/vault/${vault.id}/items`).then(response => response.json()),
          fetch(`/v1/vault/${vault.id}/incidents`).then(response => response.json()),
        ]);
        return { itemVersions: items.map(item => item.version),
          incidentVersions: incidents.map(incident => incident.version).sort() };
      });
      assert.deepEqual(afterHandoff, { itemVersions: [1, 1], incidentVersions: [1, 2] },
        "starting one guided handoff writes only its encrypted pending case");
      await first.getByRole("button", { name: "I submitted, but the result is uncertain" }).click();
      await first.getByText("Website outcome: outcome uncertain", { exact: false }).waitFor();
      await first.getByRole("button", { name: "I checked the site and no change occurred" }).click();
      await first.getByText("Change the password for Incident fixture — outstanding",
        { exact: false }).waitFor();
      await first.getByRole("button", {
        name: "Confirm completed: Review sessions for Incident fixture at example.test",
      }).click();
      await first.getByText("Review sessions for Incident fixture — owner-reported", { exact: false })
        .waitFor();
      await second.getByText("Review sessions for Incident fixture — outstanding", { exact: false })
        .waitFor();
      await page.getByRole("button", { name: "Refresh history" }).click();
      await second.getByText("Review sessions for Incident fixture — outstanding", { exact: false })
        .waitFor();
      await first.getByRole("button", { name: "Dismiss notice" }).click();
      await first.getByRole("button", { name: "Reopen notice" }).waitFor();
      await second.getByRole("button", { name: "Dismiss notice" }).click();
      await second.getByRole("button", { name: "Reopen notice" }).waitFor();
      await first.getByRole("button", { name: "Reopen notice" }).click();
      await first.getByRole("button", { name: "Dismiss notice" }).waitFor();
      await second.getByRole("button", { name: "Reopen notice" }).waitFor();
      await first.getByLabel("Reminder date for example.test").fill("2026-12-31");
      await first.getByRole("button", { name: "Set reminder" }).click();
      await first.getByRole("button", { name: "Clear reminder" }).waitFor();
      const saved = await page.evaluate(async secret => {
        const { unlockKey, openIncidentRecord } = await import("/assets/crypto.mjs");
        const vault = await (await fetch("/v1/vault")).json();
        const key = await unlockKey(vault.id, vault.key, secret);
        const rows = await (await fetch(`/v1/vault/${vault.id}/incidents`)).json();
        const records = await Promise.all(rows.map(async row => {
          const record = await openIncidentRecord(key, vault.id, row.id, row.version, row.sealed);
          return { notice: record.report.notice, version: row.version, inbox: record.inbox,
            sessions: record.actions.find(step => step.kind === "review-sessions")?.state };
        }));
        return records.sort((a, b) => a.notice.localeCompare(b.notice));
      }, passphrase);
      assert.deepEqual(saved, [
        { notice: "synthetic-a", version: 8, sessions: "owner-reported",
          inbox: { read: true, dismissed: false, reminderOn: "2026-12-31", updated: false } },
        { notice: "synthetic-b", version: 2, sessions: "outstanding",
          inbox: { read: true, dismissed: true, reminderOn: null, updated: false } },
      ]);
      await guidedIncident.getByRole("button", { name: "Start guided website change" }).click();
      await first.getByRole("button", { name: "I submitted and confirmed the new password works" }).click();
      await first.getByRole("button", { name: "Open saved login to update" }).click();
      await page.getByRole("button", { name: "Edit", exact: true }).click();
      await page.locator("#item-field-password").fill(password + "-updated");
      await page.getByRole("button", { name: "Save item", exact: true }).click();
      await first.getByRole("button", { name: "I checked the saved password at the site" }).click();
      await first.getByText("Change the password for Incident fixture — owner-reported",
        { exact: false }).waitFor();
      await second.getByText("Change the password for a login that needs rechecking — outstanding",
        { exact: false }).waitFor();
      const afterGuided = await page.evaluate(async secret => {
        const { unlockKey, openIncidentRecord } = await import("/assets/crypto.mjs");
        const vault = await (await fetch("/v1/vault")).json();
        const key = await unlockKey(vault.id, vault.key, secret);
        const [items, rows] = await Promise.all([
          fetch("/v1/vault/" + vault.id + "/items").then(response => response.json()),
          fetch("/v1/vault/" + vault.id + "/incidents").then(response => response.json()),
        ]);
        const records = await Promise.all(rows.map(async row =>
          openIncidentRecord(key, vault.id, row.id, row.version, row.sealed)));
        return { itemVersions: items.map(item => item.version).sort(),
          passwords: records.map(record => ({
            notice: record.report.notice,
            state: record.actions.find(step => step.kind === "change-password" &&
              step.itemId === window.affectedItemId)?.state,
          })).sort((a, b) => a.notice.localeCompare(b.notice)) };
      }, passphrase);
      assert.deepEqual(afterGuided, { itemVersions: [1, 2], passwords: [
        { notice: "synthetic-a", state: "owner-reported" },
        { notice: "synthetic-b", state: "outstanding" },
      ] }, "one owner-reported guided change cannot credit another incident");
      await page.getByRole("button", { name: "Lock vault", exact: true }).click();
      assert.equal(await page.locator("#incident-history-list").innerText(), "");
    } finally {
      await browser.close();
    }
  });
});

test(chromiumClient + " qualifies the public HIBP catalog in a disposable Personal vault",
  { skip: process.env.OPENPASS_TEST_HIBP_LIVE !== "1", timeout: 120_000 }, async () => {
    const { fetchHibpCatalog } = await import("../../src/human-vault/web/hibp-catalog.mjs");
    const catalog = await fetchHibpCatalog();
    const counts = new Map();
    for (const notice of catalog.notices) counts.set(notice.host, (counts.get(notice.host) ?? 0) + 1);
    const eligible = catalog.notices.find(notice => notice.held === null && counts.get(notice.host) === 1);
    assert.ok(eligible, "The public catalog has no unambiguous eligible host for the synthetic login");
    assert.equal(counts.has("unmatched-openpass-qa.invalid"), false,
      "The unrelated synthetic login must be absent from the source catalog");

    await withAccessibilityVault(async ({ issuer, now }) => {
      const browser = await chromium.launch({ ...browserSource, headless: true,
        args: ["--ignore-certificate-errors"] });
      try {
        issuer.setClaims({ sub: "health-owner", acr: providerAcr, auth_time: now, exp: now + 1200 });
        const context = await browser.newContext({ ignoreHTTPSErrors: true });
        const requests = [];
        context.on("request", request => {
          if (request.url().startsWith("https://haveibeenpwned.com/")) requests.push(request);
        });
        const page = await context.newPage();
        await page.goto(origin);
        await page.getByRole("link", { name: "Sign in", exact: true }).click();
        await unlock(page, true);
        await seedPersonalItem(page, "First synthetic catalog login", `https://${eligible.host}/login`,
          "first-synthetic@example.test");
        await seedPersonalItem(page, "Second synthetic catalog login", `https://${eligible.host}/account`,
          "second-synthetic@example.test");
        await seedPersonalItem(page, "Unrelated synthetic login", "https://unmatched-openpass-qa.invalid/login",
          "unmatched-synthetic@example.test");
        await page.getByText("Security incident history", { exact: true }).click();
        await page.getByRole("button", { name: "Run full Personal audit" }).click();
        await page.getByText(/Full Personal audit complete\. 3 eligible logins checked, 0 skipped, 1 case updates/)
          .waitFor({ timeout: 60_000 });
        await page.getByRole("heading", { name: eligible.host + " — new" }).waitFor();
        const stored = await page.evaluate(async secret => {
          const { unlockKey, openBreachMonitoring, openIncidentRecord } =
            await import("/assets/crypto.mjs");
          const vault = await (await fetch("/v1/vault")).json();
          const incidents = await (await fetch(`/v1/vault/${vault.id}/incidents`)).json();
          const setting = await (await fetch(`/v1/vault/${vault.id}/breach-monitoring`)).json();
          const key = await unlockKey(vault.id, vault.key, secret);
          return { incidents, policy: await openBreachMonitoring(key, vault.id,
            setting.version, setting.sealed), record: await openIncidentRecord(key, vault.id,
            incidents[0].id, incidents[0].version, incidents[0].sealed) };
        }, passphrase);
        assert.equal(stored.incidents.length, 1);
        assert.deepEqual(stored.record.matches.map(match => [match.origin, match.relationship]),
          [[`https://${eligible.host}`, "affected"], [`https://${eligible.host}`, "affected"]]);
        assert.equal(new Set(stored.record.matches.map(match => match.itemId)).size, 2);
        assert.equal(JSON.stringify(stored.incidents).includes(eligible.host), false);
        assert.equal(JSON.stringify(stored.incidents).includes("first-synthetic@example.test"), false);
        assert.equal(JSON.stringify(stored.incidents).includes("second-synthetic@example.test"), false);
        assert.equal(JSON.stringify(stored.incidents).includes("unmatched-openpass-qa.invalid"), false);
        assert.equal(stored.policy.enabled, false);
        assert.equal(requests.length, 1);
        assert.equal(requests[0].url(), "https://haveibeenpwned.com/api/v3/breaches");
        assert.equal(requests[0].method(), "GET");
        const headers = await requests[0].allHeaders();
        assert.equal(headers.origin, origin);
        assert.equal(headers.cookie, undefined);
        assert.equal(headers.authorization, undefined);
        assert.equal(headers.referer, undefined);
      } finally {
        await browser.close();
      }
    });
  });

test(chromiumClient + " runs an explicit private HIBP audit without enabling monitoring", { timeout: 120_000 }, async () => {
  await withAccessibilityVault(async ({ issuer, now }) => {
    const browser = await chromium.launch({ ...browserSource, headless: true,
      args: ["--ignore-certificate-errors"] });
    try {
      issuer.setClaims({ sub: "health-owner", acr: providerAcr, auth_time: now, exp: now + 1200 });
      const context = await browser.newContext({ ignoreHTTPSErrors: true });
      const page = await context.newPage();
      const catalog = [{ Name: "Example", Title: "Example Service", Domain: "example.test",
        BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
        ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"],
        IsVerified: true, IsFabricated: false, IsSensitive: false,
        IsRetired: false, IsSpamList: false, IsMalware: false, IsStealerLog: false }];
      const sourceRequests = [];
      let sourceUnavailable = false;
      await page.route("https://haveibeenpwned.com/api/v3/breaches", route => {
        sourceRequests.push(route.request().url());
        if (sourceUnavailable) return route.abort("failed");
        return route.fulfill({ status: 200, contentType: "application/json",
          headers: { "access-control-allow-origin": "*" },
          body: JSON.stringify(catalog) });
      });
      await page.goto(origin);
      await page.getByRole("link", { name: "Sign in", exact: true }).click();
      await unlock(page, true);
      await seedPersonalItem(page, "Incident fixture", "https://example.test", "owner@example.test");
      await page.getByText("Security incident history", { exact: true }).click();
      await page.getByText("No reported incidents are stored for Personal.", { exact: false }).waitFor();
      await page.getByText("No full Personal audit recorded. Automatic monitoring is off.").waitFor();
      await page.getByRole("button", { name: "Run full Personal audit" }).click();
      await page.getByText(/Full Personal audit complete\. 1 eligible logins checked, 0 skipped, 1 case updates/)
        .waitFor();
      await page.waitForFunction(() => /All scopes were checked\. Final directory and inventory reconciliation is still required/
        .test(document.getElementById("incident-audit-status")?.textContent ?? ""));
      const progress = await page.evaluate(() => sessionStorage.getItem("openpass-account-hibp-progress-v1"));
      assert.ok(progress, "the same-tab account audit keeps navigation progress");
      assert.equal(JSON.parse(progress).checked.length, 1);
      assert.equal(progress.includes("example.test"), false, "scope progress contains no saved site");
      await page.getByRole("button", { name: "Check account-wide coverage" }).click();
      await page.getByText(/Current account-wide coverage verified for all authorized scopes/).waitFor();
      await page.getByRole("heading", { name: "example.test — new" }).waitFor();
      await page.getByText("Source update history (open to load)").click();
      await page.getByText("Source update history (1)").waitFor();
      await page.getByRole("list", { name: "Source updates for example.test" })
        .getByText(/reported — revision .*categories credentials/).waitFor();
      const savedAudit = await page.evaluate(async secret => {
        const { unlockKey, openBreachMonitoring } = await import("/assets/crypto.mjs");
        const vault = await (await fetch("/v1/vault")).json();
        const row = await (await fetch("/v1/vault/" + vault.id + "/breach-monitoring")).json();
        const key = await unlockKey(vault.id, vault.key, secret);
        return { version: row.version, ciphertext: JSON.stringify(row),
          policy: await openBreachMonitoring(key, vault.id, row.version, row.sealed) };
      }, passphrase);
      assert.equal(savedAudit.version, 1);
      assert.equal(savedAudit.policy.enabled, false, "manual audit must not enable monitoring");
      assert.equal(savedAudit.policy.lastAudit.complete, true);
      assert.equal(savedAudit.policy.lastAudit.covered, 1);
      assert.deepEqual(savedAudit.policy.lastAudit.coveredDomains, ["example.test"]);
      assert.equal(savedAudit.policy.lastCompleteAt, savedAudit.policy.lastAudit.at);
      assert.equal(savedAudit.ciphertext.includes("example.test"), false);
      await page.getByText(/Latest Personal audit complete.*Last complete audit:.*Automatic monitoring is off\./)
        .waitFor();
      await page.waitForFunction(() => document.getElementById("incident-coverage-status")
        ?.textContent?.includes("Covered domains in the latest audit: example.test"));
      await page.getByText(/encrypted receipt matches the current Personal inventory/).waitFor();
      assert.deepEqual(sourceRequests, ["https://haveibeenpwned.com/api/v3/breaches"]);
      await page.getByRole("button", { name: "Run full Personal audit" }).click();
      await page.getByText(/Full Personal audit complete\. 1 eligible logins checked, 0 skipped, 0 case updates/)
        .waitFor();
      assert.equal(sourceRequests.length, 1, "fresh public snapshot should be reused");
      const secondAudit = await page.evaluate(async secret => {
        const { unlockKey, openBreachMonitoring } = await import("/assets/crypto.mjs");
        const vault = await (await fetch("/v1/vault")).json();
        const row = await (await fetch("/v1/vault/" + vault.id + "/breach-monitoring")).json();
        const key = await unlockKey(vault.id, vault.key, secret);
        return { version: row.version,
          policy: await openBreachMonitoring(key, vault.id, row.version, row.sealed) };
      }, passphrase);
      assert.equal(secondAudit.version, 2);
      assert.equal(secondAudit.policy.enabled, false);
      assert.equal(secondAudit.policy.lastAudit.complete, true);
      const expirePublicSnapshot = () => page.evaluate(async () => {
        const cache = await caches.open("openpass-hibp-catalog-v1");
        const address = new URL("/.openpass/hibp-current", location.origin);
        const response = await cache.match(address.href);
        if (!response) throw new Error("Missing public catalog fixture");
        const snapshot = await response.json();
        snapshot.fetchedAt = new Date(Date.now() - 49 * 60 * 60 * 1000).toISOString();
        await cache.put(address.href, new Response(JSON.stringify(snapshot)));
      });
      await expirePublicSnapshot();
      sourceUnavailable = true;
      await page.getByRole("button", { name: "Run full Personal audit" }).click();
      await page.getByText(/Audit incomplete\. No new result was saved\. Last complete Personal audit: .*The public catalog could not be refreshed or validated/)
        .waitFor();
      const failedAudit = await page.evaluate(async secret => {
        const { unlockKey, openBreachMonitoring } = await import("/assets/crypto.mjs");
        const vault = await (await fetch("/v1/vault")).json();
        const row = await (await fetch("/v1/vault/" + vault.id + "/breach-monitoring")).json();
        const key = await unlockKey(vault.id, vault.key, secret);
        return { version: row.version,
          policy: await openBreachMonitoring(key, vault.id, row.version, row.sealed) };
      }, passphrase);
      assert.equal(failedAudit.version, secondAudit.version, "source failure cannot save a new audit");
      assert.equal(failedAudit.policy.lastCompleteAt, secondAudit.policy.lastCompleteAt);
      assert.equal(await page.getByRole("heading", { name: "example.test — new" }).count(), 1);
      sourceUnavailable = false;
      await page.getByRole("button", { name: "Run full Personal audit" }).click();
      await page.getByText(/Full Personal audit complete\. 1 eligible logins checked, 0 skipped, 0 case updates/)
        .waitFor();
      assert.equal(sourceRequests.length, 3, "retry fetches a current catalog after interruption");
      await page.getByRole("button", {
        name: "Confirm completed: Review account activity for Incident fixture at example.test",
      }).click();
      await page.getByRole("heading", { name: "example.test — in-progress" }).waitFor();
      catalog[0].DataClasses = ["Email addresses"];
      catalog[0].ModifiedDate = "2025-03-05T11:22:33Z";
      await expirePublicSnapshot();
      await page.getByRole("button", { name: "Run full Personal audit" }).click();
      await page.getByRole("heading", { name: "example.test — updated" }).waitFor();
      await page.getByText(/Report revision .*Reported categories: identity\./).waitFor();
      await page.getByText("Source update history (open to load)").click();
      await page.getByText("Source update history (2)").waitFor();
      await page.getByRole("list", { name: "Source updates for example.test" })
        .getByText(/corrected — revision .*categories identity/).waitFor();
      const currentSteps = page.getByRole("list", {
        name: "Current response steps for example.test",
      });
      await currentSteps.getByText("Review identity exposure — outstanding", { exact: false })
        .waitFor();
      await currentSteps.getByText("Review account activity for Incident fixture — owner-reported",
        { exact: false }).waitFor();
      await page.getByText("Earlier response steps (1)").click();
      await page.getByRole("list", { name: "Earlier response steps for example.test" })
        .getByText("Change the password for a previously matched login at example.test — outstanding",
          { exact: false }).waitFor();
      catalog[0].IsRetired = true;
      catalog[0].ModifiedDate = "2025-03-06T11:22:33Z";
      await expirePublicSnapshot();
      await page.getByRole("button", { name: "Run full Personal audit" }).click();
      await page.getByRole("heading", { name: "example.test — source needs review" }).waitFor();
      await page.getByText(/HIBP retired this catalog entry.*does not prove the breach was false/)
        .waitFor();
      await page.getByText("Source update history (open to load)").click();
      await page.getByText("Source update history (3)").waitFor();
      await page.getByRole("list", { name: "Source updates for example.test" })
        .getByText(/held — revision .*categories identity, reason retired/).waitFor();
      await page.getByText(/Latest Personal audit incomplete/).waitFor();
      await page.getByText(/Last complete covered domains: example\.test/).waitFor();
      catalog[0].IsRetired = false;
      catalog[0].ModifiedDate = "2025-03-07T11:22:33Z";
      await expirePublicSnapshot();
      await page.getByRole("button", { name: "Run full Personal audit" }).click();
      await page.getByRole("heading", { name: "example.test — updated" }).waitFor();
      await page.getByText("Source update history (open to load)").click();
      await page.getByText("Source update history (4)").waitFor();
      await page.getByRole("list", { name: "Source updates for example.test" })
        .getByText(/restored — revision .*categories identity/).waitFor();
      await page.getByText(/Latest Personal audit complete/).waitFor();
      assert.equal(sourceRequests.length, 6, "only stale public snapshots trigger a new fetch");
      await page.getByRole("button", { name: "Incident fixture", exact: true }).click();
      await page.getByRole("button", { name: "Archive item", exact: true }).click();
      await page.getByText("Item archived.", { exact: true }).waitFor();
      await page.getByRole("button", { name: "Refresh history" }).click();
      await page.getByText(/Current Personal coverage is pending; the earlier audit is historical/).waitFor();
      await page.getByRole("button", { name: "Check account-wide coverage" }).click();
      await page.getByText(/Account-wide coverage remains pending.*personal/).waitFor();
      await page.getByRole("button", { name: "Run full Personal audit" }).click();
      await page.getByRole("heading", { name: "example.test — no-current-match" }).waitFor();
      await page.getByText(/No saved login currently matches this report.*Earlier response work remains/)
        .waitFor();
      assert.equal(await page.getByRole("list", {
        name: "Current response steps for example.test",
      }).locator("li").count(), 0);
      assert.equal(sourceRequests.length, 6, "scope loss reuses the current public snapshot");
      await page.getByRole("button", { name: "Lock vault", exact: true }).click();
      assert.equal(await page.locator("#incident-audit-status").innerText(), "");
      assert.equal(await page.locator("#incident-coverage-status").innerText(), "");
      assert.equal(await page.locator("#incident-account-status").innerText(), "");
      assert.equal(await page.getByText("example.test — new").count(), 0);
      assert.equal(await page.getByText("Source update history (4)").count(), 0);
      await unlock(page);
      await page.getByText("Security incident history", { exact: true }).click();
      await page.getByText(/Latest Personal audit complete.*Last complete audit:.*Automatic monitoring is off\./)
        .waitFor();
      assert.equal(sourceRequests.length, 6, "unlock must not enable monitoring or fetch a catalog");
    } finally {
      await browser.close();
    }
  });
});

test(chromiumClient + " opts into local breach checks only while unlocked", { timeout: 60_000 }, async () => {
  await withAccessibilityVault(async ({ issuer, now }) => {
    const browser = await chromium.launch({ ...browserSource, headless: true,
      args: ["--ignore-certificate-errors"] });
    try {
      issuer.setClaims({ sub: "health-owner", acr: providerAcr, auth_time: now, exp: now + 1200 });
      const context = await browser.newContext({ ignoreHTTPSErrors: true });
      const page = await context.newPage();
      const catalog = [{ Name: "Example", Title: "Example Service", Domain: "example.test",
        BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
        ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"],
        IsVerified: true, IsFabricated: false, IsSensitive: false,
        IsRetired: false, IsSpamList: false, IsMalware: false, IsStealerLog: false }];
      const sourceRequests = [];
      await page.route("https://haveibeenpwned.com/api/v3/breaches", route => {
        sourceRequests.push(route.request().url());
        return route.fulfill({ status: 200, contentType: "application/json",
          headers: { "access-control-allow-origin": "*" }, body: JSON.stringify(catalog) });
      });
      await page.goto(origin);
      await page.getByRole("link", { name: "Sign in", exact: true }).click();
      await unlock(page, true);
      await seedPersonalItem(page, "Incident fixture", "https://example.test", "owner@example.test");
      await page.getByText("Security incident history", { exact: true }).click();
      await page.getByText("No full Personal audit recorded. Automatic monitoring is off.").waitFor();
      assert.deepEqual(sourceRequests, [], "unlock and history view are not consent");
      await page.getByLabel("Enable automatic local checks").check();
      await page.getByLabel("Full audit frequency").selectOption("weekly");
      await page.getByRole("button", { name: "Save monitoring settings" }).click();
      await page.getByText("Scheduled full Personal audit completed locally.")
        .waitFor();
      await page.waitForFunction(() => document.querySelector("#incident-monitoring-status")
        ?.textContent?.includes("All scopes were checked"));
      await page.getByRole("button", { name: "Check account-wide coverage" }).click();
      await page.waitForFunction(() => document.querySelector("#incident-account-status")
        ?.textContent?.includes("Current account-wide coverage verified for all authorized scopes"));
      await page.getByRole("heading", { name: "example.test — new" }).waitFor();
      assert.deepEqual(sourceRequests, ["https://haveibeenpwned.com/api/v3/breaches"]);
      const first = await page.evaluate(async secret => {
        const { unlockKey, openBreachMonitoring } = await import("/assets/crypto.mjs");
        const vault = await (await fetch("/v1/vault")).json();
        const row = await (await fetch("/v1/vault/" + vault.id + "/breach-monitoring")).json();
        const key = await unlockKey(vault.id, vault.key, secret);
        return { version: row.version, sealed: JSON.stringify(row),
          policy: await openBreachMonitoring(key, vault.id, row.version, row.sealed) };
      }, passphrase);
      const scheduledRun = await page.evaluate(() =>
        JSON.parse(sessionStorage.getItem("openpass-account-hibp-progress-v1")));
      assert.equal(scheduledRun.scheduledPolicyVersion, first.version,
        "scoped continuation must use the saved encrypted policy version");
      assert.equal(first.version, 2);
      assert.equal(first.policy.enabled, true);
      assert.equal(first.policy.auditSchedule, "weekly");
      assert.equal(first.policy.externalAlerts, false);
      assert.equal(first.policy.lastAudit.complete, true);
      assert.equal(first.sealed.includes("example.test"), false);
      assert.equal(first.sealed.includes("weekly"), false);
      const dueAt = await page.evaluate(async secret => {
        const { unlockKey, openBreachMonitoring, sealBreachMonitoring } =
          await import("/assets/crypto.mjs");
        const vault = await (await fetch("/v1/vault")).json();
        const address = "/v1/vault/" + vault.id + "/breach-monitoring";
        const row = await (await fetch(address)).json();
        const key = await unlockKey(vault.id, vault.key, secret);
        const policy = await openBreachMonitoring(key, vault.id, row.version, row.sealed);
        const at = new Date(Date.now() - 8 * 86_400_000).toISOString();
        const next = { ...policy, lastAudit: { ...policy.lastAudit, at, catalogAt: at },
          lastCompleteAt: at };
        const sealed = await sealBreachMonitoring(key, vault.id, row.version + 1, next);
        const { csrf } = await (await fetch("/v1/session")).json();
        const response = await fetch(address, {
          method: "PUT", headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" },
          body: JSON.stringify({ expectedVersion: row.version, sealed }),
        });
        if (!response.ok) throw new Error("Could not stage an overdue encrypted audit");
        return at;
      }, passphrase);
      await page.getByRole("button", { name: "Lock vault", exact: true }).click();
      assert.equal(await page.locator("#incident-monitoring-status").innerText(), "");
      await unlock(page);
      await page.getByText("Security incident history", { exact: true }).click();
      await page.getByText("Scheduled full Personal audit completed locally.").waitFor();
      await page.getByText(/Latest Personal audit complete.*Automatic monitoring is on\./).waitFor();
      assert.equal(sourceRequests.length, 1, "a current weekly audit does not refetch on unlock");
      const resumed = await page.evaluate(async secret => {
        const { unlockKey, openBreachMonitoring } = await import("/assets/crypto.mjs");
        const vault = await (await fetch("/v1/vault")).json();
        const row = await (await fetch("/v1/vault/" + vault.id + "/breach-monitoring")).json();
        const key = await unlockKey(vault.id, vault.key, secret);
        return { version: row.version,
          policy: await openBreachMonitoring(key, vault.id, row.version, row.sealed) };
      }, passphrase);
      assert.equal(resumed.version, first.version + 2);
      assert.equal(resumed.policy.lastAudit.complete, true);
      assert.equal(resumed.policy.lastAudit.covered, 1);
      assert.ok(resumed.policy.lastCompleteAt > dueAt, "unlock catches up the overdue audit");
      assert.equal(await page.getByRole("heading", { name: "example.test — new" }).count(), 1);
      await page.getByLabel("Enable automatic local checks").uncheck();
      await page.getByRole("button", { name: "Save monitoring settings" }).click();
      await page.getByText("Automatic local checks turned off and device notice choices cleared.")
        .waitFor();
      const off = await page.evaluate(async secret => {
        const { unlockKey, openBreachMonitoring } = await import("/assets/crypto.mjs");
        const vault = await (await fetch("/v1/vault")).json();
        const row = await (await fetch("/v1/vault/" + vault.id + "/breach-monitoring")).json();
        const key = await unlockKey(vault.id, vault.key, secret);
        return await openBreachMonitoring(key, vault.id, row.version, row.sealed);
      }, passphrase);
      assert.equal(off.enabled, false);
      assert.equal(off.lastCompleteAt, resumed.policy.lastCompleteAt);
      assert.equal(sourceRequests.length, 1);
    } finally {
      await browser.close();
    }
  });
});

for (const disconnected of [false, true]) {
  test("standalone " + browserNames.get(offlineBrowser) + " keeps retired item links revoked after restore with openWallet " +
    (disconnected ? "unreachable" : "absent"), { timeout: 60_000 }, async t => {
    const outage = disconnected ? unreachableWallet(sharedLoginSite) : undefined;
    await withAccessibilityVault(fixture => verifyItemLinks(t, fixture, outage), outage?.adapter);
  });
}

async function verifyInterruptedUnlock(page, vault) {
  // Deliver an offline signal during the owner's last successful request.
  // The network has recovered by the time the delayed response is consumed.
  const endpoint = new URL("/v1/shared-vaults/" + vault.id + "/members", page.url()).href;
  await page.route(endpoint, async route => {
    const reply = await route.fetch();
    assert.equal(reply.status(), 200);
    await page.evaluate(() => window.dispatchEvent(new Event("offline")));
    await route.fulfill({ response: reply });
  }, { times: 1 });
  const arrived = page.waitForResponse(response => response.url() === endpoint && response.status() === 200);
  await page.locator("#unlock-code").fill(vault.code);
  await page.getByRole("button", { name: "Unlock shared vault", exact: true }).click();
  await (await arrived).finished();
  await page.getByText("Shared vault locked while disconnected.", { exact: true }).waitFor();
  assert.equal(await page.locator("#unlocked").isVisible(), false);
  assert.ok(!await page.locator("#unlock-code").inputValue());
  const refresh = page.waitForResponse(response => response.url().endsWith("/v1/vault-directory") && response.status() === 200);
  await page.locator("#refresh").click();
  await (await refresh).finished();
  assert.equal(await page.locator("#unlocked").isVisible(), false);
}

// Suppress the offline notification in the shared page. Check actions before
// the next scheduled access poll, both with a revealed login and mid-edit.
async function verifySharedDisconnect(page, vault, revealSavedLogin) {
  for (const editing of [false, true]) {
    if (editing) {
      await page.getByRole("button", { name: "Edit shared login", exact: true }).click();
      await page.locator("#password").fill(randomBytes(24).toString("base64url"));
    }
    assert.equal(await page.evaluate(() => navigator.onLine), true);
    await page.context().setOffline(true);
    try {
      await expectSessionOffline(page);
      if (editing) {
        assert.ok(await page.locator("#password").inputValue());
        await page.keyboard.press("Tab");
      } else {
        assert.ok(await page.locator("#secret").isVisible());
        await page.getByRole("button", { name: "Edit shared login", exact: true }).click();
      }
      assert.equal(await page.locator("#unlocked").isVisible(), false, "Offline interaction must lock the shared workspace");
      await page.getByText("Shared vault locked while disconnected.", { exact: true }).waitFor();
      assert.equal(await page.locator("#revealed").textContent(), "");
      assert.equal(await page.locator("#items").textContent(), "");
      assert.equal(await page.locator("#title").inputValue(), "");
      assert.ok(!await page.locator("#password").inputValue(), "No pending password may remain in the editor");
      assert.equal(await page.locator("#item-form").isVisible(), false);
      await page.locator("#unlock-code").fill(vault.code);
      await page.getByRole("button", { name: "Unlock shared vault", exact: true }).click();
      await page.getByText("Could not open this shared vault.", { exact: true }).waitFor();
      assert.equal(await page.locator("#unlocked").isVisible(), false);
      assert.ok(!await page.locator("#unlock-code").inputValue(), "The failed unlock must clear the shared code");
    } finally {
      await page.context().setOffline(false);
    }
    await expectSessionOnline(page);
    await openSharedVault(page, vault);
    await revealSavedLogin();
  }
}

test("standalone " + browserNames.get(offlineBrowser) + " clears personal and shared views on expired session resume",
  { timeout: offlineBrowser === "firefox" ? 60_000 : 45_000 }, async t => {
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const vaultOrigin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, vaultOrigin + "/auth/callback", identities);
  t.after(issuer.close);
  const vault = createVaultServer({
    origin: vaultOrigin, tls, dbPath: ":memory:", oidc: issuer, jwks: identities.operatorJwks,
    oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
    accounts: [{ subject: identities.ids.operatorSubject, tenant: "online-expiry-fixture" }],
  });
  vault.listen(port, "127.0.0.1");
  t.after(() => closeHttpsServer(vault));
  await once(vault, "listening");
  const browser = await launchTestBrowser(t, offlineBrowser);
  t.after(() => browser.close());
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  context.setDefaultTimeout(offlineBrowser === "firefox" ? 15_000 : 8000);
  const personal = await context.newPage();
  await personal.clock.install();
  await personal.goto(vaultOrigin);
  await activate(personal, personal.getByRole("link", { name: "Sign in", exact: true }));
  await personal.getByRole("button", { name: "Create personal vault", exact: true }).waitFor();
  const expires = await personal.evaluate(async () => {
    const response = await fetch("/v1/session");
    return response.ok ? (await response.json()).expires : null;
  });
  assert.ok(Number.isSafeInteger(expires));
  await personal.clock.setSystemTime(expires - 60_000);
  await unlock(personal, true);
  await activate(personal, personal.getByRole("button", { name: "New item", exact: true }));
  await enterText(personal, personal.locator("#title"), "Personal expiry fixture");
  await enterText(personal, personal.locator("#item-field-password"), password);
  await activate(personal, personal.getByRole("button", { name: "Save item", exact: true }));
  await personal.getByRole("heading", { name: "Personal expiry fixture", exact: true }).waitFor();

  await activate(personal, personal.getByRole("button", { name: "Lock vault", exact: true }));
  await personal.getByRole("button", { name: "Unlock", exact: true }).waitFor();
  await unlock(personal);
  await activate(personal, personal.getByRole("button", { name: "Personal expiry fixture", exact: true }));
  await activate(personal, personal.getByRole("button", { name: "Show password", exact: true }));
  await personal.locator("#protected-fields dd").getByText(password, { exact: true }).waitFor();

  const shared = await context.newPage();
  async function revealSavedLogin() {
    await activate(shared, shared.getByRole("button", { name: "Shared expiry fixture", exact: true }));
    await activate(shared, shared.getByRole("button", { name: "Reveal password", exact: true }));
    await shared.locator("#secret").waitFor();
    assert.ok(await shared.locator("#revealed").textContent() === password);
  }
  // Register before the application. Deliver the synthetic interruption
  // during unlock, then suppress the browser's real offline notifications.
  await shared.addInitScript(() => {
    window.addEventListener("offline", event => {
      if (event.isTrusted) event.stopImmediatePropagation();
    }, { capture: true });
  });
  await shared.clock.install({ time: new Date(expires - 60_000) });
  await shared.goto(vaultOrigin + "/shared/");
  const sharedVault = await createSharedVault(shared);
  await verifyInterruptedUnlock(shared, sharedVault);
  // Start the missed-event scenario only after testing delivery during unlock.
  await expectSessionOnline(shared);
  await openSharedVault(shared, sharedVault);
  await activate(shared, shared.getByRole("button", { name: "New shared login", exact: true }));
  await enterText(shared, shared.getByLabel("Title", { exact: true }), "Shared expiry fixture");
  await enterText(shared, shared.getByLabel("Password", { exact: true }), password);
  await activate(shared, shared.getByRole("button", { name: "Save shared login", exact: true }));
  await revealSavedLogin();

  await verifySharedDisconnect(shared, sharedVault, revealSavedLogin);

  const vaultAccessUrl = vaultOrigin + "/v1/shared-vaults/" + sharedVault.id;
  const unavailable = route => route.abort("connectionfailed");
  await shared.route(vaultAccessUrl, unavailable);
  try {
    assert.equal(await shared.evaluate(() => navigator.onLine), true);
    assert.equal((await context.request.get(vaultOrigin + "/v1/session")).status(), 200);
    await shared.clock.fastForward(15_000);
    await shared.getByText("Shared vault locked because access could not be confirmed.", { exact: true }).waitFor();
    assert.equal(await shared.locator("#unlocked").isVisible(), false);
    assert.equal(await shared.locator("#revealed").textContent(), "");
    assert.equal(await shared.getByRole("button", { name: "Shared expiry fixture", exact: true }).count(), 0);

    await enterText(shared, shared.getByLabel("Shared vault unlock code", { exact: true }), sharedVault.code);
    await activate(shared, shared.getByRole("button", { name: "Unlock shared vault", exact: true }));
    await shared.getByText("Could not open this shared vault.", { exact: true }).waitFor();
    assert.equal(await shared.locator("#unlocked").isVisible(), false);
  } finally {
    await shared.unroute(vaultAccessUrl, unavailable);
  }
  assert.equal(await shared.locator("#unlocked").isVisible(), false);
  await openSharedVault(shared, sharedVault);
  await revealSavedLogin();

  for (const [page, revealed] of [[personal, "#protected-fields"], [shared, "#revealed"]]) {
    await page.clock.setSystemTime(expires);
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await assertFocus(page.getByRole("link", { name: "Sign in", exact: true }));
    assert.equal(await page.locator("#unlocked").isVisible(), false);
    assert.equal(await page.locator("#locked").isVisible(), false);
    assert.equal(await page.locator(revealed).textContent(), "");
  }

  const locked = await context.newPage();
  await locked.clock.install({ time: new Date(expires - 60_000) });
  await locked.goto(vaultOrigin);
  await locked.getByRole("button", { name: "Unlock", exact: true }).waitFor();
  await locked.clock.fastForward(60_000);
  await assertFocus(locked.getByRole("link", { name: "Sign in", exact: true }));
  assert.equal(await locked.locator("#locked").isVisible(), false);
});

async function familyBrowser(t, outage = {}, sharedGroups) {
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const familyOrigin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, familyOrigin + "/auth/callback", identities);
  t.after(issuer.close);
  const family = { id: "browser-family", ...(sharedGroups && { sharedGroups }) };
  const tenant = "family-fixture";
  const organizer = "test-organizer";
  const member = "test-member";

  async function openFamily(subject) {
    issuer.setClaims({ sub: subject });
    const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 320, height: 768 } });
    context.setDefaultTimeout(8000);
    const unexpected = [];
    await context.route("**/*", route => {
      const requested = new URL(route.request().url()).origin;
      if ([familyOrigin, issuer.issuer].includes(requested)) return route.continue();
      unexpected.push(requested);
      return route.abort();
    });
    const page = await context.newPage();
    await page.goto(familyOrigin);
    await activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
    await activate(page, page.getByRole("button", { name: "Account menu", exact: true }));
    await activate(page, page.getByRole("button", { name: "Account", exact: true }));
    await activate(page, page.getByRole("link", { name: "Family", exact: true }));
    await page.locator("#family").waitFor();
    t.after(() => assert.deepEqual(unexpected, []));
    return page;
  }

  const vault = createVaultServer({
    dbPath: ":memory:", origin: familyOrigin, tls, oidc: issuer, jwks: identities.operatorJwks,
    oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
    walletLookup: outage.adapter,
    accounts: [{ subject: organizer, tenant, family: { ...family, bootstrapOrganizer: true } },
      { subject: member, tenant, family }, { subject: "test-candidate", tenant, family }],
  });
  vault.listen(port, "127.0.0.1");
  await once(vault, "listening");

  t.after(() => closeHttpsServer(vault));
  const browser = await launchTestBrowser(t, walletBrowser);
  t.after(() => browser.close());
  return { origin: familyOrigin, openFamily, organizer, member, issuer };
}

testWithWalletUnavailable("standalone " + walletClient + " family invitations and organizer controls",
  "https://family.example.test", { timeout: 60_000 }, verifyFamilyAccess);

test("Family incident history is readable in its vault without granting the organizer custody",
  { timeout: 60_000 }, async t => {
    const { origin: familyOrigin, organizer, ...fixture } = await familyBrowser(t, {}, ["utilities"]);
    const { admin, invited } = await delegateFamilyOrganizer({ ...fixture, organizer });
    await invited.goto(familyOrigin + "/shared/");
    await invited.locator("#locked").waitFor({ state: "visible" });
    await invited.locator("#creation summary").click();
    await invited.selectOption("#shared-target", "utilities");
    await invited.click("#generate");
    const code = await invited.inputValue("#new-code");
    await invited.click("#create");
    await invited.getByText("Shared vault created. Enter its unlock code to open it.").waitFor();
    const { household } = await (await invited.request.get(familyOrigin + "/v1/vault-directory")).json();
    assert.equal(household.vaults.length, 1);
    const id = household.vaults[0].id;
    const path = "/v1/household-vaults/" + id;
    await invited.selectOption("#vault", id);
    await invited.fill("#unlock-code", code);
    await invited.click("#open");
    await invited.locator("#unlocked").waitFor({ state: "visible" });
    await invited.click("#new-login");
    await invited.fill("#title", "Family incident login");
    await invited.fill("#input-website", "https://example.test");
    await invited.fill("#password", randomBytes(24).toString("base64url"));
    await invited.getByRole("button", { name: "Save shared login", exact: true }).click();
    await invited.getByText("Shared login saved.").waitFor();
    const [item] = await (await invited.request.get(familyOrigin + path + "/items")).json();
    assert.equal(item.version, 1);
    const current = await (await invited.request.get(familyOrigin + path)).json();
    const key = await unlockKey(id, current.key, code);
    const caseId = randomUUID();
    const record = reconcileValidatedIncident(null, id,
      { source: "synthetic-source", notice: "employee-notice", revision: 1,
        reportedOn: "2026-12-01", host: "example.test", state: "active", types: ["credentials"] },
      [{ itemId: item.id, itemVersion: 1, origin: "https://example.test", relationship: "affected" }]).record;
    const { csrf } = await (await invited.request.get(familyOrigin + "/v1/session")).json();
    const write = await invited.request.put(familyOrigin + path + "/incidents/" + caseId, {
      headers: { Origin: familyOrigin, "X-CSRF-Token": csrf },
      data: { item: item.id, expectedItemVersion: 1, keyGeneration: current.keyGeneration,
        audienceVersion: current.audience.version, expectedVersion: 0,
        sealed: await sealIncidentRecord(key, id, caseId, 1, record) },
    });
    assert.equal(write.status(), 200);
    await invited.click("#incidents summary");
    await invited.click("#load-incidents");
    await invited.locator("#incident-history").getByText("example.test").waitFor();
    await invited.getByRole("button", { name: "Load source updates" }).click();
    await invited.getByText("Complete source update history for this incident.").waitFor();
    await invited.getByRole("button", { name: "Mark report read" }).click();
    await invited.getByText("Incident decision saved in this vault.").waitFor();
    const readResponse = await invited.request.get(familyOrigin + path + "/incidents");
    assert.equal(readResponse.status(), 200);
    const [readCase] = await readResponse.json();
    assert.equal(readCase.version, 2);
    assert.equal((await openIncidentRecord(key, id, caseId, 2, readCase.sealed)).inbox.read, true);
    assert.equal((await admin.request.get(familyOrigin + path + "/incidents")).status(), 403);
    await scan(invited, "Family incident history");
  });

async function delegateFamilyOrganizer({ openFamily, organizer, member }) {
  const admin = await openFamily(organizer);

  await admin.getByRole("heading", { name: "Manage members" }).waitFor();
  await enterText(admin, admin.getByLabel("Configured account subject"), member);
  await activate(admin, admin.getByRole("button", { name: "Invite member" }));
  await admin.getByText("Invitation created for the account.").waitFor();
  await assertFocus(admin.locator("#status"));
  await assertReflow(admin);
  await scan(admin, "family organizer");

  const invited = await openFamily(member);
  await activate(invited, invited.getByRole("button", { name: "Accept invitation" }));
  await invited.getByText("Invitation accepted.").waitFor();
  assert.equal(await invited.getByRole("heading", { name: "Manage members" }).isVisible(), false);

  await admin.reload();
  await activate(admin, admin.getByRole("button", { name: "Make organizer for " + member }));
  await admin.getByText("Organizer role granted.").waitFor();
  return { admin, invited };
}

async function verifyFamilyAccess(t, outage) {
  const fixture = await familyBrowser(t, outage);
  const { origin, member } = fixture;
  const { admin, invited } = await delegateFamilyOrganizer(fixture);
  await invited.reload();
  await invited.getByRole("heading", { name: "Manage members" }).waitFor();

  const personal = await invited.context().newPage();
  await personal.goto(origin);
  await unlock(personal, true);
  await personal.click("#add");
  await personal.fill("#title", title);
  await personal.fill("#item-field-website", outage.website);
  await personal.fill("#item-field-password", password);
  await personal.getByRole("button", { name: "Save item", exact: true }).click();
  await personal.getByRole("heading", { name: title, exact: true }).waitFor();
  await outage.verifyLookup(personal);
  const { id } = await (await personal.request.get(origin + "/v1/vault")).json();
  const items = origin + "/v1/vault/" + id + "/items";
  const before = await (await personal.request.get(items)).json();
  assert.deepEqual(before.map(item => item.version), [1]);
  assert.equal((await admin.request.get(items)).status(), 403);
  await personal.close();

  // Deliver the former organizer's submission only after the removal commits.
  await invited.bringToFront();
  await invited.fill("#subject", "test-candidate");
  const invite = origin + "/v1/family/invite";
  const pending = Promise.withResolvers();
  await invited.route(invite, route => pending.resolve(route), { times: 1 });
  await invited.getByRole("button", { name: "Invite member" }).click();
  const submission = await pending.promise;
  await activate(admin, admin.getByRole("button", { name: "Remove member for " + member }));
  await admin.getByText("Access removed.").waitFor();
  const denied = invited.waitForResponse(invite);
  await submission.continue();
  assert.equal((await denied).status(), 403);
  await invited.getByText(/No active membership/).waitFor();
  await invited.getByText("This family action was denied.").waitFor();
  await assertFocus(invited.locator("#status"));
  assert.equal(await invited.isVisible("#organizer"), false);
  assert.equal(await invited.inputValue("#subject"), "");
  assert.equal(await invited.textContent("#members"), "");
  assert.deepEqual((await (await admin.request.get(origin + "/v1/family")).json()).members, []);
  assert.equal((await admin.request.get(items)).status(), 403);
  assert.deepEqual(await (await invited.request.get(items)).json(), before);

  await activate(invited, invited.getByRole("link", { name: "Personal vault" }));
  await unlock(invited);
  await invited.getByRole("button", { name: title, exact: true }).click();
  await outage.verifyLookup(invited);
  await invited.click("#show");
  assert.ok(await invited.textContent("#protected-fields dd") === password, "The owner's login must survive removal");
}

async function assertFamilyCleared(page) {
  await page.locator("#sign-in").waitFor({ timeout: 3000 });
  assert.equal(await page.isVisible("#family"), false);
  assert.equal(await page.isVisible("#organizer"), false);
  assert.equal(await page.textContent("#membership"), "");
  assert.equal(await page.textContent("#members"), "");
  assert.equal(await page.inputValue("#subject"), "");
}

test(walletClient + " Family roster clears on sign-out despite a delayed refresh", { timeout: 45_000 }, async t => {
  const { origin, openFamily, organizer, member } = await familyBrowser(t);
  const family = await openFamily(organizer);
  await family.fill("#subject", member);
  const owner = await family.context().newPage();
  const same = family.waitForResponse(origin + "/v1/session");
  await owner.goto(origin);
  await owner.locator("#account-button").waitFor();
  assert.equal((await same).status(), 200);
  assert.equal(await family.inputValue("#subject"), member);
  const pending = Promise.withResolvers();
  await family.route(origin + "/v1/family", route => pending.resolve(route), { times: 1 });
  await family.getByRole("button", { name: "Invite member" }).click();
  const route = await pending.promise;
  const response = await route.fetch();
  assert.equal(response.status(), 200);
  assert.equal((await response.json()).members[0].subject, member);
  await owner.bringToFront();
  await owner.click("#account-button");
  await owner.click("#sign-out");
  await owner.locator("#sign-in-link").waitFor();
  await assertFamilyCleared(family);
  await route.fulfill({ response });
  await assertFamilyCleared(family);
  assert.equal(await family.textContent("#status"), "Sign in to check family access.");
});

test(walletClient + " Family roster clears after session replacement", { timeout: 45_000 }, async t => {
  const { origin, openFamily, organizer, member, issuer } = await familyBrowser(t);
  const family = await openFamily(organizer);
  await family.fill("#subject", "unsent");
  const replacement = await family.context().newPage();
  issuer.setClaims({ sub: member });
  const check = family.waitForResponse(origin + "/v1/session");
  await replacement.goto(origin + "/auth/login");
  await replacement.locator("#account-button").waitFor();
  assert.equal((await check).status(), 401);
  await assertFamilyCleared(family);
  const current = await replacement.request.get(origin + "/v1/session");
  assert.equal(current.status(), 200);
  assert.equal((await current.json()).account.subject, member);
});

test(walletClient + " Family roster rejects a different account on a poll without a tab notification", { timeout: 45_000 }, async t => {
  const { origin, openFamily, organizer, member, issuer } = await familyBrowser(t);
  const family = await openFamily(organizer);
  await family.clock.install();
  await family.reload();
  await family.fill("#subject", "unsent");

  // Complete sign-in through the shared cookie jar without running the landing page script.
  issuer.setClaims({ sub: member });
  assert.equal((await family.request.get(origin + "/auth/login")).status(), 200);
  const refreshed = family.waitForResponse(origin + "/v1/family");
  await family.clock.fastForward(15_000);
  assert.equal((await refreshed).status(), 401);
  await assertFamilyCleared(family);
  await assertFocus(family.locator("#sign-in a"));
  assert.equal((await (await family.request.get(origin + "/v1/session")).json()).account.subject, member);
});

test(walletClient + " Family roster drops organizer controls when a poll sees demotion", { timeout: 45_000 }, async t => {
  const fixture = await familyBrowser(t);
  const { origin, member } = fixture;
  const { admin, invited } = await delegateFamilyOrganizer(fixture);
  await invited.clock.install();
  await invited.reload();
  await invited.fill("#subject", "unsent");
  await admin.getByRole("button", { name: "Make member for " + member }).click();
  await admin.getByText("Organizer role removed.").waitFor();
  await invited.bringToFront();
  const refreshed = invited.waitForResponse(origin + "/v1/family");
  await invited.clock.fastForward(15_000);
  assert.equal((await refreshed).status(), 200);
  await invited.getByText("Your organizer access has ended.").waitFor();
  await assertFocus(invited.locator("#status"));
  assert.equal(await invited.inputValue("#subject"), "");
  assert.equal(await invited.isVisible("#organizer"), false);
  assert.match(await invited.textContent("#membership"), /· member$/);
});

test(walletClient + " Family roster clears on resume at session expiry", { timeout: 45_000 }, async t => {
  const { origin, openFamily, organizer } = await familyBrowser(t);
  const family = await openFamily(organizer);
  await family.fill("#subject", "unsent");
  const { expires } = await (await family.request.get(origin + "/v1/session")).json();
  await family.clock.setFixedTime(expires);
  await family.evaluate(() => window.dispatchEvent(new Event("focus")));
  await assertFamilyCleared(family);
});

async function organizationBrowser(t, walletLookup) {
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const policyOrigin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, policyOrigin + "/auth/callback", identities);
  t.after(issuer.close);
  const org = { id: "browser-org" };
  const tenant = "org-fixture";
  const member = "test-member";
  const unexpected = [];

  async function signIn(subject) {
    issuer.setClaims({ sub: subject });
    const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 320, height: 768 } });
    context.setDefaultTimeout(8000);
    await context.route("**/*", route => {
      const requested = new URL(route.request().url()).origin;
      if ([policyOrigin, issuer.issuer].includes(requested)) return route.continue();
      unexpected.push(requested);
      return route.abort();
    });
    const page = await context.newPage();
    await page.goto(policyOrigin, { waitUntil: "domcontentloaded", timeout: 15_000 });
    await activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
    await page.locator("#account-button").waitFor();
    return page;
  }

  const vault = createVaultServer({
    dbPath: ":memory:", origin: policyOrigin, tls, oidc: issuer, jwks: identities.operatorJwks,
    oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
    walletLookup,
    accounts: [{ subject: "test-admin", tenant, organization: { ...org, role: "administrator" } },
      { subject: "foreign-admin", tenant: "other-tenant", organization: { ...org, role: "administrator" } },
      { subject: member, tenant, organization: { ...org, role: "member" } }],
  });
  vault.listen(port, "127.0.0.1");
  await once(vault, "listening");
  t.after(() => closeHttpsServer(vault));
  const browser = await launchTestBrowser(t, offlineBrowser);
  t.after(() => browser.close());
  t.after(() => assert.deepEqual(unexpected, []));
  return { policyOrigin, org, member, issuer, signIn };
}

test("standalone " + browserNames.get(offlineBrowser) + " applies organization policy changes to an open shared vault",
  { timeout: 60_000 }, async t => {
    const { policyOrigin, org, member, signIn } = await organizationBrowser(t);
    const admin = await signIn("test-admin");
    await activate(admin, admin.getByRole("button", { name: "Account menu", exact: true }));
    await activate(admin, admin.getByRole("button", { name: "Vaults", exact: true }));
    await activate(admin, admin.getByRole("link", { name: "Shared vaults", exact: true }));
    const sharedVault = await createSharedVault(admin);
    await openSharedVault(admin, sharedVault);
    await activate(admin, admin.getByText("Manage members", { exact: true }));
    await grantSharedVault(admin, member, "editor");
    await activate(admin, admin.getByRole("button", { name: "New shared login" }));
    await enterText(admin, admin.getByLabel("Title", { exact: true }), "Policy test login");
    await enterText(admin, admin.getByLabel("Password", { exact: true }), password);
    await activate(admin, admin.getByRole("button", { name: "Save shared login" }));
    await admin.getByText("Shared login saved.").waitFor();
    await activate(admin, admin.getByRole("link", { name: "Personal vault", exact: true }));
    await activate(admin, admin.getByRole("button", { name: "Account menu", exact: true }));
    await activate(admin, admin.getByRole("button", { name: "Account", exact: true }));
    await activate(admin, admin.getByRole("link", { name: "Organization", exact: true }));

    await enterText(admin, admin.getByRole("textbox", { name: "Group ID", exact: true }), "qa-readers");
    await activate(admin, admin.getByRole("button", { name: "Create group" }));
    await admin.getByText("Group created.").waitFor();
    await enterText(admin, admin.getByRole("textbox", { name: "Configured account subject", exact: true }), member);
    await activate(admin, admin.getByRole("button", { name: "Add member" }));
    await admin.getByText("Group member added.").waitFor();
    await admin.getByRole("combobox", { name: "Maximum access", exact: true }).selectOption("editor");
    await activate(admin, admin.getByRole("button", { name: "Save policy" }));
    await admin.getByText("Shared vault policy saved.").waitFor();
    await assertReflow(admin);
    await scan(admin, "organization access administration");

    const user = await signIn(member);
    const separate = await user.context().newPage();
    await separate.goto(policyOrigin + "/shared/");
    const unrelated = await createSharedVault(separate);
    await separate.close();
    await user.clock.install();
    await activate(user, user.getByRole("button", { name: "Account menu", exact: true }));
    await activate(user, user.getByRole("button", { name: "Vaults", exact: true }));
    const chooser = user.getByRole("dialog", { name: "Vaults", exact: true });
    await chooser.getByText("Business · browser-org").waitFor();
    await assertReflow(user);
    await activate(user, chooser.getByRole("button", { name: /qa-readers .* editor/ }));
    await user.locator("#unlock-code:enabled").waitFor();
    assert.equal(await user.inputValue("#vault"), sharedVault.id);
    assert.match(await user.innerText("#vault option:checked"), /browser-org .* qa-readers/);
    await openSharedVault(user, sharedVault);
    assert.match(await user.innerText("#vault-title"), /browser-org .* qa-readers/);
    await activate(user, user.getByRole("button", { name: "Policy test login" }));
    await user.getByRole("button", { name: "Edit shared login" }).waitFor();
    await activate(user, user.getByRole("button", { name: "Reveal password", exact: true }));
    await user.locator("#secret").waitFor();
    assert.equal(await user.locator("#revealed").textContent(), password);

    const writes = [];
    user.on("request", request => {
      if (request.method() === "PUT" && request.url().includes("/items/")) writes.push(request.method());
    });
    await user.click("#edit");
    await user.fill("#title", "Unsubmitted change");
    await user.fill("#password", password);
    // Hold an editor poll across a newer check made by Save.
    const access = policyOrigin + "/v1/shared-vaults/" + sharedVault.id;
    const poll = await holdOrganizationReply(user, access, () => user.clock.fastForward(15_000));
    assert.equal((await poll.reply.json()).role, "editor");
    await admin.getByRole("combobox", { name: "Maximum access", exact: true }).selectOption("viewer");
    const save = admin.waitForResponse(response => response.url().endsWith("/v1/organization/policy") && response.status() === 200);
    await activate(admin, admin.getByRole("button", { name: "Save policy" }));
    await save;
    await admin.locator("#policy-vault option").filter({ hasText: "qa-readers · viewer" }).waitFor({ state: "attached" });
    await user.getByRole("button", { name: "Save shared login" }).click();
    await user.getByRole("heading", { name: /Shared vault .* viewer/ }).waitFor();
    assert.equal(await user.getByRole("button", { name: "Edit shared login" }).isVisible(), false);

    assert.equal(await user.isVisible("#item-form"), false);
    assert.equal(await user.inputValue("#title"), "");
    assert.equal(await user.inputValue("#password"), "");
    assert.deepEqual(writes, []);
    await assertFocus(user.locator("#vault-title"));
    assert.match(await user.textContent("#status"), /read-only/);
    const completed = user.waitForEvent("requestfinished", req => req === poll.route.request());
    await poll.route.fulfill({ response: poll.reply });
    await completed;
    assert.match(await user.innerText("#vault option:checked"), /viewer$/);
    await user.getByRole("button", { name: "Policy test login" }).click();
    await user.click("#reveal");
    await user.locator("#secret").waitFor();
    assert.match(await user.innerText("#vault-title"), /viewer$/);
    assert.equal(await user.isVisible("#edit"), false);
    await activate(admin, admin.getByRole("button", { name: "Remove member" }));
    await admin.getByText("Group member removed.").waitFor();
    await user.clock.fastForward(15_000);
    await user.getByText("Shared vault locked because access could not be confirmed.").waitFor();
    assert.equal(await user.locator("#revealed").textContent(), "");
    assert.deepEqual(await user.locator("#vault option").evaluateAll(options => options.map(o => o.value)), [unrelated.id]);
    assert.equal(await user.inputValue("#vault"), "");
    assert.equal(await user.isDisabled("#open"), true);
    assert.equal(await user.isDisabled("#unlock-code"), true);

    await activate(admin, admin.getByRole("link", { name: "Reports", exact: true }));
    await admin.getByRole("heading", { name: org.id, exact: true }).waitFor();
    assert.equal(await admin.locator("#managed-vaults").textContent(), "1");
    assert.equal(await admin.locator("#shared-reads").textContent(), "1");
    assert.ok(Number(await admin.locator("#denied-access").textContent()) >= 1);
    await assertReflow(admin);
    await scan(admin, "organization reports");
    await user.goto(policyOrigin + "/organization/reports/");
    await user.getByText("Reports are unavailable for this account.").waitFor();
    assert.equal(await user.locator("#report").isVisible(), false);

    const account = await admin.context().newPage();
    await account.goto(policyOrigin);
    await activate(account, account.getByRole("button", { name: "Account menu", exact: true }));
    await activate(account, account.getByRole("button", { name: "Sign out", exact: true }));
    await admin.getByText("Signed out of openPass.").waitFor();
    assert.equal(await admin.locator("#managed-vaults").textContent(), "");
  });

async function holdOrganizationReply(page, url, trigger) {
  const held = Promise.withResolvers();
  await page.route(url, route => held.resolve(route), { times: 1 });
  await trigger();
  const route = await held.promise;
  return { route, reply: await route.fetch() };
}

async function holdBrowserReply(page, url, trigger) {
  const held = Promise.withResolvers();
  await page.route(url, route => held.resolve(route), { times: 1 });
  await trigger();
  const route = await held.promise;
  return { route, reply: await route.fetch() };
}

async function openReports(page, origin) {
  await page.goto(origin + "/organization/");
  await activate(page, page.getByRole("link", { name: "Reports", exact: true }));
  await page.getByRole("heading", { name: "browser-org", exact: true }).waitFor();
  return origin + "/v1/organization/reports";
}

async function assertReportCleared(page) {
  assert.equal(await page.isVisible("#report"), false);
  assert.deepEqual(await page.locator("#report h2, #report p, #report dd").allTextContents(), Array(7).fill(""));
}

testWithWalletUnavailable(browserNames.get(offlineBrowser) + " Organization reports retry without including Personal",
  "https://reporting.example.test", { timeout: 45_000 }, async (t, outage) => {
    const { policyOrigin, signIn } = await organizationBrowser(t, outage.adapter);
    const admin = await signIn("test-admin");
    await unlock(admin, true);
    await seedPersonalItem(admin, title, outage.website, "report-owner");
    await outage.verifyLookup(admin);
    const { id } = await (await admin.request.get(policyOrigin + "/v1/vault")).json();
    const items = policyOrigin + "/v1/vault/" + id + "/items";
    const before = await (await admin.request.get(items)).json();
    assert.deepEqual(before.map(row => row.version), [1]);

    const url = await openReports(admin, policyOrigin);
    const refresh = admin.getByRole("button", { name: "Refresh report" });
    await admin.route(url, route => route.fulfill({ status: 503 }), { times: 1 });
    await activate(admin, refresh);
    await admin.getByText("Unable to load the report.").waitFor();
    await assertReportCleared(admin);
    await assertFocus(refresh);
    await assertReflow(admin);
    await scan(admin, "report retry");
    await activate(admin, refresh);
    await admin.locator("#report").waitFor();
    assert.deepEqual(await admin.locator("#report dd").allTextContents(), Array(5).fill("0"));
    assert.deepEqual(await (await admin.request.get(items)).json(), before);
  });

test(browserNames.get(offlineBrowser) + " Organization reports discard a delayed refresh when another tenant signs in",
  { timeout: 30_000 }, async t => {
    const { policyOrigin, issuer, signIn } = await organizationBrowser(t);
    const admin = await signIn("test-admin");
    const url = await openReports(admin, policyOrigin);
    const other = await admin.context().newPage();
    const same = admin.waitForResponse(url);
    await other.goto(policyOrigin);
    await other.locator("#account-button").waitFor();
    assert.equal((await same).status(), 200);
    await admin.locator("#report").waitFor();

    const { route, reply } = await holdBrowserReply(admin, url, () => admin.click("#refresh"));
    assert.equal(reply.status(), 200);
    issuer.setClaims({ sub: "foreign-admin" });
    const switched = admin.waitForResponse(url);
    await other.goto(policyOrigin + "/auth/login");
    await other.locator("#account-button").waitFor();
    assert.equal((await switched).status(), 401);
    await admin.locator("#sign-in").waitFor();
    await assertReportCleared(admin);
    await route.fulfill({ response: reply });
    await assertReportCleared(admin);
    // A new tab could legitimately read a report with this same organization ID.
    assert.equal((await (await other.request.get(url)).json()).organization, "browser-org");
  });

test(browserNames.get(offlineBrowser) + " Organization reports stop polling after a missed account change",
  { timeout: 30_000 }, async t => {
    const { policyOrigin, issuer, signIn } = await organizationBrowser(t);
    const admin = await signIn("test-admin");
    await admin.clock.install();
    const url = await openReports(admin, policyOrigin);
    issuer.setClaims({ sub: "foreign-admin" });
    assert.equal((await admin.request.get(policyOrigin + "/auth/login")).status(), 200);
    const check = admin.waitForResponse(url);
    await admin.clock.fastForward(30_000);
    assert.equal((await check).status(), 401);
    await admin.locator("#sign-in").waitFor();
    await assertReportCleared(admin);
    let polls = 0;
    admin.on("request", request => { if (request.url() === url) polls++; });
    await admin.clock.fastForward(60_000);
    assert.equal(polls, 0);
    await assertReportCleared(admin);
  });

test(browserNames.get(offlineBrowser) + " Organization reports expire on resume even with a refresh in flight",
  { timeout: 30_000 }, async t => {
    const { policyOrigin, signIn } = await organizationBrowser(t);
    const admin = await signIn("test-admin");
    const url = await openReports(admin, policyOrigin);
    const { expires } = await (await admin.request.get(policyOrigin + "/v1/session")).json();
    const { route, reply } = await holdBrowserReply(admin, url,
      () => activate(admin, admin.getByRole("button", { name: "Refresh report" })));
    assert.equal(reply.status(), 200);
    await admin.clock.setFixedTime(expires);
    await admin.evaluate(() => window.dispatchEvent(new Event("focus")));
    await assertReportCleared(admin);
    await assertFocus(admin.locator("#sign-in a"));
    await route.fulfill({ response: reply });
    await assertReportCleared(admin);
  });

test(browserNames.get(offlineBrowser) + " Organization reports clear even when another tab cannot confirm sign-out",
  { timeout: 30_000 }, async t => {
    const { policyOrigin, signIn } = await organizationBrowser(t);
    const account = await signIn("test-admin");
    const admin = await account.context().newPage();
    const url = await openReports(admin, policyOrigin);
    const { route, reply } = await holdBrowserReply(admin, url, () => admin.click("#refresh"));
    assert.equal(reply.status(), 200);
    await account.route(policyOrigin + "/v1/sign-out", failed => failed.fulfill({ status: 503 }));
    await account.click("#account-button");
    await account.click("#sign-out");
    await admin.getByText("Report closed. Check the other tab for the sign-out result.").waitFor();
    await assertReportCleared(admin);
    await route.fulfill({ response: reply });
    await assertReportCleared(admin);
    assert.equal((await account.request.get(url)).status(), 200);
  });

test(browserNames.get(offlineBrowser) + " Organization reports close at the session deadline between refreshes",
  { timeout: 30_000 }, async t => {
    const { policyOrigin, signIn } = await organizationBrowser(t);
    const admin = await signIn("test-admin");
    const { expires } = await (await admin.request.get(policyOrigin + "/v1/session")).json();
    await admin.clock.install({ time: expires - 15_000 });
    await openReports(admin, policyOrigin);
    await admin.clock.fastForward(15_000);
    await admin.getByText("Your session ended. Sign in again.").waitFor();
    await assertReportCleared(admin);
    assert.equal(await admin.isVisible("#refresh"), false);
  });

async function openOrganization(admin, origin) {
  await admin.goto(origin + "/organization/");
  await admin.fill("#group-id", "qa-readers");
  await admin.getByRole("button", { name: "Create group" }).click();
  await admin.getByText("Group created.").waitFor();
  await admin.fill("#subject", "test-member");
}

async function assertOrganizationClosed(admin) {
  await admin.locator("#sign-in").waitFor({ timeout: 3000 });
  assert.equal(await admin.isVisible("#organization"), false);
  assert.equal(await admin.textContent("#title"), "Organization access");
  for (const id of ["groups", "membership-group", "policy-group", "policy-vault", "policy-empty"]) {
    assert.equal(await admin.textContent("#" + id), "");
  }
  assert.equal(await admin.inputValue("#subject"), "");
  assert.equal(await admin.inputValue("#group-id"), "");
}

testWithWalletUnavailable(browserNames.get(offlineBrowser) + " Organization admin isolates tenants and preserves Personal",
  "https://organization.example.test", { timeout: 45_000 }, async (t, outage) => {
    const { policyOrigin, issuer, signIn } = await organizationBrowser(t, outage.adapter);
    const admin = await signIn("test-admin");
    await unlock(admin, true);
    await seedPersonalItem(admin, title, outage.website, "organization-owner");
    await outage.verifyLookup(admin);
    const { id } = await (await admin.request.get(policyOrigin + "/v1/vault")).json();
    const items = policyOrigin + "/v1/vault/" + id + "/items";
    const before = await (await admin.request.get(items)).json();
    assert.deepEqual(before.map(row => row.version), [1]);

    await openOrganization(admin, policyOrigin);
    const other = await admin.context().newPage();
    const check = admin.waitForResponse(policyOrigin + "/v1/session");
    await other.goto(policyOrigin);
    await other.locator("#account-button").waitFor();
    assert.equal((await check).status(), 200);
    assert.equal(await admin.inputValue("#subject"), "test-member");
    await admin.getByRole("button", { name: "Add member" }).click();
    await admin.getByText("Group member added.").waitFor();
    await admin.fill("#group-id", "unfinished");
    // The second tenant deliberately uses the same organization ID.
    issuer.setClaims({ sub: "foreign-admin" });
    await other.goto(policyOrigin + "/auth/login");
    await other.locator("#account-button").waitFor();
    await assertOrganizationClosed(admin);
    assert.equal((await other.request.get(items)).status(), 403);
    const current = await (await other.request.get(policyOrigin + "/v1/organization")).json();
    assert.deepEqual(current, { organization: "browser-org", vaults: [], groups: [] });

    const owner = await signIn("test-admin");
    assert.deepEqual(await (await owner.request.get(items)).json(), before);
    await unlock(owner);
    await owner.getByRole("button", { name: title, exact: true }).click();
    await outage.verifyLookup(owner);
    await owner.click("#show");
    assert.ok(await owner.textContent("#protected-fields dd") === password, "Owner's Personal login must survive the switch");
  });

test(browserNames.get(offlineBrowser) + " Organization admin rechecks the session after a missed account change", { timeout: 30_000 }, async t => {
  const { policyOrigin, issuer, signIn } = await organizationBrowser(t);
  const admin = await signIn("test-admin");
  await admin.clock.install();
  await openOrganization(admin, policyOrigin);
  issuer.setClaims({ sub: "test-member" });
  assert.equal((await admin.request.get(policyOrigin + "/auth/login")).status(), 200);
  const check = admin.waitForResponse(policyOrigin + "/v1/session");
  await admin.clock.fastForward(15_000);
  assert.equal((await check).status(), 401);
  await assertOrganizationClosed(admin);
  await assertFocus(admin.locator("#sign-in a"));
  assert.equal((await admin.request.get(policyOrigin + "/v1/organization")).status(), 403);
  await admin.goto(policyOrigin + "/organization/");
  await admin.getByText("Organization administration is unavailable for this account.").waitFor();
  assert.equal(await admin.isVisible("#organization"), false);
});

test(browserNames.get(offlineBrowser) + " Organization admin expires on resume before a membership change", { timeout: 30_000 }, async t => {
  const { policyOrigin, signIn } = await organizationBrowser(t);
  const admin = await signIn("test-admin");
  await openOrganization(admin, policyOrigin);
  const { expires } = await (await admin.request.get(policyOrigin + "/v1/session")).json();
  await admin.clock.setFixedTime(expires);
  await admin.evaluate(() => window.dispatchEvent(new Event("focus")));
  await assertOrganizationClosed(admin);
  await assertFocus(admin.locator("#sign-in a"));
  const { groups } = await (await admin.request.get(policyOrigin + "/v1/organization")).json();
  assert.deepEqual(groups, [{ id: "qa-readers", members: [] }]);
});

test(browserNames.get(offlineBrowser) + " Organization admin distinguishes an ineligible member from a stale write",
  { timeout: 30_000 }, async t => {
    const { policyOrigin, issuer, signIn } = await organizationBrowser(t);
    const admin = await signIn("test-admin");
    await openOrganization(admin, policyOrigin);
    const url = policyOrigin + "/v1/organization";
    await admin.fill("#subject", "foreign-admin");
    const denied = admin.waitForResponse(url + "/membership");
    await admin.getByRole("button", { name: "Add member" }).click();
    assert.equal((await denied).status(), 403);
    await admin.getByText("This organization action was denied.").waitFor();
    assert.equal(await admin.inputValue("#subject"), "foreign-admin");
    assert.deepEqual((await (await admin.request.get(url)).json()).groups, [{ id: "qa-readers", members: [] }]);

    // Replace the cookie without notifying the old tab, then submit a valid group name.
    await admin.fill("#group-id", "unsent");
    issuer.setClaims({ sub: "foreign-admin" });
    assert.equal((await admin.request.get(policyOrigin + "/auth/login")).status(), 200);
    const stale = admin.waitForResponse(url + "/group");
    await admin.getByRole("button", { name: "Create group" }).click();
    assert.equal((await stale).status(), 403);
    await assertOrganizationClosed(admin);
    assert.deepEqual((await (await admin.request.get(url)).json()).groups, []);
  });

test(browserNames.get(offlineBrowser) + " Organization admin binds the post-save refresh to the original sign-in", { timeout: 30_000 }, async t => {
  const { policyOrigin, issuer, signIn } = await organizationBrowser(t);
  const admin = await signIn("test-admin");
  await openOrganization(admin, policyOrigin);
  const url = policyOrigin + "/v1/organization";
  const { route, reply } = await holdOrganizationReply(admin, url + "/membership",
    () => admin.getByRole("button", { name: "Add member" }).click());
  assert.equal(reply.status(), 200);
  issuer.setClaims({ sub: "foreign-admin" });
  assert.equal((await admin.request.get(policyOrigin + "/auth/login")).status(), 200);
  const read = admin.waitForResponse(url);
  await route.fulfill({ response: reply });
  assert.equal((await read).status(), 401);
  await assertOrganizationClosed(admin);
  assert.deepEqual((await (await admin.request.get(url)).json()).groups, []);
});

test(browserNames.get(offlineBrowser) + " Organization admin discards a delayed group list after sign-out", { timeout: 30_000 }, async t => {
  const { policyOrigin, signIn } = await organizationBrowser(t);
  const admin = await signIn("test-admin");
  await openOrganization(admin, policyOrigin);
  const account = await admin.context().newPage();
  await account.goto(policyOrigin);
  await account.locator("#account-button").waitFor();
  const { route, reply } = await holdOrganizationReply(admin, policyOrigin + "/v1/organization",
    () => admin.getByRole("button", { name: "Add member" }).click());
  assert.deepEqual((await reply.json()).groups, [{ id: "qa-readers", members: ["test-member"] }]);
  await account.click("#account-button");
  await account.click("#sign-out");
  await account.locator("#sign-in-link").waitFor();
  await assertOrganizationClosed(admin);
  await route.fulfill({ response: reply });
  await assertOrganizationClosed(admin);
  assert.equal(await admin.textContent("#status"), "Organization access closed. Sign in again.");
});

testWithWalletUnavailable("standalone " + browserNames.get(offlineBrowser) + " opens the same vault through approved SSO and primary fallback",
  "https://sso.example.test", { timeout: 90_000 }, verifyConfiguredSignIn);

async function verifyConfiguredSignIn(t, outage) {
  const [port, tls, originalKeys, workKeys] = await Promise.all([
    reservePort(), createOidcTls(), createIdentityFixture(), createIdentityFixture(),
  ]);
  const vaultOrigin = "https://127.0.0.1:" + port;
  const primary = await startOidcIssuer(tls, vaultOrigin + "/auth/callback", originalKeys);
  const work = await startOidcIssuer(tls, vaultOrigin + "/auth/callback/work", workKeys);
  let vault, browser;
  const allowed = [vaultOrigin, primary.issuer, work.issuer];
  const unexpected = [];
  const item = "Sign-in continuity fixture";

  async function openBrowser() {
    const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 320, height: 768 } });
    context.setDefaultTimeout(15_000);
    await context.route("**/*", route => {
      const requested = new URL(route.request().url()).origin;
      if (allowed.includes(requested)) return route.continue();
      unexpected.push(requested);
      return route.abort();
    });
    const page = await context.newPage();
    await page.goto(vaultOrigin);
    await activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
    await page.getByRole("heading", { name: "Choose a sign-in provider" }).waitFor();
    return page;
  }

  async function verifyRequiredProvider(items) {
    primary.setClaims({ sub: "work-only" });
    const restricted = await openBrowser();
    await activate(restricted, restricted.getByRole("link", { name: "Primary sign-in", exact: true }));
    await restricted.getByRole("heading", { name: "Could not sign in" }).waitFor();
    assert.equal((await restricted.request.get(vaultOrigin + "/v1/session")).status(), 401);
    work.setMode("valid");
    work.setClaims({ sub: "work-only-binding" });
    await activate(restricted, restricted.getByRole("link", { name: "Choose a sign-in provider" }));
    await activate(restricted, restricted.getByRole("link", { name: "Work SSO" }));
    await restricted.locator("#create-personal").waitFor();
    assert.equal((await restricted.request.get(items)).status(), 403);
  }

  try {
    vault = createVaultServer({
      dbPath: ":memory:", origin: vaultOrigin, tls, oidc: primary, jwks: originalKeys.operatorJwks,
      providers: [{ ...work, id: "work", label: "Work SSO", algorithm: "ES256", jwks: workKeys.operatorJwks }],
      accounts: [{ tenant: "sign-in-fixture", subject: "primary-owner",
        signIn: { allowPrimary: true, bindings: [{ issuer: work.issuer, subject: "work-owner" }] } },
        { tenant: "sign-in-fixture", subject: "work-only",
          signIn: { allowPrimary: false, bindings: [{ issuer: work.issuer, subject: "work-only-binding" }] } }],
      walletLookup: outage.adapter,
      trustedAndroidCertificate: new Array(32).fill("BA").join(":"),
      oidcFetch: trustedLoopbackFetch(tls.cert, allowed),
    });
    vault.listen(port, "127.0.0.1");
    await once(vault, "listening");
    browser = await launchTestBrowser(t, offlineBrowser);
    primary.setClaims({ sub: "primary-owner" });
    work.setClaims({ sub: "work-owner" });
    const setup = await openBrowser();
    await assertReflow(setup);
    await scan(setup, "provider choice");
    await activate(setup, setup.getByRole("link", { name: "Work SSO" }));
    await unlock(setup, true);
    await activate(setup, setup.getByRole("button", { name: "New item", exact: true }));
    await enterText(setup, setup.locator("#title"), item);
    await enterText(setup, setup.locator("#item-field-website"), outage.website);
    await enterText(setup, setup.locator("#item-field-password"), password);
    await activate(setup, setup.getByRole("button", { name: "Save item" }));
    await setup.getByRole("heading", { name: item, exact: true }).waitFor();

    await outage.verifyLookup(setup);
    const { id } = await (await setup.request.get(vaultOrigin + "/v1/vault")).json();
    const items = vaultOrigin + "/v1/vault/" + id + "/items";
    const before = await (await setup.request.get(items)).json();
    assert.deepEqual(before.map(row => row.version), [1]);

    work.setMode("failure");
    const fallback = await openBrowser();
    await activate(fallback, fallback.getByRole("link", { name: "Work SSO" }));
    await fallback.getByRole("heading", { name: "Could not sign in" }).waitFor();
    assert.equal((await fallback.request.get(vaultOrigin + "/v1/session")).status(), 401);
    await readLocalHelp(fallback, vaultOrigin, "Get help with sign-in", async () => {
      await expectHelpTarget(fallback, vaultOrigin, "sign-in", "Trouble signing in");
      await fallback.getByText(/If you started in the Android app/).waitFor();
      assert.equal(await fallback.evaluate(() => document.referrer), "");
    });
    // Returning from help can replay an already consumed callback. Force a
    // new request even when Back restored the original page from memory.
    await fallback.goBack();
    const replay = await fallback.reload();
    assert.equal(replay.status(), 401);
    assert.equal(await fallback.locator('a[href^="/auth/"]').count(), 0);
    await activate(fallback, fallback.getByRole("link", { name: "return to the web vault" }));
    await activate(fallback, fallback.getByRole("link", { name: "Sign in", exact: true }));
    await activate(fallback, fallback.getByRole("link", { name: "Primary sign-in", exact: true }));
    await fallback.locator("#unlock").waitFor();
    assert.equal(await fallback.getByText(item, { exact: true }).isVisible(), false);
    await unlock(fallback);
    await activate(fallback, fallback.getByRole("button", { name: item, exact: true }));
    await fallback.getByRole("heading", { name: item, exact: true }).waitFor();
    await outage.verifyLookup(fallback);
    await fallback.click("#show");
    assert.ok(await fallback.textContent("#protected-fields dd") === password, "Expected the original login after fallback");
    await verifyRequiredProvider(items);
    assert.deepEqual(await (await fallback.request.get(items)).json(), before);
    assert.deepEqual(unexpected, []);
  } finally {
    await browser?.close();
    if (vault?.listening) await closeHttpsServer(vault);
    await Promise.all([primary.close(), work.close()]);
  }
}

testWithWalletUnavailable("standalone " + browserNames.get(offlineBrowser) + " enforces the offline window and locks on directory suspension",
  "https://directory.example.test", { timeout: 60_000 }, verifyDirectorySuspension);

async function verifyDirectorySuspension(t, outage) {
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const directoryOrigin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, directoryOrigin + "/auth/callback", identities);
  const https = trustedLoopbackFetch(tls.cert, [directoryOrigin, issuer.issuer]);
  const token = randomBytes(32).toString("base64url");
  const tenant = "directory-fixture";
  const organization = "fixture-org";
  const subject = "fixture-user";
  const externalId = "fixture-object";
  let vault, browser;

  async function reconcile(revision, active) {
    const response = await https(directoryOrigin + "/v1/directory/work/user", {
      method: "PUT", headers: { "Content-Type": "application/json", Authorization: "Bearer " + token },
      body: JSON.stringify({ externalId, revision, active, groups: [] }), signal: AbortSignal.timeout(5000),
    });
    assert.equal(response.status, 200);
  }

  async function enroll(create = false) {
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    context.setDefaultTimeout(8000);
    const page = await context.newPage();
    await page.goto(directoryOrigin, { waitUntil: "domcontentloaded", timeout: 20_000 });
    await activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
    await page.locator("#locked").waitFor();
    if (create) {
      await unlock(page, true);
      await activate(page, page.getByRole("button", { name: "New item", exact: true }));
      await enterText(page, page.locator("#title"), "Directory offline fixture");
      await enterText(page, page.locator("#item-field-website"), outage.website);
      await enterText(page, page.locator("#item-field-password"), password);
      await activate(page, page.getByRole("button", { name: "Save item" }));
      await page.getByRole("heading", { name: "Directory offline fixture" }).waitFor();
      await outage.verifyLookup(page);
    }
    await page.goto(directoryOrigin + "/offline/");
    await page.getByRole("button", { name: "Enable offline access" }).waitFor();
    await unlock(page);
    await page.waitForFunction(() => Boolean(navigator.serviceWorker.controller));
    const snapshot = await readCachedVault(page);
    assert.ok(Number.isSafeInteger(snapshot.checkedAt));
    await context.setOffline(true);
    return { page, context, checkedAt: snapshot.checkedAt };
  }

  try {
    vault = createVaultServer({
      origin: directoryOrigin, tls, dbPath: ":memory:", oidc: issuer, jwks: identities.operatorJwks, oidcFetch: https,
      walletLookup: outage.adapter,
      directories: [{ id: "work", tenant, organization, groups: [], token }],
      accounts: [{ subject, tenant, organization: { id: organization, role: "member" },
        directory: { connector: "work", externalId } }],
    });
    vault.listen(port, "127.0.0.1");
    await once(vault, "listening");
    await reconcile(1, true);
    issuer.setClaims({ sub: subject });
    browser = await launchTestBrowser(t, offlineBrowser);
    const reconnect = await enroll(true);
    const expiry = await enroll();
    const resumed = await enroll();

    // Hold a real authorization code at the issuer until the account has been reactivated.
    const pending = await browser.newPage({ ignoreHTTPSErrors: true });
    pending.setDefaultTimeout(8000);
    issuer.setInteractiveAuthorization(true);
    await pending.goto(directoryOrigin + "/auth/login");
    const finish = pending.getByRole("link", { name: "Continue as disposable operator" });
    await finish.waitFor();
    issuer.setInteractiveAuthorization(false);
    await reconcile(2, false);
    if (offlineBrowser === "firefox") await reconnect.page.clock.install();
    await reconnect.page.reload();
    await unlock(reconnect.page);
    await activate(reconnect.page, reconnect.page.getByRole("button", { name: "Directory offline fixture", exact: true }));
    const draftTitle = "Directory offline draft";
    await enterText(reconnect.page, reconnect.page.getByRole("textbox", { name: "Title" }), draftTitle);
    await activate(reconnect.page, reconnect.page.getByRole("button", { name: "Save local edit" }));
    await reconnect.page.getByRole("button", { name: draftTitle + " · Pending sync", exact: true }).waitFor();
    const { drafts } = await readCachedVault(reconnect.page);
    assert.equal(drafts.length, 1);
    assert.equal(JSON.stringify(drafts).includes(draftTitle), false);

    const offlineWindow = 24 * 60 * 60 * 1000;
    const remaining = 60_000;
    async function expectExpired({ page, checkedAt }, advanceToExpiry) {
      const deadline = checkedAt + offlineWindow;
      await page.clock.install({ time: new Date(deadline - remaining) });
      await page.reload();
      await unlock(page);
      await activate(page, page.getByRole("button", { name: "Directory offline fixture", exact: true }));
      await activate(page, page.getByRole("button", { name: "Show password", exact: true }));
      const revealed = page.getByLabel("Password", { exact: true });
      assert.ok(await revealed.inputValue() === password, "The allowed window preserves ordinary password access");
      await advanceToExpiry(page, deadline);
      await page.getByText("Offline access has expired. Connect and sign in to renew it.", { exact: true }).waitFor();
      assert.equal(await page.locator("#unlocked").isVisible(), false);
      assert.equal(await revealed.count(), 0);
      await page.reload();
      await page.getByText("Connect and sign in to enable or renew offline access.", { exact: true }).waitFor();
      assert.equal(await page.locator("#offline-unlock").isVisible(), false);
    }

    await expectExpired(expiry, page => page.clock.fastForward(remaining));
    await expectExpired(resumed, async (page, deadline) => {
      // A resumed page can observe the new wall time before delayed timers run.
      await page.clock.setSystemTime(deadline);
      await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    });

    await reconnectOfflinePage(reconnect.page);
    await reconnect.page.getByText("Sign in to the same vault to continue.", { exact: false }).waitFor();
    assert.equal(await reconnect.page.locator("#unlocked").isVisible(), false);
    const suspended = await readCachedVault(reconnect.page);
    assert.equal(suspended.checkedAt, null);
    assert.deepEqual(suspended.drafts, drafts);
    await reconnect.context.setOffline(true);
    await reconnect.page.reload();
    await reconnect.page.getByText("Connect and sign in to enable or renew offline access.", { exact: true }).waitFor();
    assert.equal(await reconnect.page.locator("#offline-unlock").isVisible(), false);

    await reconcile(3, true);
    await activate(pending, finish);
    await pending.getByRole("heading", { name: "Could not sign in" }).waitFor();
    assert.equal((await pending.request.get(directoryOrigin + "/v1/session")).status(), 401);
    await activate(pending, pending.getByRole("link", { name: "Try signing in again" }));
    await pending.locator("#locked").waitFor();
    assert.equal(await pending.isVisible("#unlocked"), false);
    await unlock(pending);
    await activate(pending, pending.getByRole("button", { name: "Directory offline fixture", exact: true }));
    await outage.verifyLookup(pending);
    await pending.click("#history-button");
    await pending.waitForSelector("#history li");
    assert.deepEqual(await pending.locator("#history li span").allTextContents(), ["Version 1 · current"]);
    await pending.click("#show");
    assert.ok(await pending.textContent("#protected-fields dd") === password, "Expected the original directory login");
  } finally {
    await browser?.close();
    if (vault?.listening) await closeHttpsServer(vault);
    await issuer.close();
  }
}

test("standalone " + chromiumClient + " links a family benefit and keeps the personal vault after work offboarding", { timeout: 60_000 }, async () => {
  const [port, tls, personalKeys, workKeys] = await Promise.all([
    reservePort(), createOidcTls(), createIdentityFixture(), createIdentityFixture(),
  ]);
  const vaultOrigin = "https://127.0.0.1:" + port;
  const primary = await startOidcIssuer(tls, vaultOrigin + "/auth/callback", personalKeys);
  const work = await startOidcIssuer(tls, vaultOrigin + "/auth/callback/work", workKeys);
  const allowed = [vaultOrigin, primary.issuer, work.issuer];
  const unexpected = [];
  const https = trustedLoopbackFetch(tls.cert, allowed);
  const token = randomBytes(32).toString("base64url");
  const tenant = "work-fixture";
  const externalId = "employee-object";
  const personalSubject = "home-owner";
  const item = "Personal item after offboarding";
  let browser, vault;

  async function reconcile(revision, active) {
    const response = await https(vaultOrigin + "/v1/directory/work/user", {
      method: "PUT", headers: { "Content-Type": "application/json", Authorization: "Bearer " + token },
      body: JSON.stringify({ externalId, revision, active, groups: [] }), signal: AbortSignal.timeout(5000),
    });
    assert.equal(response.status, 200);
  }

  async function signIn(label) {
    const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 320, height: 768 } });
    context.setDefaultTimeout(8000);
    await context.route("**/*", route => {
      const origin = new URL(route.request().url()).origin;
      if (allowed.includes(origin)) return route.continue();
      unexpected.push(origin);
      return route.abort();
    });
    const page = await context.newPage();
    await page.goto(vaultOrigin);
    await activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
    await activate(page, page.getByRole("link", { name: label, exact: true }));
    await activate(page, page.getByRole("button", { name: "Account menu", exact: true }));
    await activate(page, page.getByRole("button", { name: "Account", exact: true }));
    await page.getByRole("link", { name: "Family benefit", exact: true }).waitFor();
    await page.keyboard.press("Escape");
    return page;
  }

  try {
    vault = createVaultServer({
      dbPath: ":memory:", origin: vaultOrigin, tls, oidc: primary, jwks: personalKeys.operatorJwks, oidcFetch: https,
      providers: [{ ...work, id: "work", label: "Work SSO", algorithm: "ES256", jwks: workKeys.operatorJwks }],
      directories: [{ id: "work", tenant, organization: "fixture", groups: [], token }],
      accounts: [{ subject: "employee", tenant, organization: { id: "fixture", role: "member" },
        directory: { connector: "work", externalId }, familyBenefit: { personalSubject },
        signIn: { allowPrimary: false, bindings: [{ issuer: work.issuer, subject: "work-user" }] } },
      { subject: personalSubject, tenant: "home-fixture", family: { id: "family", bootstrapOrganizer: true } }],
    });
    vault.listen(port, "127.0.0.1");
    await once(vault, "listening");
    await reconcile(1, true);
    primary.setClaims({ sub: personalSubject });
    work.setClaims({ sub: "work-user" });
    browser = await chromium.launch({ ...browserSource, headless: true, args: ["--ignore-certificate-errors"] });

    const personal = await signIn("Primary sign-in");
    await unlock(personal, true);
    await activate(personal, personal.getByRole("button", { name: "New item", exact: true }));
    await enterText(personal, personal.locator("#title"), item);
    await enterText(personal, personal.locator("#item-field-password"), password);
    await activate(personal, personal.getByRole("button", { name: "Save item" }));
    await personal.getByRole("heading", { name: item, exact: true }).waitFor();

    const worker = await signIn("Work SSO");
    await activate(worker, worker.getByRole("button", { name: "Account menu", exact: true }));
    await activate(worker, worker.getByRole("button", { name: "Account", exact: true }));
    await activate(worker, worker.getByRole("link", { name: "Family benefit", exact: true }));
    await activate(worker, worker.getByRole("button", { name: "Offer family benefit" }));
    await worker.getByText("Family benefit offered.", { exact: false }).waitFor();
    assert.equal(await worker.getByRole("button", { name: "Accept family benefit" }).isVisible(), false);

    await activate(personal, personal.getByRole("button", { name: "Account menu", exact: true }));
    await activate(personal, personal.getByRole("button", { name: "Account", exact: true }));
    await activate(personal, personal.getByRole("link", { name: "Family benefit", exact: true }));
    await personal.getByRole("link", { name: "Manage family" }).waitFor();
    await assertReflow(personal);
    await scan(personal, "family benefit offer");
    await activate(personal, personal.getByRole("button", { name: "Accept family benefit" }));
    await personal.getByText("Family benefit active.", { exact: true }).waitFor();

    await reconcile(2, false);
    await worker.reload();
    await worker.getByText("Sign in to view this benefit.", { exact: true }).waitFor();
    await personal.reload();
    await personal.getByText("Family benefit ended.", { exact: true }).waitFor();
    await activate(personal, personal.getByRole("link", { name: "Personal vault", exact: true }));
    await unlock(personal);
    await personal.getByRole("button", { name: item, exact: true }).waitFor();
    await personal.goBack();
    await personal.getByText("Family benefit ended.", { exact: true }).waitFor();
    const otherTab = await personal.context().newPage();
    await otherTab.goto(vaultOrigin);
    await activate(otherTab, otherTab.getByRole("button", { name: "Account menu", exact: true }));
    await activate(otherTab, otherTab.getByRole("button", { name: "Sign out", exact: true }));
    await personal.getByText("Sign in to view this benefit.", { exact: true }).waitFor();
    assert.deepEqual(unexpected, []);
  } finally {
    await browser?.close();
    if (vault?.listening) await closeHttpsServer(vault);
    await Promise.all([primary.close(), work.close()]);
  }
});

async function readLocalHelp(page, origin, link, inspect) {
  const traffic = [];
  async function staticOnly(route) {
    const request = route.request();
    if (request.method() === "GET" && request.url() === origin + "/assets/vault.css" &&
        request.resourceType() === "stylesheet") return route.continue();
    if (request.method() === "GET" && request.url() === origin + "/help/" && request.isNavigationRequest()) {
      traffic.push("guide");
      return route.continue();
    }
    // An unexpected request may contain callback parameters. Do not print them.
    traffic.push("unexpected request");
    return route.abort();
  }

  const context = page.context();
  await context.route("**/*", staticOnly);
  try {
    await activate(page, page.getByRole("link", { name: link, exact: true }));
    await page.getByRole("heading", { name: "Help and support", exact: true }).waitFor();
    await page.waitForLoadState();
    assert.equal(await page.locator("form, input, script, iframe").count(), 0);
    await inspect();
    assert.deepEqual(traffic, ["guide"]);
  } finally {
    await context.unroute("**/*", staticOnly);
  }
}

async function expectHelpTarget(page, origin, anchor, title) {
  await page.waitForURL(origin + "/help/#" + anchor);
  await page.getByRole("heading", { name: title, exact: true }).and(page.locator(":target")).waitFor();
}

async function checkSignInHelp(page, issuer, origin) {
  const link = name => page.getByRole("link", { name, exact: true });
  const apiFailure = await page.request.get(origin + "/auth/callback");
  assert.equal(apiFailure.status(), 401);
  assert.match(apiFailure.headers()["content-type"], /^application\/json/);
  assert.equal((await apiFailure.json()).code, "unauthenticated");

  async function expectFailure(status) {
    const [response] = await Promise.all([
      page.waitForResponse(r => new URL(r.url()).pathname === "/auth/callback"),
      activate(page, link("Sign in")),
    ]);
    assert.equal(response.status(), status);
    assert.match(response.headers()["content-type"], /^text\/html/);
    assert.equal(response.headers()["cache-control"], "no-store");
    assert.equal(response.headers()["referrer-policy"], "no-referrer");
    await page.getByRole("heading", { name: "Could not sign in" }).waitFor();
    const html = await response.text();
    for (const artifact of issuer.artifacts) assert.ok(!html.includes(artifact), "No provider details in the page");
    assert.equal(await link("Try signing in again").getAttribute("href"), "/auth/login");
    assert.equal(await link("Choose a sign-in provider").count(), 0);
    assert.equal((await page.request.get(origin + "/v1/vault")).status(), 401);
    await assertReflow(page);
  }

  issuer.setAuthorizationError(true);
  await expectFailure(401);
  assert.equal(issuer.tokenAttempts.length, 0);
  await scan(page, "single provider sign-in help");
  await readLocalHelp(page, origin, "Get help with sign-in", async () => {
    await expectHelpTarget(page, origin, "sign-in", "Trouble signing in");
    assert.equal(await page.evaluate(() => document.referrer), "");
    await page.getByText(/Use the private support contact your deployment operator shared/).waitFor();
  });
  await activate(page, link("Open the vault"));

  issuer.setAuthorizationError(false);
  issuer.setMode("failure");
  await expectFailure(503);
  await page.getByText(/sign-in service is temporarily unavailable/).waitFor();
  issuer.setMode("valid");
  await activate(page, link("Try signing in again"));
  await page.getByRole("button", { name: "Create personal vault" }).waitFor();
}

testVaultRecovery(walletClient + " gets onboarding and routes support", { timeout: 60_000 }, async (t, outage) => {
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const vaultOrigin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, vaultOrigin + "/auth/callback", identities);
  const publicIssues = "https://github.com/opensoft/openPass-code/issues";
  const item = "Standalone onboarding fixture";
  let vault, browser;
  let publicNavigation = false;
  const unexpected = [];

  try {
    issuer.setClaims({ sub: "onboarding-fixture" });
    vault = createVaultServer({
      origin: vaultOrigin, tls, dbPath: ":memory:", oidc: issuer, jwks: identities.operatorJwks,
      walletLookup: outage.adapter,
      accounts: [{ tenant: "support-fixture", subject: "onboarding-fixture" }],
      oidcFetch: trustedLoopbackFetch(tls.cert, [vaultOrigin, issuer.issuer]),
    });
    vault.listen(port, "127.0.0.1");
    await once(vault, "listening");
    browser = await launchTestBrowser(t, walletBrowser);
    const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 320, height: 768 } });
    context.setDefaultTimeout(8000);
    await context.route("**/*", async route => {
      const request = route.request();
      const url = new URL(request.url());
      if ([vaultOrigin, issuer.issuer].includes(url.origin)) return route.continue();
      if (request.url() === publicIssues && request.isNavigationRequest()) {
        assert.equal(request.method(), "GET");
        assert.equal(request.postData(), null);
        assert.equal(request.headers().referer, undefined);
        publicNavigation = true;
        return route.fulfill({ status: 200, body: "Public issue route fixture" });
      }
      unexpected.push(request.url());
      return route.abort();
    });
    const page = await context.newPage();
    await page.goto(vaultOrigin);
    await page.getByRole("link", { name: "Sign in", exact: true }).waitFor();
    await readLocalHelp(page, vaultOrigin, "Help and support", async () => {
      await page.getByRole("heading", { name: "Set up your vault", exact: true }).waitFor();
      await assertReflow(page);
      await scan(page, "standalone help");
      await activate(page, page.getByRole("link", { name: "Contact support", exact: true }));
      await expectHelpTarget(page, vaultOrigin, "contact", "Contact support");
      await page.getByText(/Use the private support contact your deployment operator shared/).waitFor();
      assert.equal(publicNavigation, false);
    });
    await activate(page, page.getByRole("link", { name: "open the public GitHub issues", exact: true }));
    await page.waitForURL(publicIssues);
    assert.equal(publicNavigation, true);

    await page.goto(vaultOrigin);
    await checkSignInHelp(page, issuer, vaultOrigin);
    await unlock(page, true);
    await activate(page, page.getByRole("button", { name: "New item", exact: true }));
    await enterText(page, page.locator("#title"), item);
    await enterText(page, page.locator("#item-field-website"), outage.website);
    await enterText(page, page.locator("#item-field-password"), password);
    await activate(page, page.getByRole("button", { name: "Save item" }));
    await page.getByRole("heading", { name: item, exact: true }).waitFor();
    await outage.verifyLookup(page);
    await activate(page, page.getByRole("button", { name: "Lock vault", exact: true }));
    await page.getByRole("heading", { name: "Unlock your vault" }).waitFor();
    await readLocalHelp(page, vaultOrigin, "Help and support", async () => {
      await activate(page, page.getByRole("link", { name: "Device help", exact: true }));
      await expectHelpTarget(page, vaultOrigin, "device", "Why is Personal still locked?");
      await page.getByText(/A green Device verified bar confirms/).waitFor();
      await activate(page, page.getByRole("link", { name: "Recovery help", exact: true }));
      await expectHelpTarget(page, vaultOrigin, "recovery", "Trouble unlocking");
      await page.getByText(/previously activated emergency kit/).waitFor();
      assert.equal(await page.getByText(item, { exact: true }).count(), 0);
    });
    await activate(page, page.getByRole("link", { name: "Open the vault", exact: true }));
    await page.getByRole("heading", { name: "Unlock your vault", exact: true }).waitFor();
    await unlock(page);
    await page.getByRole("button", { name: item, exact: true }).waitFor();
    assert.deepEqual(unexpected, []);
  } finally {
    await browser?.close();
    if (vault?.listening) await closeHttpsServer(vault);
    await issuer.close();
  }
});

test("standalone " + chromiumClient + " opens an eligible agent sign-in page only after current owner approval", { timeout: 60_000 }, async () => {
  let now = Date.now();
  const clock = () => now;
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture(clock)]);
  const vaultOrigin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, vaultOrigin + "/auth/callback", identities);
  const token = randomBytes(32).toString("base64url");
  const agentPath = "/v1/browser-handoff/agents/fixture-agent";
  const subject = "browser-handoff-owner";
  let vault, browser, site;

  try {
    site = await startLoginSite(tls);
    const destination = "https://127.0.0.2:" + site.address().port + "/sign-in";
    issuer.setClaims({ sub: subject });
    const https = trustedLoopbackFetch(tls.cert, [vaultOrigin, issuer.issuer]);
    vault = createVaultServer({
      origin: vaultOrigin, tls, clock, dbPath: ":memory:", oidc: issuer, jwks: identities.operatorJwks, oidcFetch: https,
      accounts: [{ tenant: "browser-handoff", subject }],
      browserHandoffGrants: [{ agent: "fixture-agent", ownerSubject: subject, site: destination,
        expiresAt: new Date(now + 600_000).toISOString(), token }],
    });
    vault.listen(port, "127.0.0.1");
    await once(vault, "listening");
    const headers = { Authorization: "Bearer " + token, "Content-Type": "application/json" };
    const ask = (site, action, requestHeaders = headers) => https(vaultOrigin + agentPath, {
      method: "POST", headers: requestHeaders, body: JSON.stringify({ site, action }),
    });
    const enqueue = async () => {
      const response = await ask(destination, "open-sign-in");
      assert.equal(response.status, 201);
      return response.json();
    };
    const agentStatus = async (id, expectedStatus = 200) => {
      const response = await https(vaultOrigin + agentPath + "/" + id, { headers });
      assert.equal(response.status, expectedStatus);
      return response.json();
    };
    browser = await chromium.launch({ ...browserSource, headless: true, args: ["--ignore-certificate-errors"] });
    const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 320, height: 768 } });
    context.setDefaultTimeout(8000);
    const destinationRequests = [];
    await context.route("**/*", route => {
      const request = route.request();
      if ([vaultOrigin, issuer.issuer].includes(new URL(request.url()).origin)) return route.continue();
      destinationRequests.push({ url: request.url(), method: request.method(), referrer: request.headers().referer, body: request.postData() });
      return request.url() === destination ? route.continue() : route.abort();
    });

    const page = await context.newPage();
    await page.goto(vaultOrigin);
    await activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
    await activate(page, page.getByRole("button", { name: "Account menu", exact: true }));
    await activate(page, page.getByRole("button", { name: "Account", exact: true }));
    const handoff = page.getByRole("link", { name: "Browser sign-in requests" });
    await handoff.waitFor();
    await activate(page, handoff);
    const review = vaultOrigin + "/browser-handoff/";
    await page.waitForURL(review);
    const refresh = page.getByRole("button", { name: "Refresh" });
    const approve = page.getByRole("button", { name: "Approve and open" });

    assert.equal((await ask(destination, "open-sign-in", { "Content-Type": "application/json" })).status, 401);
    assert.equal((await ask("https://other.example.test/sign-in", "open-sign-in")).status, 403);
    assert.equal((await ask(destination + "/other", "open-sign-in")).status, 403);
    assert.equal((await ask(destination, "fill-password")).status, 403);
    await activate(page, refresh);
    await page.getByText("No pending requests.", { exact: true }).waitFor();
    assert.equal(await approve.count(), 0);
    assert.deepEqual(destinationRequests, []);

    const declined = await enqueue();
    await activate(page, refresh);
    await activate(page, page.getByRole("button", { name: "Decline" }));
    await page.getByText("Request declined.", { exact: true }).waitFor();
    await page.waitForURL(review);
    assert.deepEqual(await agentStatus(declined.id), { status: "declined" });
    assert.deepEqual(destinationRequests, []);

    now = declined.expiresAt;
    const expired = await enqueue();
    await activate(page, refresh);
    await approve.waitFor();
    now = expired.expiresAt;
    await activate(page, approve);
    await page.getByText("The decision could not be confirmed. Refresh before trying again.", { exact: true }).waitFor();
    await page.waitForURL(review);
    await agentStatus(expired.id, 403);
    assert.deepEqual(destinationRequests, []);

    const current = await enqueue();
    await activate(page, refresh);
    await page.getByText(destination, { exact: true }).waitFor();
    await page.getByText("fixture-agent requests to open this sign-in page", { exact: true }).waitFor();
    await assertReflow(page);
    await scan(page, "browser sign-in request");
    assert.deepEqual(destinationRequests, []);
    assert.deepEqual(await agentStatus(current.id), { status: "pending" });
    await activate(page, approve);
    await page.waitForURL(destination);
    await page.getByRole("heading", { name: "Login fixture" }).waitFor();
    assert.deepEqual(destinationRequests, [{ url: destination, method: "GET", referrer: undefined, body: null }]);
    assert.equal(await page.getByLabel("Password").inputValue(), "");
    assert.deepEqual(await agentStatus(current.id), { status: "approved" });
  } finally {
    await browser?.close();
    if (vault?.listening) await closeHttpsServer(vault);
    if (site?.listening) await closeHttpsServer(site);
    await issuer.close();
  }
});

test("standalone " + chromiumClient + " administrator approves and revokes a partner", { timeout: 60_000 }, async () => {
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const vaultOrigin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, vaultOrigin + "/auth/callback", identities);
  const token = randomBytes(32).toString("base64url");
  let vault, browser;
  try {
    issuer.setClaims({ sub: "partner-admin" });
    const https = trustedLoopbackFetch(tls.cert, [vaultOrigin, issuer.issuer]);
    vault = createVaultServer({
      origin: vaultOrigin, tls, dbPath: ":memory:", oidc: issuer, jwks: identities.operatorJwks, oidcFetch: https,
      accounts: [{ tenant: "partner-tenant", subject: "partner-admin", organization: { id: "partner-org", role: "administrator" } }],
      partnerIntegrations: [{ id: "fixture-partner", tenant: "partner-tenant", organization: "partner-org", operations: ["events"], token }],
    });
    vault.listen(port, "127.0.0.1");
    await once(vault, "listening");
    const machineRead = async () => (await https(vaultOrigin + "/v1/partners/fixture-partner/events", {
      headers: { Authorization: "Bearer " + token },
    })).status;

    browser = await chromium.launch({ ...browserSource, headless: true, args: ["--ignore-certificate-errors"] });
    const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 320, height: 768 } });
    context.setDefaultTimeout(8000);
    const page = await context.newPage();
    await page.goto(vaultOrigin);
    await activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
    await activate(page, page.getByRole("button", { name: "Account menu", exact: true }));
    await activate(page, page.getByRole("button", { name: "Account", exact: true }));
    const organization = page.getByRole("link", { name: "Organization", exact: true });
    await organization.waitFor();
    await activate(page, organization);
    const partners = page.getByRole("link", { name: "Partner integrations" });
    await partners.waitFor();
    await activate(page, partners);
    await page.getByText("Redacted events", { exact: true }).waitFor();
    const approve = page.getByRole("button", { name: "Approve access for fixture-partner" });
    const revoke = page.getByRole("button", { name: "Revoke access for fixture-partner" });
    await assertReflow(page);
    await scan(page, "configured partner awaiting administrator approval");
    assert.equal(await machineRead(), 403);
    await activate(page, approve);
    await assertFocus(revoke);
    assert.equal(await machineRead(), 200);
    await page.keyboard.press("Enter");
    await page.getByText("Partner access revoked.", { exact: true }).waitFor();
    assert.equal(await machineRead(), 403);
  } finally {
    await browser?.close();
    if (vault?.listening) await closeHttpsServer(vault);
    await issuer.close();
  }
});

testVaultRecovery(walletClient + " recovers a standalone web login",
  { timeout: 60_000 }, async (t, outage) => {
    const { origin, port, issuer, vault } = await createDesktopVaultFixture("web-recovery", outage);
    let browser;
    const unexpected = new Set();
    const allowed = new Set([origin, issuer.issuer]);
    try {
      vault.listen(port, "127.0.0.1");
      await once(vault, "listening");
      browser = await launchTestBrowser(t, walletBrowser);
      await exerciseClientRecovery(t, {
        client: walletClient + " web vault", outage,
        async launch() {
          const context = await browser.newContext({ ignoreHTTPSErrors: true });
          context.setDefaultTimeout(8000);
          await context.route(url => !allowed.has(url.origin), route => {
            unexpected.add(new URL(route.request().url()).origin);
            return route.abort();
          });
          const page = await context.newPage();
          await page.goto(origin + "/");
          return page;
        },
      });
      assert.deepEqual([...unexpected], [], "Recovery must stay on the standalone vault and identity provider");
    } finally {
      await browser?.close();
      if (vault.listening) await closeHttpsServer(vault);
      await issuer.close();
    }
  });

for (const [scenario, capabilities] of [
  ["an unsupported lookup version", ["passkey-lookup.future"]],
  ["a malformed scalar capability", "passkey-lookup.v10"],
]) {
  test("standalone " + browserNames.get(walletBrowser) + " preserves legacy wallet handoff and password access with " + scenario,
    { timeout: 60_000 }, t => verifyLookupFallback(t, capabilities));
}

async function verifyLookupFallback(t, capabilities) {
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const origin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, origin + "/auth/callback", identities);
  const temp = await mkdtemp(join(tmpdir(), "openpass-wallet-passkey-"));
  const dbPath = join(temp, "vault.sqlite");
  const subject = "passkey-holder";
  const tenant = "passkey-tenant";
  const site = "https://login.example.test";
  const reference = randomBytes(32).toString("base64url");
  const rejectedReference = randomBytes(32).toString("base64url");
  let available = true;
  const calls = [];
  let unsupportedProviderCalls = 0;
  let vault, browser;

  try {
    issuer.setClaims({ sub: subject });
    vault = createVaultServer({
      dbPath, origin, tls, oidc: issuer, jwks: identities.operatorJwks,
      oidcFetch: trustedLoopbackFetch(tls.cert, [origin, issuer.issuer]),
      accounts: [{ tenant, subject }, { tenant: "another-tenant", subject: "other-holder" }],
      walletLookup: {
        capabilities,
        enrolled() { unsupportedProviderCalls++; return true; },
        async request() {
          unsupportedProviderCalls++;
          return null;
        },
        async use() {
          unsupportedProviderCalls++;
          return "unavailable";
        },
      },
      async walletPreview(input) {
        calls.push(input);
        if (!available) throw new Error("wallet disconnected");
        const { actor, operation, reference: request } = input;
        if (actor.issuer !== issuer.issuer || actor.subject !== subject || actor.tenant !== tenant ||
            request.origin !== site || request.credentialRef !== reference) return "denied";
        return operation === "link" ? "approved" : "handed-off";
      },
    });
    vault.listen(port, "127.0.0.1");
    await once(vault, "listening");
    browser = await launchTestBrowser(t, walletBrowser);
    const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 320, height: 768 } });
    context.setDefaultTimeout(8000);
    const page = await context.newPage();
    let browserLookupRequests = 0;
    page.on("request", request => {
      if (new URL(request.url()).pathname.endsWith("/wallet-passkey/lookup")) browserLookupRequests++;
    });
    await page.goto(origin);
    await activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
    await unlock(page, true);
    await activate(page, page.getByRole("button", { name: "New item", exact: true }));
    await enterText(page, page.locator("#title"), "Wallet fixture login");
    await enterText(page, page.locator("#item-field-website"), site + "/sign-in");
    await enterText(page, page.locator("#item-field-password"), password);
    await activate(page, page.getByRole("button", { name: "Save item" }));
    await page.getByRole("heading", { name: "Wallet fixture login" }).waitFor();

    await page.getByText("openWallet passkey", { exact: true }).click();
    const section = page.locator("#wallet-passkey");
    await section.getByText("Link an approved reference for " + site + ".").waitFor();
    assert.equal(calls.length, 0);
    const referenceField = section.getByRole("textbox", { name: "Opaque wallet reference", exact: true });
    await enterText(page, referenceField, rejectedReference);
    await activate(page, section.getByRole("button", { name: "Link passkey" }));
    await page.getByText("The wallet could not approve that link. Check the account and exact website origin.").waitFor();
    await enterText(page, referenceField, reference);
    await activate(page, section.getByRole("button", { name: "Link passkey" }));
    await section.getByText("Passkey linked for " + site + ".").waitFor();
    await assertReflow(page);
    const use = section.getByRole("button", { name: "Continue in openWallet" });
    await use.waitFor();
    assert.equal(browserLookupRequests, 0);
    await scan(page, "newly linked passkey controls");
    t.diagnostic("The newly linked controls passed the full axe scan before reload");
    if (walletBrowser === "firefox") {
      const beforeReload = calls.length;
      await page.reload();
      await unlock(page);
      await activate(page, page.getByRole("button", { name: "Wallet fixture login" }));
      await page.getByText("openWallet passkey", { exact: true }).click();
      await section.getByText("Passkey linked for " + site + ".").waitFor();
      await use.waitFor();
      assert.equal(calls.length, beforeReload);
      assert.equal(browserLookupRequests, 0);
      await assertReflow(page);
      await scan(page, "reopened passkey controls");
      t.diagnostic("The link survived reload without a provider call and the reopened controls passed the full axe scan");
    }

    const route = await page.evaluate(async () => {
      const { id } = await (await fetch("/v1/vault")).json();
      const [{ id: item }] = await (await fetch("/v1/vault/" + id + "/items")).json();
      return "/v1/vault/" + id + "/items/" + item + "/wallet-passkey";
    });
    const useWith = ref => page.evaluate(async ({ route, ref }) => {
      const { csrf } = await (await fetch("/v1/session")).json();
      const { revision, itemVersion } = await (await fetch(route)).json();
      const response = await fetch(route, { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify({ itemVersion, revision, reference: ref }) });
      return response.status;
    }, { route, ref });
    const approvedRef = { provider: "openWallet", version: "openpass-wallet-preview-1", origin: site, credentialRef: reference };
    assert.equal(await useWith({ ...approvedRef, origin: "https://wrong.example.test" }), 403);
    assert.equal(await useWith({ ...approvedRef, version: "unreleased" }), 400);
    assert.equal(await useWith({ ...approvedRef, privateKey: "invalid-fixture-data" }), 400);
    assert.deepEqual(calls.map(call => call.operation), ["link", "link"]);

    const secondContext = await browser.newContext({ ignoreHTTPSErrors: true });
    const second = await secondContext.newPage();
    issuer.setClaims({ sub: "other-holder" });
    await second.goto(origin);
    await second.getByRole("link", { name: "Sign in", exact: true }).click();
    // The other holder has no Personal vault. Sign-in alone must not create one.
    await second.getByRole("button", { name: "Create personal vault", exact: true }).waitFor();
    assert.equal(await second.locator("#unlock-form").isVisible(), false);
    assert.equal(await second.evaluate(async path => (await fetch(path)).status, route), 403);
    await secondContext.close();

    await activate(page, section.getByRole("button", { name: "Continue in openWallet" }));
    await section.getByText("Continue in openWallet to sign in.").waitFor();
    assert.equal(calls.at(-1).reference.credentialRef, reference);
    assert.deepEqual(calls.at(-1).actor, { issuer: issuer.issuer, tenant, subject });
    assert.equal(browserLookupRequests, 0);
    const unavailable = await page.evaluate(async ({ route, site }) => {
      const { csrf } = await (await fetch("/v1/session")).json();
      const { revision, itemVersion, lookup } = await (await fetch(route)).json();
      const response = await fetch(route + "/lookup", {
        method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify({ operation: "lookup", itemVersion, revision, origin: site }),
      });
      return { lookup, status: response.status, result: await response.json() };
    }, { route, site });
    assert.deepEqual(unavailable, { lookup: false, status: 200, result: { status: "unavailable" } });
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const row = db.prepare("SELECT sealed, binding FROM vault_wallet_passkeys").get();
      assert.equal(JSON.stringify(row).includes(reference), false);
      assert.equal(JSON.stringify(row).includes(site), false);
    } finally {
      db.close();
    }
    available = false;
    await activate(page, section.getByRole("button", { name: "Continue in openWallet" }));
    await section.getByText("OpenWallet handoff is unavailable.").waitFor();
    await activate(page, page.getByRole("button", { name: "Show password" }));
    await page.getByText(password, { exact: true }).waitFor();
await activate(page, page.getByRole("button", { name: "Edit", exact: true }));
    await enterText(page, page.locator("#item-field-website"), "https://different.example.test/");
    await activate(page, page.getByRole("button", { name: "Save item" }));
    await page.getByText("Vault updated.").waitFor();
    await page.getByText("openWallet passkey", { exact: true }).click();
    await section.getByText("This link is unavailable for the saved website. You can remove it.").waitFor();
    assert.equal(await section.getByRole("button", { name: "Continue in openWallet" }).count(), 0);
    const providerCallCount = calls.length;
    await activate(page, section.getByRole("button", { name: "Unlink passkey" }));
    await section.getByText("Link an approved reference for https://different.example.test.").waitFor();
    assert.equal(await useWith(approvedRef), 403);
    assert.equal(calls.length, providerCallCount);
    assert.equal(browserLookupRequests, 1, "Only the explicit API check requested lookup");
    assert.equal(unsupportedProviderCalls, 0);
  } finally {
    await browser?.close();
    if (vault?.listening) await closeHttpsServer(vault);
    await issuer.close();
    await rm(temp, { recursive: true, force: true });
  }
}

const linuxWalletApp = process.env.OPENPASS_TEST_LINUX_WALLET_APP === "1";
const lookupClient = linuxWalletApp ? "Linux desktop" : "standalone " + walletClient;

test(lookupClient + " shows wallet-confirmed availability before linking and keeps passwords independent",
  { timeout: 70_000 }, async t => {
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const origin = "https://127.0.0.1:" + port;
  const site = "https://login.example.test";
  const otherSite = "https://other.example.test";
  const subject = "lookup-holder";
  const tenant = "lookup-tenant";
  const issuer = await startOidcIssuer(tls, origin + "/auth/callback", identities);
  const temp = await mkdtemp(join(tmpdir(), "openpass-wallet-lookup-"));
  const dbPath = join(temp, "vault.sqlite");
  const binding = randomBytes(32).toString("base64url");
  const reference = randomBytes(32).toString("base64url");
  const agentToken = randomBytes(32).toString("base64url");
  const agentPath = "/v1/browser-handoff/agents/wallet-scope-fixture";
  const recipient = "lookup-recipient";
  let enrolled = false;
  let retired = false;
  let unsafeResponse = false;
  let advertisedVersion = "passkey-lookup.v1";
  let withdrawOnReply = false;
  let cancelHandoff = false;
  let lookupStatus;
  let vault, browser, desktop, process, lines;
  const calls = [];
  const walletValues = new Set();
  const handoffOutcomes = [];
  const rawProviderExpiry = globalThis.process.env.OPENWALLET_FIXTURE_RAW_EXPIRY === "1";
  async function fixture(query) {
    if (!process) {
      if (query.fixture === "retire") {
        retired = true;
        return { status: "retired" };
      }
      if (query.fixture === "use") {
        return { status: !retired && query.origin === site && query.reference === reference ? "handed-off" : "denied" };
      }
      const envelope = { version: query.version, correlationId: query.correlationId };
      if (query.operation === "confirm") return { ...envelope, status: "confirmed", binding };
      if (query.operation === "link") return { ...envelope, status: "approved", reference };
      if (!(query.binding || query.reference)) return { ...envelope, status: "selection-required" };
      return { ...envelope, status: retired ? "reference-unavailable" : "available", expiresAt: Date.now() + 55_000 };
    }
    process.stdin.write(JSON.stringify(query) + "\n");
    const next = await lines.next();
    assert.equal(next.done, false, "The openWallet conformance provider exited early");
    const result = JSON.parse(next.value);
    // Leave margin between the fixture and server clocks while keeping
    // the response more than 60 seconds ahead of the simulated browser.
    if (!rawProviderExpiry && typeof result.expiresAt === "number") {
      result.expiresAt = Math.min(result.expiresAt, Date.now() + 55_000);
    }
    return result;
  }
  try {
    const {
      OPENWALLET_FIXTURE_PYTHON, OPENWALLET_FIXTURE_ROOT, OPENWALLET_FIXTURE_LIFECYCLE,
    } = globalThis.process.env;
    assert.equal(Boolean(OPENWALLET_FIXTURE_PYTHON), Boolean(OPENWALLET_FIXTURE_ROOT),
      "Set both provider fixture environment variables when using openWallet");
    assert.ok(!OPENWALLET_FIXTURE_LIFECYCLE || OPENWALLET_FIXTURE_PYTHON,
      "A wallet lifecycle scenario requires the pinned openWallet fixture");
    assert.ok(!rawProviderExpiry || OPENWALLET_FIXTURE_PYTHON,
      "Raw expiry qualification requires a pinned openWallet provider");
    if (linuxWalletApp) {
      assert.equal(globalThis.process.platform, "linux");
      assert.ok(walletBrowser === "chromium" && !braveExecutable, "Linux desktop requires the Chromium launcher fixture");
      assert.ok(OPENWALLET_FIXTURE_LIFECYCLE && rawProviderExpiry, "Use a provider lifecycle with unmodified expiry");
    }
    if (OPENWALLET_FIXTURE_PYTHON && OPENWALLET_FIXTURE_ROOT) {
      const { spawn } = await import("node:child_process");
      const { createInterface } = await import("node:readline");
      const providerRoot = resolve(OPENWALLET_FIXTURE_ROOT);
      const fixtureScript = fileURLToPath(new URL("../fixtures/openwallet-passkey-handoff.py", import.meta.url));
      process = spawn(OPENWALLET_FIXTURE_PYTHON, ["-B", fixtureScript], {
        cwd: providerRoot,
        env: { ...globalThis.process.env, PYTHONOPTIMIZE: "",
          PYTHONPATH: [providerRoot, join(providerRoot, "tests", "passkeys")].join(delimiter) },
        stdio: ["pipe", "pipe", "inherit"],
      });
      lines = createInterface({ input: process.stdout })[Symbol.asyncIterator]();
    }
    issuer.setClaims({ sub: subject });
    const https = trustedLoopbackFetch(tls.cert, [origin, issuer.issuer]);
    vault = createVaultServer({
      dbPath, origin, tls, oidc: issuer, jwks: identities.operatorJwks,
      accounts: [{ tenant, subject }, { tenant, subject: recipient }],
      oidcFetch: https,
      browserHandoffGrants: [{ agent: "wallet-scope-fixture", ownerSubject: subject, site: site + "/login",
        expiresAt: new Date(Date.now() + 180_000).toISOString(), token: agentToken }],
      walletLookup: {
        get capabilities() { return [advertisedVersion]; },
        enrolled: actor => enrolled && actor.issuer === issuer.issuer && actor.tenant === tenant && actor.subject === subject,
        async request(actor, query) {
          assert.equal(actor.subject, subject);
          assert.ok([site, otherSite].includes(query.origin), "The wallet receives only the fixture login origins");
          assert.ok(Object.keys(query).every(field => ["version", "correlationId", "operation", "origin", "binding", "reference"].includes(field)));
          calls.push(query.operation);
          if (query.origin === otherSite && query.operation === "lookup") {
            return { version: query.version, correlationId: query.correlationId, status: "selection-required" };
          }
          if (query.operation === "lookup" && lookupStatus) {
            return {
              version: query.version, correlationId: query.correlationId, status: lookupStatus,
              ...(lookupStatus === "no-match" && { expiresAt: Date.now() + 55_000 }),
            };
          }
          if (process && query.operation === "confirm") await new Promise(resolve => setTimeout(resolve, 16_000));
          const result = await fixture(query);
          if (withdrawOnReply && query.operation === "lookup" && result.status === "available") {
            withdrawOnReply = false;
            advertisedVersion = "passkey-lookup.future";
          }
          if (result.status === "confirmed") walletValues.add(result.binding);
          if (result.status === "approved") walletValues.add(result.reference);
          return unsafeResponse ? { ...result, username: "must not surface" } : result;
        },
        async use({ actor, operation, reference }) {
          assert.deepEqual(actor, { issuer: issuer.issuer, tenant, subject });
          assert.equal(operation, "use");
          assert.equal(reference.origin, site);
          assert.ok(walletValues.has(reference.credentialRef), "Handoff uses the issued wallet reference");
          if (cancelHandoff) return "cancelled";
          const result = await fixture({ fixture: "use", origin: reference.origin, reference: reference.credentialRef });
          assertFields(result, ["status"]);
          assert.ok(["handed-off", "denied"].includes(result.status), "Unexpected wallet handoff status");
          handoffOutcomes.push(result.status);
          return result.status;
        },
      },
    });
    vault.listen(port, "127.0.0.1");
    await once(vault, "listening");
    const viewport = { width: 320, height: 768 };
    let context, page;
    if (linuxWalletApp) {
      // The app trusts the fixture through its Chromium pin. Playwright's
      // intercepted route.fetch calls run in this separate Node test worker.
      const roots = getCACertificates();
      t.after(() => setDefaultCACertificates(roots));
      setDefaultCACertificates([tls.cert]);
      const { linuxLauncher } = await import("../linux/desktop/launcher.mjs");
      desktop = desktopSession(linuxLauncher(temp, origin, desktopFixturePin(tls)));
      page = await desktop.launch("holder");
      context = page.context();
      browser = context.browser();
      await page.setViewportSize(viewport);
      t.diagnostic("Linux app Chromium " + browser.version() + " / " + OPENWALLET_FIXTURE_LIFECYCLE);
    } else {
      browser = await launchTestBrowser(t, walletBrowser);
      context = await browser.newContext({ ignoreHTTPSErrors: true, viewport });
    }
    context.setDefaultTimeout(8000);
    await context.addInitScript(() => {
      // Android and the lookup server can disagree about wall-clock time.
      const wallClock = Date.now;
      Date.now = () => wallClock() - 10_000;
    });
    page ??= await context.newPage();
    const requestedItems = [];
    page.on("request", request => {
      const match = /\/items\/([^/]+)\/wallet-passkey\/lookup$/.exec(new URL(request.url()).pathname);
      if (match) requestedItems.push(match[1]);
    });
    async function createStandaloneLogin(title, website) {
      const state = page.waitForResponse(response => response.ok() && response.request().method() === "GET" &&
        /\/items\/[^/]+\/wallet-passkey$/.test(new URL(response.url()).pathname));
      await activate(page, page.getByRole("button", { name: "New item", exact: true }));
      await enterText(page, page.locator("#title"), title);
      await enterText(page, page.locator("#item-field-website"), website);
      await enterText(page, page.locator("#item-field-password"), password);
      await activate(page, page.getByRole("button", { name: "Save item", exact: true }));
      await page.getByRole("heading", { name: title, exact: true }).waitFor();
      const saved = await state;
      assert.equal((await saved.json()).lookup, false);
      return new URL(saved.url()).pathname.split("/").at(-2);
    }
    await page.goto(origin);
    await activate(page, page.getByRole("link", { name: "Sign in", exact: true }));
    await unlock(page, true);
    const otherItem = await createStandaloneLogin("Unselected login", otherSite + "/login");
    const selectedItem = await createStandaloneLogin("Lookup fixture", site + "/login");
    assert.notEqual(selectedItem, otherItem);
    const indicator = page.locator("#wallet-passkey-indicator");
    const announcement = page.locator("#wallet-passkey-announcement");
    const section = page.locator("#wallet-passkey");
    async function assertWalletAnnouncement(text) {
      await indicator.getByText(text, { exact: true }).waitFor();
      assert.equal(await announcement.textContent(), text);
      let labels;
      if (walletBrowser === "firefox") {
        // Firefox has no Chromium DevTools accessibility session. Inspect the
        // live region and its exposed status text in the page's ARIA snapshot.
        assert.equal(await announcement.getAttribute("aria-live"), "polite");
        assert.equal(await announcement.getAttribute("aria-atomic"), "true");
        const status = await announcement.ariaSnapshot();
        assert.match(status, /^- status:/);
        assert.ok(status.includes(text), "Firefox must expose the current wallet message");
        labels = await page.locator("body").ariaSnapshot();
      } else {
        const accessibility = await accessibilityTree(page);
        const spokenText = accessibility.find(node => node.role?.value === "StaticText" && node.name?.value === text &&
          accessibility.some(region => region.nodeId === node.parentId && region.role?.value === "status" &&
            region.properties?.some(property => property.name === "live" && property.value?.value === "polite") &&
            region.properties?.some(property => property.name === "atomic" && property.value?.value === true)));
        assert.ok(spokenText, "The wallet message must be in a polite atomic accessibility status region");
        labels = JSON.stringify(accessibility.map(({ name, value }) => [name?.value, value?.value]));
      }
      assert.ok(!labels.includes("must not surface") && [...walletValues].every(value => !labels.includes(value)),
        "Accessibility labels must omit wallet account metadata");
    }
    await page.getByText("openWallet passkey", { exact: true }).click();
    await section.getByText("OpenWallet handoff is unavailable.", { exact: true }).waitFor();
    await activate(page, page.getByRole("button", { name: "Show password" }));
    await page.getByText(password, { exact: true }).waitFor();
    assert.deepEqual(requestedItems, []);
    assert.deepEqual(calls, []);

    enrolled = true;
    await activate(page, section.getByRole("button", { name: "Refresh passkey link" }));
    await assertWalletAnnouncement("Check in openWallet");
    assert.deepEqual(requestedItems, [selectedItem]);
    assert.deepEqual(calls, ["lookup"]);
    await activate(page, section.getByRole("button", { name: "Check in openWallet" }));
    await indicator.getByText("Passkey in openWallet").waitFor({ timeout: 25_000 });
    await assertWalletAnnouncement("Passkey in openWallet");
    assert.equal(await section.getByRole("button", { name: "Continue in openWallet" }).isVisible(), false);
    assert.deepEqual(calls, ["lookup", "confirm", "lookup"]);
    await assertFocus(section.getByRole("button", { name: "Refresh passkey link" }));

    for (const [status, text] of [
      ["no-match", "No matching passkey in openWallet"],
      ["locked", "Unlock openWallet to check"],
      ["unavailable", "OpenWallet unavailable"],
    ]) {
      lookupStatus = status;
      await activate(page, section.getByRole("button", { name: "Refresh passkey link" }));
      await assertWalletAnnouncement(text);
      assert.equal(await section.getByRole("button", { name: "Link passkey", exact: true }).isVisible(), false);
      assert.equal(await section.getByRole("button", { name: "Continue in openWallet" }).isVisible(), false);
    }
    lookupStatus = undefined;

    const refreshWallet = section.getByRole("button", { name: "Refresh passkey link" });
    const lookupPath = "**/wallet-passkey/lookup";
    await duringAvailableLookup(() => page.getByRole("button", { name: "Lock vault", exact: true }).click());
    await page.locator("#locked").waitFor();
    assert.equal(await indicator.isVisible(), false);
    assert.equal(await announcement.textContent(), "");
    await unlock(page);
    await page.getByRole("button", { name: "Lookup fixture", exact: true }).click();
    await indicator.getByText("Passkey in openWallet").waitFor();
    await page.getByText("openWallet passkey", { exact: true }).click();
    await activate(page, section.getByRole("button", { name: "Link passkey", exact: true }));
    await section.getByRole("button", { name: "Continue in openWallet" }).waitFor();
    const auditDb = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const events = auditDb.prepare("SELECT action FROM vault_audit WHERE action IN (?, ?) ORDER BY rowid")
        .all("wallet_passkey_confirm_account", "wallet_passkey_link");
      assert.deepEqual(events.map(event => event.action), ["wallet_passkey_confirm_account", "wallet_passkey_link"]);
    } finally {
      auditDb.close();
    }
    const beforeExport = requestedItems.length;
    const migration = page.getByText("Vault migration", { exact: true });
    await migration.click();
    await enterText(page, page.getByLabel("Verify vault passphrase", { exact: true }), passphrase);
    const download = page.waitForEvent("download");
    await activate(page, page.getByRole("button", { name: "Download plaintext JSON", exact: true }));
    const exported = await download;
    try {
      const text = await readFile(await exported.path(), "utf8");
      const file = JSON.parse(text);
      assert.equal(file.items.length, 2);
      assert.deepEqual(new Set(file.items.map(item => item.summary.title)), new Set(["Lookup fixture", "Unselected login"]));
      const login = file.items.find(item => item.summary.title === "Lookup fixture");
      assertFields(login, ["secret", "summary"]);
      assert.ok(login.secret.password === password, "Export preserves the synthetic password");
      assert.equal(walletValues.size, 2, "The wallet issued a distinct binding and reference");
      assert.ok([...walletValues].every(value => !text.includes(value)), "Export omits the holder's binding and reference");
      assert.equal(requestedItems.length, beforeExport);
    } finally {
      await exported.delete();
    }
    await migration.click();

    const links = page.locator("#item-links");
    await links.getByText("Item links", { exact: true }).click();
    await links.getByText("No links for this item.", { exact: true }).waitFor();
    await links.getByLabel("Recipient account subject", { exact: true }).fill(recipient);
    await links.getByRole("button", { name: "Create item link", exact: true }).click();
    const shareField = links.getByLabel("New item link", { exact: true });
    await shareField.waitFor();
    const shareUrl = await shareField.inputValue();
    const [linkId, linkKey] = new URL(shareUrl).hash.slice(1).split(".");
    const recipientContext = await browser.newContext({ ignoreHTTPSErrors: true });
    try {
      issuer.setClaims({ sub: recipient });
      const recipientPage = await recipientContext.newPage();
      recipientPage.setDefaultTimeout(8000);
      await recipientPage.goto(origin);
      await recipientPage.getByRole("link", { name: "Sign in", exact: true }).click();
      await activate(recipientPage, recipientPage.getByRole("button", { name: "Account menu", exact: true }));
      await activate(recipientPage, recipientPage.getByRole("button", { name: "Vaults", exact: true }));
      await recipientPage.getByRole("link", { name: "Shared vaults", exact: true }).waitFor();
      await recipientPage.keyboard.press("Escape");
      await recipientPage.goto(shareUrl);
      const delivery = recipientPage.waitForResponse(response =>
        new URL(response.url()).pathname === "/v1/item-links/" + linkId + "/open" && response.ok());
      await recipientPage.getByRole("button", { name: "Reveal shared login", exact: true }).click();
      await recipientPage.getByRole("heading", { name: "Lookup fixture", exact: true }).waitFor();
      const { sealed } = await (await delivery).json();
      const fields = await recipientPage.evaluate(async ({ linkId, linkKey, sealed, expectedPassword }) => {
        const { openItemLink } = await import("../assets/crypto.mjs");
        const shared = await openItemLink(linkId, linkKey, sealed);
        return { keys: Object.keys(shared), passwordMatches: shared.password === expectedPassword };
      }, { linkId, linkKey, sealed, expectedPassword: password });
      assert.deepEqual(new Set(fields.keys), new Set(["password", "title", "username", "website"]));
      assert.equal(fields.passwordMatches, true);
      assert.equal(await recipientPage.locator("#wallet-passkey-indicator").count(), 0);
    } finally {
      await recipientContext.close();
      issuer.setClaims({ sub: subject });
    }
    const agentHeaders = { Authorization: "Bearer " + agentToken, "Content-Type": "application/json" };
    const queued = await https(origin + agentPath, {
      method: "POST", headers: agentHeaders, body: JSON.stringify({ site: site + "/login", action: "open-sign-in" }),
    });
    assert.equal(queued.status, 201);
    const handoff = await queued.json();
    assertFields(handoff, ["expiresAt", "id", "status"]);
    const agentStatus = await https(origin + agentPath + "/" + handoff.id, { headers: agentHeaders });
    assert.deepEqual(await agentStatus.json(), { status: "pending" });
    assert.deepEqual([...new Set(requestedItems)], [selectedItem]);

    const continueInWallet = section.getByRole("button", { name: "Continue in openWallet" });
    // A linked login can outlive the discovery version advertised by its wallet.
    // The old positive badge must not survive a refused handoff or a late reply.
    const unavailableLink = "Passkey linked · OpenWallet unavailable";
    const beforeDowngrade = calls.length;
    advertisedVersion = "passkey-lookup.future";
    await activate(page, continueInWallet);
    await section.getByText("OpenWallet handoff is unavailable.", { exact: true }).waitFor();
    assert.equal(await indicator.textContent(), unavailableLink);
    await assertWalletAnnouncement(unavailableLink);
    await assertFocus(refreshWallet);
    assert.equal(await continueInWallet.isVisible(), false);
    await section.getByRole("button", { name: "Unlink passkey", exact: true }).waitFor();
    assert.equal(calls.length, beforeDowngrade);
    assert.deepEqual(handoffOutcomes, []);

    advertisedVersion = "passkey-lookup.v1";
    withdrawOnReply = true;
    const [pending] = await Promise.all([page.waitForResponse(lookupPath), activate(page, refreshWallet)]);
    assert.deepEqual(await pending.json(), { status: "unavailable" });
    assert.equal(advertisedVersion, "passkey-lookup.future");
    await assertWalletAnnouncement(unavailableLink);
    assert.equal(await continueInWallet.isVisible(), false);
    advertisedVersion = "passkey-lookup.v1";
    await activate(page, refreshWallet);
    await assertWalletAnnouncement("Passkey in openWallet");
    await continueInWallet.waitFor();
    assert.deepEqual(calls.slice(beforeDowngrade), ["lookup", "lookup"]);
    t.diagnostic("Unsupported wallet versions cleared a linked match at handoff and during lookup. Refresh restored it without relinking.");

    cancelHandoff = true;
    await activate(page, continueInWallet);
    await section.getByText("Handoff cancelled.", { exact: true }).waitFor();
    await assertWalletAnnouncement("Passkey in openWallet");
    assert.equal(await continueInWallet.isVisible(), true);
    cancelHandoff = false;

    // Hold the response in the browser until a fresh supported lookup finishes.
    advertisedVersion = "passkey-lookup.future";
    await duringWalletReply(continueInWallet, "/wallet-passkey", "unavailable", async () => {
      advertisedVersion = "passkey-lookup.v1";
      const [fresh] = await Promise.all([page.waitForResponse(lookupPath), activate(page, refreshWallet)]);
      assert.equal((await fresh.json()).status, "available");
      await assertWalletAnnouncement("Passkey in openWallet");
    });
    await assertWalletAnnouncement("Passkey in openWallet");
    assert.equal(await continueInWallet.isVisible(), true);
    assert.deepEqual(handoffOutcomes, []);
    t.diagnostic("Cancellation preserved the current match. An older unavailable handoff did not replace a fresh lookup.");

    await activate(page, continueInWallet);
    await section.getByText("Continue in openWallet to sign in.", { exact: true }).waitFor();
    assert.deepEqual(handoffOutcomes, ["handed-off"]);
    await page.route(lookupPath, async route => {
      const reply = await route.fetch();
      const answer = await reply.json();
      assert.equal(answer.status, "available");
      await route.fulfill({ response: reply, json: { ...answer, expiresInMs: 4000 } });
    }, { times: 1 });
    await Promise.all([
      page.waitForResponse(response => response.url().endsWith("/wallet-passkey/lookup")),
      activate(page, refreshWallet),
    ]);
    await assertWalletAnnouncement("Passkey in openWallet");
    assert.equal(await continueInWallet.isVisible(), true);
    const beforeExpiry = requestedItems.length;
    await assertWalletAnnouncement("Passkey linked · OpenWallet unavailable");
    assert.equal(await continueInWallet.isVisible(), false);
    assert.equal(requestedItems.length, beforeExpiry);

    function duringAvailableLookup(change) {
      return duringWalletReply(refreshWallet, "/wallet-passkey/lookup", "available", change);
    }

    async function duringWalletReply(button, suffix, expectedStatus, change) {
      const buffered = Promise.withResolvers();
      const gate = Promise.withResolvers();
      const path = "/items/" + selectedItem + suffix;
      await page.route("**" + path, async route => {
        let reply;
        try {
          reply = await route.fetch();
          assert.equal(route.request().method(), "POST");
          assert.equal((await reply.json()).status, expectedStatus);
        } catch (error) {
          buffered.reject(error);
          await route.abort().catch(() => {});
          return;
        }
        buffered.resolve();
        await gate.promise;
        await route.fulfill({ response: reply });
      }, { times: 1 });
      // Start observing the response deadline before activating the control.
      // A missed action must also end the wait for the intercepted request.
      const lateReply = page.waitForResponse(response => response.request().method() === "POST" &&
        response.url().endsWith(path));
      const ready = Promise.race([
        buffered.promise,
        lateReply.then(() => assert.fail("Wallet response arrived before the lookup was buffered")),
      ]);
      try {
        await Promise.all([ready, activate(page, button)]);
        await change();
      } finally {
        gate.resolve();
      }
      await (await lateReply).finished();
      await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    }
    await duringAvailableLookup(async () => {
      await page.evaluate(() => {
        Object.defineProperty(navigator, "onLine", { configurable: true, value: false });
        window.dispatchEvent(new Event("offline"));
      });
      await assertWalletAnnouncement("Passkey linked · OpenWallet unavailable");
    });
    await assertWalletAnnouncement("Passkey linked · OpenWallet unavailable");
    assert.equal(await continueInWallet.isVisible(), false);
    await page.evaluate(() => Reflect.deleteProperty(navigator, "onLine"));
    if (!await restoreLoopbackOnlineState(page)) {
      await page.evaluate(() => window.dispatchEvent(new Event("online")));
    }
    await assertWalletAnnouncement("Passkey in openWallet");
    assert.equal(await continueInWallet.isVisible(), true);

    await duringAvailableLookup(async () => {
      await activate(page, page.getByRole("button", { name: "Unselected login", exact: true }));
      await assertWalletAnnouncement("Check in openWallet");
    });
    await assertWalletAnnouncement("Check in openWallet");
    assert.equal(await continueInWallet.isVisible(), false);
    await activate(page, page.getByRole("button", { name: "Lookup fixture", exact: true }));
    await assertWalletAnnouncement("Passkey in openWallet");
    await page.getByText("openWallet passkey", { exact: true }).click();

    unsafeResponse = true;
    await activate(page, section.getByRole("button", { name: "Refresh passkey link" }));
    await assertWalletAnnouncement("Passkey linked · OpenWallet unavailable");
    unsafeResponse = false;
    await activate(page, refreshWallet);
    await assertWalletAnnouncement("Passkey in openWallet");
    await continueInWallet.waitFor();
    assert.equal((await fixture({ fixture: "retire" })).status, "retired");
    // The prior lookup is still current in the browser. Handoff must recheck the provider.
    await activate(page, continueInWallet);
    await page.getByText("The wallet could not authorize this handoff.", { exact: true }).waitFor();
    assert.deepEqual(handoffOutcomes, ["handed-off", "denied"]);
    await assertWalletAnnouncement(unavailableLink);
    assert.equal(await continueInWallet.isVisible(), false);
    await activate(page, refreshWallet);
    await assertWalletAnnouncement("Linked passkey unavailable");
    assert.equal(await section.getByRole("button", { name: "Continue in openWallet" }).isVisible(), false);
    async function editLinkedLogin(field, value) {
      const beforeEdit = requestedItems.length;
      await activate(page, page.getByRole("button", { name: "Edit", exact: true }));
      await enterText(page, page.locator(field), value);
      await activate(page, page.getByRole("button", { name: "Save item", exact: true }));
      await page.getByRole("heading", { name: "Lookup fixture", exact: true }).waitFor();
      await page.getByText("openWallet passkey", { exact: true }).click();
      await section.getByText("The login changed. Clear its wallet match and check again.", { exact: true }).waitFor();
      assert.equal(await continueInWallet.isVisible(), false);
      assert.equal(requestedItems.length, beforeEdit);
    }
    await editLinkedLogin("#item-field-username", "changed-account@example.test");
    await editLinkedLogin("#item-field-website", "https://changed.example.test/login");
    enrolled = false;
    const beforeUnlink = calls.length;
    await activate(page, section.getByRole("button", { name: "Unlink passkey" }));
    await section.getByRole("button", { name: "Unlink passkey" }).waitFor({ state: "hidden" });
    await activate(page, page.getByRole("button", { name: "Show password" }));
    await page.getByText(password, { exact: true }).waitFor();
    assert.equal(calls.length, beforeUnlink);
    await assertReflow(page);
  } finally {
    process?.stdin.end();
    if (desktop) await desktop.close();
    else await browser?.close();
    if (vault?.listening) await closeHttpsServer(vault);
    await issuer.close();
    // Chromium can finish writing its profile after it closes the app window.
    await rm(temp, { recursive: true, force: true, maxRetries: 6, retryDelay: 100 });
  }
});
