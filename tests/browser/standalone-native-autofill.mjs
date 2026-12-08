import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { test } from "node:test";
import { chromium } from "playwright";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

const vaultOrigin = "https://127.0.0.1:8443";
const testAccount = "autofill-fixture@example.test";
const testTitle = "Native autofill fixture";
const sitePermission = { origins: ["https://127.0.0.2/*"] };
const loginForm = '<!doctype html><meta charset="utf-8"><title>Autofill fixture</title>'
  + '<main><form method="post"><label>Username <input id="account" autocomplete="username"></label>'
  + '<label>Password <input id="secret" type="password" autocomplete="current-password"></label>'
  + '<button type="submit">Sign in</button></form></main>'
  + '<script>window.activity = { inputs: 0, submissions: 0 };'
  + 'document.addEventListener("input", () => window.activity.inputs++);'
  + 'document.addEventListener("submit", event => { event.preventDefault(); window.activity.submissions++; });</script>';

async function waitFor(read, predicate, description) {
  for (let attempt = 0; attempt < 100; attempt++) {
    const value = await read();
    if (predicate(value)) return value;
    await delay(75);
  }
  assert.fail(description);
}

class NativePopup {
  constructor(devtools, targetId, sessionId) {
    this.devtools = devtools;
    this.targetId = targetId;
    this.sessionId = sessionId;
    this.nextId = 0;
  }

  async send(method, params) {
    const id = ++this.nextId;
    let timer;
    let listener;
    const response = new Promise((resolveResponse, rejectResponse) => {
      listener = ({ sessionId, message }) => {
        if (sessionId !== this.sessionId) return;
        const event = JSON.parse(message);
        if (event.id !== id) return;
        if (event.error) rejectResponse(new Error(method + ": " + event.error.message));
        else resolveResponse(event.result);
      };
      this.devtools.on("Target.receivedMessageFromTarget", listener);
      timer = setTimeout(() => rejectResponse(new Error("Native popup timed out: " + method)), 5000);
    });
    const sent = this.devtools.send("Target.sendMessageToTarget", {
      sessionId: this.sessionId, message: JSON.stringify({ id, method, params }),
    });
    try {
      const [, result] = await Promise.all([sent, response]);
      return result;
    } finally {
      clearTimeout(timer);
      this.devtools.off("Target.receivedMessageFromTarget", listener);
    }
  }

  async evaluate(fn, arg) {
    const { result, exceptionDetails } = await this.send("Runtime.evaluate", {
      expression: "(" + fn + ")(" + JSON.stringify(arg ?? null) + ")", returnByValue: true,
    });
    assert.equal(exceptionDetails, undefined);
    return result.value;
  }

  state() {
    return this.evaluate(() => {
      const visible = selector => {
        const node = document.querySelector(selector);
        return Boolean(node?.getClientRects().length && !node.disabled);
      };
      return {
        unlocked: document.querySelector("#state-label")?.textContent === "Vault unlocked",
        approved: document.querySelector("#approval")?.getAttribute("aria-checked") === "true",
        choose: visible("#choose"),
        fill: visible("#fill"),
        picker: visible("#picker"),
        feedback: document.querySelector("#feedback")?.textContent,
      };
    });
  }

  async click(selector) {
    const point = await this.evaluate(target => {
      const element = document.querySelector(target);
      if (!element?.getClientRects().length || element.disabled) return null;
      const box = element.getBoundingClientRect();
      return { x: box.x + box.width / 2, y: box.y + box.height / 2 };
    }, selector);
    assert.ok(point, "Expected a visible, enabled action: " + selector);
    const click = { ...point, button: "left", clickCount: 1 };
    await this.send("Input.dispatchMouseEvent", { ...click, type: "mousePressed" });
    await this.send("Input.dispatchMouseEvent", { ...click, type: "mouseReleased" });
  }

  close() {
    return this.devtools.send("Target.closeTarget", { targetId: this.targetId });
  }
}

async function seedLogin(page, origin, currentSecret) {
  await page.goto(vaultOrigin);
  await page.getByRole("link", { name: "Sign in", exact: true }).click();
  const passphrase = randomBytes(24).toString("base64url");
  await page.locator("#passphrase").fill(passphrase);
  await page.locator("#confirmation").fill(passphrase);
  await page.locator("#unlock").click();
  await page.locator("#unlocked").waitFor();

  await page.getByRole("button", { name: "New item", exact: true }).click();
  await page.locator("#title").fill(testTitle);
  await page.getByRole("textbox", { name: "Username", exact: true }).fill(testAccount);
  await page.getByRole("textbox", { name: "Website", exact: true }).fill(origin);
  await page.locator("#item-field-password").fill(randomBytes(24).toString("base64url"));
  const save = page.getByRole("button", { name: "Save item", exact: true });
  await save.click();
  const title = page.getByRole("heading", { name: testTitle, exact: true });
  await title.waitFor();
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await page.locator("#item-field-password").fill(currentSecret);
  await save.click();
  await title.waitFor();

  const itemResponse = page.waitForResponse(response => response.ok() && response.request().method() === "GET" &&
    /^\/v1\/vault\/[^/]+\/items\/[^/]+$/.test(new URL(response.url()).pathname));
  await page.getByRole("button", { name: "Version history", exact: true }).click();
  const response = await itemResponse;
  const revisions = await response.json();
  assert.deepEqual(revisions.map(row => row.version), [2, 1]);
  return { itemList: response.url().slice(0, response.url().lastIndexOf("/")), historical: revisions[1] };
}

async function verifyPopup(context, vaultPage, loginOrigin, diagnostic) {
  let writes = 0;
  await context.route(vaultOrigin + "/v1/vault/**", (route, request) => {
    const item = /\/items(?:\/|$)/.test(new URL(request.url()).pathname);
    if (item && !["GET", "HEAD"].includes(request.method())) {
      writes++;
      return route.abort();
    }
    return route.continue();
  });
  const worker = context.serviceWorkers()[0] ?? await context.waitForEvent("serviceworker");
  const popupUrl = await worker.evaluate(() => chrome.action.getPopup({}));
  // Keep the vault visible while the login page owns the toolbar under Xvfb.
  const vaultDevtools = await context.newCDPSession(vaultPage);
  const opening = context.waitForEvent("page");
  await vaultDevtools.send("Target.createTarget", { url: "about:blank", newWindow: true });
  const site = await opening;
  await vaultDevtools.detach();
  const devtools = await context.newCDPSession(site);
  const siteUrl = loginOrigin + "/login";
  const popupTarget = async () => {
    const { targetInfos } = await devtools.send("Target.getTargets");
    const matches = targetInfos.filter(target => target.url === popupUrl);
    assert.ok(matches.length <= 1, "Only one Chrome popup may own the picker");
    return matches[0] ?? null;
  };
  async function attachPopup() {
    const target = await waitFor(popupTarget, Boolean, "Chrome did not create a native popup target");
    assert.equal(context.pages().some(page => page.url() === popupUrl), false, "The popup is not a browser tab");
    const { sessionId } = await devtools.send("Target.attachToTarget", { targetId: target.targetId, flatten: false });
    return new NativePopup(devtools, target.targetId, sessionId);
  }
  async function openToolbar() {
    await worker.evaluate(() => chrome.action.openPopup());
    const popup = await attachPopup();
    await waitFor(() => popup.state(), state => state.unlocked, "Toolbar did not report the unlocked vault");
    return popup;
  }
  async function closePopup(popup) {
    if (await popupTarget()) await popup.close();
    await waitFor(popupTarget, target => !target, "Chrome did not dismiss the popup");
  }
  async function chooseFromToolbar() {
    const popup = await openToolbar();
    await waitFor(() => popup.state(), state => state.choose, "Toolbar fallback action not available");
    await popup.click("#choose");
    await waitFor(() => popup.state(), state => state.fill, "Toolbar did not open an eligible picker");
    return popup;
  }
  async function clickFieldControl() {
    await site.bringToFront();
    await site.locator("#account").click();
    const box = await waitFor(() => site.evaluate(() => {
      const box = document.querySelector("[data-openpass-fill]")?.getBoundingClientRect();
      return box?.width && box.height ? { x: box.x + box.width / 2, y: box.y + box.height / 2 } : null;
    }), Boolean, "The field control must be laid out beside the password field").catch(async error => {
      const snapshot = await worker.evaluate(async url => {
        const [tab] = await chrome.tabs.query({ url });
        const [probe] = tab ? await chrome.scripting.executeScript({
          target: { tabId: tab.id }, func: () => {
            const field = document.querySelector("#secret");
            return { installed: Boolean(globalThis.openPassOfferInstalled), width: document.documentElement.clientWidth,
              right: field?.getBoundingClientRect().right, active: document.visibilityState };
          },
        }) : [];
        return { badge: await chrome.action.getBadgeText({}), active: tab?.active, probe: probe?.result,
          registered: (await chrome.scripting.getRegisteredContentScripts()).length,
          approved: (await chrome.storage.local.get("loginPromptOrigins")).loginPromptOrigins?.length };
      }, site.url());
      const vault = await vaultPage.evaluate(() => ({
        visibility: document.visibilityState, unlocked: !document.querySelector("#unlocked")?.hidden,
      }));
      diagnostic.log("Field control state: " + JSON.stringify({ ...snapshot, vault }));
      throw error;
    });
    await site.mouse.click(box.x, box.y);
  }
  async function assertUnfilled() {
    const state = await site.evaluate(() => ({
      username: document.querySelector("#account").value,
      passwordBlank: document.querySelector("#secret").value === "",
      ...window.activity,
    }));
    assert.deepEqual(state, { username: "", passwordBlank: true, inputs: 0, submissions: 0 });
    assert.equal(writes, 0);
  }

  try {
    await site.goto(siteUrl);
    await site.bringToFront();
    let popup = await openToolbar();
    await popup.click("#approval");
    await waitFor(() => popup.state(), state => state.approved, "Exact-origin approval was not recorded");
    await closePopup(popup);
    await site.reload();

    await clickFieldControl();
    popup = await attachPopup();
    await waitFor(() => popup.state(), state => state.fill, "Field control did not open the native picker");
    await assertUnfilled();
    await popup.click("#fill");
    await waitFor(() => popup.state(), state => state.feedback === "Login filled.", "Native fill did not complete");
    assert.equal(await site.locator("#account").inputValue(), testAccount);
    assert.equal(await site.locator("#secret").evaluate((input, expected) => input.value === expected,
      diagnostic.currentSecret), true);
    assert.equal(await site.evaluate(() => window.activity.submissions), 0);
    await closePopup(popup);
    diagnostic.log("Native field control opened Chrome's popup and explicit fill matched revision 2.");

    await site.reload();
    await worker.evaluate(() => {
      globalThis.fixtureOpenPopup = chrome.action.openPopup;
      chrome.action.openPopup = async () => {
        globalThis.fixtureRejectedPopup = true;
        throw new Error("Browser rejected programmatic popup");
      };
    });
    await clickFieldControl();
    await waitFor(() => worker.evaluate(() => globalThis.fixtureRejectedPopup === true), Boolean,
      "The field control did not exercise the popup rejection");
    assert.equal(await popupTarget(), null);
    await worker.evaluate(() => { chrome.action.openPopup = globalThis.fixtureOpenPopup; });
    popup = await chooseFromToolbar();
    await assertUnfilled();
    await popup.click("#fill");
    await waitFor(() => popup.state(), state => state.feedback === "Login filled.", "Fallback fill did not complete");
    assert.equal(await site.locator("#secret").evaluate((input, expected) => input.value === expected,
      diagnostic.currentSecret), true);
    assert.equal(await site.locator("#account").inputValue(), testAccount);
    assert.equal(await site.evaluate(() => window.activity.submissions), 0);
    await closePopup(popup);
    diagnostic.log("Simulated browser rejection left the native toolbar Choose action usable.");

    await site.reload();
    popup = await chooseFromToolbar();
    await site.goto(loginOrigin + "/next-login");
    if (await popupTarget()) {
      const state = await popup.state();
      if (state.fill) await popup.click("#fill");
      await waitFor(async () => (await popupTarget()) && popup.state(), state => !state || !state.fill,
        "Previous page still offered Autofill");
      await closePopup(popup);
    }
    await assertUnfilled();
    popup = await openToolbar();
    const replacement = await waitFor(() => popup.state(), state => state.choose, "New document did not offer fresh review");
    assert.equal(replacement.picker, false);
    await closePopup(popup);
    diagnostic.log("Same-origin navigation invalidated the selected login and left the new form blank.");

    await site.goto(siteUrl);
    popup = await chooseFromToolbar();
    await site.evaluate(() => {
      const original = document.querySelector("form");
      original.replaceWith(original.cloneNode(true));
    });
    await popup.click("#fill");
    await waitFor(() => popup.state(), state => !state.fill && state.feedback.includes("form or vault changed"),
      "Replacing the form did not invalidate fill");
    await assertUnfilled();
    await closePopup(popup);
    diagnostic.log("Replacing the eligible form before confirmation blocked autofill.");

    await site.reload();
    const { itemList, historical } = diagnostic;
    let historicalReads = 0;
    await vaultPage.route(itemList, async route => {
      const response = await route.fetch();
      const [current] = await response.json();
      assert.equal(current.version, 2);
      historicalReads++;
      await route.fulfill({ response, json: [{ ...current, ...historical }] });
    }, { times: 1 });
    popup = await chooseFromToolbar();
    assert.equal(historicalReads, 1, "Only the picker used the genuine historical revision");
    const liveRead = vaultPage.waitForResponse(response => response.url() === itemList && response.ok());
    await popup.click("#fill");
    const [current] = await (await liveRead).json();
    assert.equal(current.version, 2);
    await waitFor(() => popup.state(), state => !state.fill && state.feedback.includes("form or vault changed"),
      "Picking the historical revision did not invalidate fill against live state");
    await assertUnfilled();
    await closePopup(popup);
    diagnostic.log("The genuine revision 1 picker choice was refused against live revision 2.");

    await site.reload();
    popup = await chooseFromToolbar();
    await popup.click("#approval");
    await waitFor(() => popup.state(), state => !state.approved && !state.picker && !state.fill,
      "Withdrawing approval did not clear the existing picker");
    const persisted = await worker.evaluate(async () => (await chrome.storage.local.get("loginPromptOrigins")).loginPromptOrigins);
    assert.deepEqual(persisted, []);
    await assertUnfilled();
    await closePopup(popup);
    popup = await openToolbar();
    assert.equal((await popup.state()).choose, false);
    await closePopup(popup);
    assert.equal(writes, 0);
    diagnostic.log("Withdrawing exact-origin approval cleared Autofill and kept it unavailable on reopen.");
  } finally {
    await devtools.detach();
  }
}

test("Chromium native popup, toolbar fallback, and autofill invalidation", { timeout: 120_000 }, async t => {
  const directory = await mkdtemp(join(resolve(tmpdir()), "openpass-native-autofill-"));
  let issuer;
  let vault;
  let site;
  let context;
  try {
    const tls = await createOidcTls();
    const identities = await createIdentityFixture();
    issuer = await startOidcIssuer(tls, vaultOrigin + "/auth/callback", identities);
    vault = createVaultServer({
      dbPath: join(directory, "vault.sqlite"), origin: vaultOrigin, tls, oidc: issuer,
      jwks: identities.operatorJwks, oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
      accounts: [{ subject: identities.ids.operatorSubject, tenant: "synthetic-native-autofill" }],
    });
    vault.listen(8443, "127.0.0.1");
    await once(vault, "listening");

    site = createServer(tls, (request, response) => {
      assert.equal(request.method, "GET", "The fixture form must never submit");
      response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }).end(loginForm);
    });
    site.listen(0, "127.0.0.2");
    await once(site, "listening");
    const loginOrigin = "https://127.0.0.2:" + site.address().port;
    const extension = join(directory, "extension");
    await cp(new URL("../../extensions/chromium/", import.meta.url), extension, { recursive: true });
    const manifestPath = join(extension, "manifest.json");
    const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
    assert.equal(manifest.host_permissions, undefined);
    // Scope the fixture's pre-granted Chrome permission to loopback; the popup still owns exact-origin approval.
    manifest.host_permissions = sitePermission.origins;
    // Install the fixture control on each test document before the asynchronous approval registration completes.
    manifest.content_scripts.push({ matches: sitePermission.origins, js: ["site-offer.js"], run_at: "document_idle" });
    await writeFile(manifestPath, JSON.stringify(manifest));
    const executablePath = process.env.OPENPASS_TEST_CHROME_PATH;
    context = await chromium.launchPersistentContext(join(directory, "profile"), {
      ...(executablePath ? { executablePath } : { channel: "chromium" }),
      headless: false,
      viewport: { width: 1100, height: 800 },
      ignoreHTTPSErrors: true,
      args: ["--window-size=1280,900", "--ignore-certificate-errors",
        "--disable-extensions-except=" + extension, "--load-extension=" + extension],
    });
    context.setDefaultTimeout(8000);
    const page = context.pages()[0] ?? await context.newPage();
    const browser = await context.newCDPSession(page);
    const { product } = await browser.send("Browser.getVersion");
    await browser.detach();
    t.diagnostic(product + ", unpacked extension " + manifest.version);
    const currentSecret = randomBytes(24).toString("base64url");
    const seeded = await seedLogin(page, loginOrigin, currentSecret);
    await verifyPopup(context, page, loginOrigin, { ...seeded, currentSecret, log: value => t.diagnostic(value) });
  } finally {
    await context?.close();
    if (site?.listening) await closeHttpsServer(site);
    if (vault?.listening) await closeHttpsServer(vault);
    await issuer?.close();
    await rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});
