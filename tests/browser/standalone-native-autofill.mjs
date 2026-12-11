import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { test } from "node:test";
import { promisify } from "node:util";
import { chromium } from "playwright";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

const vaultOrigin = "https://127.0.0.1:8443";
const testAccount = "autofill-fixture@example.test";
const testTitle = "Native autofill fixture";
const legacyChrome = process.env.OPENPASS_TEST_CHROME_LEGACY === "1";
const braveExecutable = process.env.OPENPASS_TEST_BRAVE_PATH;
const exec = promisify(execFile);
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
        vaultState: document.querySelector("#state-label")?.textContent,
        origin: document.querySelector("#origin")?.textContent,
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

  async press(key, windowsVirtualKeyCode) {
    const text = key === "Enter" ? "\r" : "";
    const event = { key, code: key, windowsVirtualKeyCode };
    await this.send("Input.dispatchKeyEvent", {
      ...event, type: text ? "keyDown" : "rawKeyDown", text, unmodifiedText: text,
    });
    await this.send("Input.dispatchKeyEvent", { ...event, type: "keyUp" });
  }

  async tabTo(selector) {
    for (let attempt = 0; attempt < 16; attempt++) {
      if (await this.evaluate(target => document.activeElement?.matches(target), selector)) return;
      await this.press("Tab", 9);
    }
    assert.fail("Keyboard focus did not reach " + selector);
  }

  close() {
    return this.devtools.send("Target.closeTarget", { targetId: this.targetId });
  }
}

async function unlockVault(page) {
  await page.goto(vaultOrigin);
  await page.getByRole("link", { name: "Sign in", exact: true }).click();
  const passphrase = randomBytes(24).toString("base64url");
  await page.locator("#passphrase").fill(passphrase);
  await page.locator("#confirmation").fill(passphrase);
  await page.locator("#unlock").click();
  await page.locator("#unlocked").waitFor();
}

async function seedLogin(page, origin, currentSecret) {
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

  return readLoginRevisions(page);
}

async function readLoginRevisions(page) {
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
  let allowConfirmedWrite = false;
  const isItemWrite = request => /\/items(?:\/|$)/.test(new URL(request.url()).pathname) &&
    !["GET", "HEAD"].includes(request.method());
  await context.route(vaultOrigin + "/v1/vault/**", (route, request) => {
    if (isItemWrite(request)) {
      if (allowConfirmedWrite && request.method() === "PUT") {
        allowConfirmedWrite = false;
      } else {
        writes++;
        return route.abort();
      }
    }
    return route.continue();
  });
  const worker = context.serviceWorkers()[0] ?? await context.waitForEvent("serviceworker");
  const popupUrl = (await worker.evaluate(() => chrome.action.getPopup({})));
  if (legacyChrome) {
    const command = await worker.evaluate(async () =>
      (await chrome.commands.getAll()).find(({ name }) => name === "_execute_action"));
    assert.equal(command?.shortcut, "Ctrl+Shift+Y", "The disposable profile must register its toolbar shortcut");
  }
  const site = await context.newPage();
  const devtools = await context.newCDPSession(site);
  const siteUrl = loginOrigin + "/login";
  const inline = site.locator("[data-openpass-fill]");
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
  async function invokeToolbar() {
    if (!legacyChrome) return worker.evaluate(() => chrome.action.openPopup());
    await site.bringToFront();
    const options = { timeout: 5000 };
    const { stdout } = await exec("xdotool", ["search", "--sync", "--onlyvisible", "--name", "^Autofill fixture"], options);
    const windowId = stdout.trim();
    assert.match(windowId, /^\d+$/, "Exactly one fixture browser window must be visible on the test display");
    const { stdout: activeWindow } = await exec("xdotool", ["getactivewindow"], options);
    if (activeWindow.trim() !== windowId) {
      await exec("xdotool", ["windowactivate", "--sync", windowId], options);
    }
    // Do not send a second activation to an already focused window before opening its popup.
    await waitFor(async () => worker.evaluate(async expected => {
      const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
      return tab?.url === expected && !tab.pendingUrl;
    }, site.url()), Boolean, "Chrome did not activate the current fixture document");
    return exec("xdotool", ["key", "--clearmodifiers", "ctrl+shift+y"], options);
  }
  async function openToolbar() {
    const attempts = legacyChrome ? 3 : 1;
    for (let attempt = 1; attempt <= attempts; attempt++) {
      await invokeToolbar();
      const popup = await attachPopup();
      const state = await waitFor(() => popup.state(), state => state.vaultState === "Vault unlocked",
        "Toolbar did not report the unlocked vault");
      if (state.origin === loginOrigin) return popup;
      assert.equal(state.origin, "", "Toolbar identified a different site");

      // A legacy X11 popup can take focus before Chrome gives the worker a tab.
      // Reopen only before acting, with no picker or fill available in the failed view.
      if (!legacyChrome) break;
      assert.equal(state.choose || state.picker || state.fill, false);
      const focusLost = await worker.evaluate(async expected => {
        const [focusedTab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        const [window, ...others] = await chrome.windows.getAll({ populate: true });
        return !focusedTab && window?.type === "normal" && !window.focused && !others.length &&
          window.tabs?.some(tab => tab.active && tab.url === expected) === true;
      }, site.url());
      assert.equal(focusLost, true, "No site in the toolbar without the known Chrome 120 focus loss");
      diagnostic.log("Chrome 120 lost browser focus in the native popup; no fill was available.");
      await closePopup(popup);
    }
    assert.fail("Toolbar did not identify the current site");
  }
  async function closePopup(popup) {
    // A popup can stay open after the window loses focus, so close its attached
    // target directly. The legacy toolbar still opens with the native shortcut.
    if (await popupTarget()) await popup.close();
    await waitFor(popupTarget, target => !target, "Chrome did not dismiss the popup");
  }
  async function chooseFromToolbar() {
    // A navigation can finish before the extension registers the new document.
    await inline.waitFor();
    const popup = await openToolbar();
    await waitFor(() => popup.state(), state => state.choose, "Toolbar fallback action not available").catch(async error => {
      const chromeContext = await worker.evaluate(async ({ expected, approvedOrigin, permission }) => {
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        const { loginPromptOrigins } = await chrome.storage.local.get("loginPromptOrigins");
        return {
          activePage: tab?.url === expected,
          hasActiveTab: Boolean(tab),
          activeTabHasUrl: Boolean(tab?.url),
          fixtureTabActive: (await chrome.tabs.query({ active: true })).some(candidate => candidate.url === expected),
          navigationPending: Boolean(tab?.pendingUrl),
          storedApproval: loginPromptOrigins?.includes(approvedOrigin) === true,
          hasPermission: await chrome.permissions.contains(permission),
        };
      }, { expected: site.url(), approvedOrigin: loginOrigin, permission: sitePermission });
      diagnostic.log(JSON.stringify({ popup: await popup.state(), chromeContext }));
      throw error;
    });
    await popup.click("#choose");
    await waitFor(() => popup.state(), state => state.fill, "Toolbar did not open an eligible picker");
    return popup;
  }
  async function clickFieldControl() {
    await site.bringToFront();
    await site.locator("#account").click();
    await inline.waitFor();
    const box = await inline.boundingBox();
    assert.ok(box, "The field control must be laid out beside the password field");
    await site.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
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

  async function prepareCapture(password) {
    await site.locator("#account").fill(testAccount);
    await site.locator("#secret").fill("");
    await site.locator("#secret").pressSequentially(password);
  }

  async function openCaptureReview(password, action) {
    await inline.waitFor();
    await prepareCapture(password);
    const popup = await openToolbar();
    const reviewVisible = () => popup.evaluate(() => !document.querySelector("#review").hidden);
    await waitFor(reviewVisible, Boolean, "Brave did not offer to review the edited login");
    await popup.tabTo("#review");
    await popup.press("Enter", 13);
    await waitFor(() => popup.evaluate(expected => !document.querySelector("#confirmation").hidden &&
      document.querySelector("#save").textContent === expected, action), Boolean,
    "Brave did not show the expected confirmation").catch(async error => {
      const state = await popup.state().catch(() => null);
      diagnostic.log(JSON.stringify({ approved: state?.approved, vaultState: state?.vaultState,
        feedback: state?.feedback, expectedAction: action, attemptedWrites: writes }));
      throw error;
    });
    const review = await popup.evaluate(secret => ({
      account: document.querySelector("#account").textContent,
      origin: document.querySelector("#review-origin").textContent,
      exposed: document.body.innerText.includes(secret) ||
        [...document.querySelectorAll("input")].some(input => input.value.includes(secret)),
    }), password);
    assert.deepEqual(review, { account: "Account: " + testAccount, origin: loginOrigin, exposed: false });
    assert.equal(writes, 0, "Opening the confirmation must not attempt a vault write");
    return popup;
  }

  async function confirmCapture(popup, previousVersion) {
    await popup.tabTo("#save");
    const pending = vaultPage.waitForResponse(response => isItemWrite(response.request()));
    allowConfirmedWrite = true;
    const [response] = await Promise.all([pending, popup.press("Enter", 13)]);
    assert.equal(response.status(), 201, "The confirmed Brave write must succeed");
    assert.equal(response.request().postDataJSON().expectedVersion, previousVersion);
    assert.equal((await response.json()).version, previousVersion + 1);
    const feedback = previousVersion ? "Login updated." : "Login saved.";
    await waitFor(() => popup.state(), state => state.feedback === feedback,
      "Brave did not acknowledge the confirmed write");
    assert.equal(writes, 0, "One confirmation must authorize only one vault write");
    await closePopup(popup);
    return response.url();
  }

  async function verifyCapture() {
    const password = randomBytes(24).toString("base64url");
    await prepareCapture(password);
    const unapproved = await openToolbar();
    assert.equal(await unapproved.evaluate(() => document.querySelector("#review").hidden), true);
    assert.equal(writes, 0, "An unapproved site must not attempt a vault write");
    await unapproved.click("#approval");
    await waitFor(() => unapproved.state(), state => state.approved, "Exact-origin approval was not recorded");
    await closePopup(unapproved);

    await site.reload();
    const dismissed = await openCaptureReview(password, "Save login");
    await closePopup(dismissed);
    assert.equal(writes, 0, "Closing review must not attempt a vault write");

    await site.reload();
    const cancelled = await openCaptureReview(password, "Save login");
    await cancelled.click("#cancel");
    await waitFor(() => cancelled.state(), state => state.feedback === "Login dismissed.",
      "Cancelling did not dismiss review");
    assert.equal(writes, 0, "Cancelling review must not attempt a vault write");
    await closePopup(cancelled);

    await site.reload();
    const first = await confirmCapture(await openCaptureReview(password, "Save login"), 0);
    await site.reload();
    const second = await confirmCapture(await openCaptureReview(diagnostic.currentSecret, "Update login"), 1);
    assert.equal(second, first, "Update must preserve the original vault item");
    const saved = vaultPage.getByRole("button", { name: new URL(loginOrigin).hostname, exact: true });
    await saved.waitFor();
    assert.equal(await saved.count(), 1, "The update must not create a duplicate item");
    await saved.click();
    await readLoginRevisions(vaultPage);

    await site.reload();
    await assertUnfilled();
    await fillFromPopup(await chooseFromToolbar());
    assert.equal(writes, 0, "Autofill must not attempt a vault write");
    diagnostic.log("Brave native review disclosed no password and dismissal and cancellation attempted zero writes.");
    diagnostic.log("One confirmation created revision 1, one updated it to revision 2, and autofill used revision 2 without submitting.");
  }

  async function fillFromPopup(popup) {
    await popup.click("#fill");
    await waitFor(() => popup.state(), state => state.feedback === "Login filled.", "Native fill did not complete");
    assert.equal(await site.locator("#account").inputValue(), testAccount);
    assert.equal(await site.locator("#secret").evaluate((input, expected) => input.value === expected,
      diagnostic.currentSecret), true);
    assert.equal(await site.evaluate(() => window.activity.submissions), 0);
    await closePopup(popup);
  }

  try {
    await site.goto(siteUrl);
    await site.bringToFront();
    if (diagnostic.capture) {
      await verifyCapture();
      return;
    }
    await vaultPage.evaluate(() => {
      window.fixtureDropState = true;
      window.fixtureDroppedStateReplies = 0;
    });
    await invokeToolbar();
    const interrupted = await attachPopup();
    await waitFor(() => interrupted.state(), state => state.vaultState === "Signed out",
      "The popup must stop reporting Vault unlocked after a state timeout").catch(async error => {
      diagnostic.log(JSON.stringify({ popup: await interrupted.state(),
        dropped: await vaultPage.evaluate(() => window.fixtureDroppedStateReplies) }));
      throw error;
    });
    assert.ok(await vaultPage.evaluate(() => window.fixtureDroppedStateReplies > 0));
    assert.equal(await worker.evaluate(() => chrome.action.getBadgeText({})), "");
    await vaultPage.evaluate(() => { window.fixtureDropState = false; });
    await closePopup(interrupted);
    let popup = await openToolbar();
    diagnostic.log("The toolbar recovered the live vault connection after one unanswered state check.");
    await popup.click("#approval");
    await waitFor(() => popup.state(), state => state.approved, "Exact-origin approval was not recorded");
    await closePopup(popup);
    await site.reload();

    await clickFieldControl();
    popup = await attachPopup();
    await waitFor(() => popup.state(), state => state.fill, "Field control did not open the native picker");
    await assertUnfilled();
    await fillFromPopup(popup);
    diagnostic.log("Native field control opened Chrome's popup and explicit fill matched revision 2.");

    await site.reload();
    await worker.evaluate(() => {
      globalThis.fixtureOpenPopup = chrome.action.openPopup;
      chrome.action.openPopup = async () => {
        throw new Error("Browser rejected programmatic popup");
      };
    });
    await clickFieldControl();
    await waitFor(async () => {
      assert.equal(await popupTarget(), null, "Field fallback must leave the native popup closed");
      const { strings } = await devtools.send("DOMSnapshot.captureSnapshot", { computedStyles: [] });
      return strings.includes("Open the openPass toolbar popup and choose a saved login there.");
    }, Boolean, "The field control did not announce the toolbar fallback");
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
    diagnostic.log(legacyChrome ? "After a simulated popup rejection on Chrome 120, the native toolbar shortcut opened the picker." :
      "Simulated browser rejection left the native toolbar Choose action usable.");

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
    await inline.waitFor();
    popup = await openToolbar();
    const replacement = await waitFor(() => popup.state(), state => state.choose, "New document did not offer fresh review");
    assert.equal(replacement.picker, false);
    await closePopup(popup);
    diagnostic.log("Same-origin navigation invalidated the selected login and left the new form blank.");

    await site.goto(siteUrl);
    await site.locator("form").evaluate(form => form.setAttribute("action", "/login"));
    popup = await chooseFromToolbar();
    let readStarted = false;
    const releaseRead = Promise.withResolvers();
    await vaultPage.route(diagnostic.itemList, async route => {
      assert.equal(route.request().method(), "GET");
      readStarted = true;
      await releaseRead.promise;
      await route.continue();
    }, { times: 1 });
    try {
      await popup.click("#fill");
      await waitFor(() => readStarted,
        Boolean, "Autofill did not start the final vault read");
      await site.evaluate(() => history.pushState({}, "", "/account/login"));
      assert.equal(site.url(), loginOrigin + "/account/login");
      assert.equal(await site.locator("form").getAttribute("action"), "/login");
      await assertUnfilled();
    } finally {
      releaseRead.resolve();
    }
    await waitFor(() => popup.state(), state => !state.fill && state.feedback.includes("Could not fill this form"),
      "Autofill did not refuse a same-document route change during its final vault read");
    await assertUnfilled();
    await closePopup(popup);
    diagnostic.log("A same-document route change during the final vault read left both fields blank.");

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

async function runNativePopup(t, { capture = false } = {}) {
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
    if (legacyChrome) manifest.commands._execute_action.suggested_key = { linux: "Ctrl+Shift+Y" };
    await writeFile(manifestPath, JSON.stringify(manifest));
    const chromeExecutable = process.env.OPENPASS_TEST_CHROME_PATH;
    if (braveExecutable) assert.ok(!chromeExecutable && !legacyChrome, "Select only one browser profile");
    const executablePath = braveExecutable || chromeExecutable;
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
    await page.route(vaultOrigin + "/assets/vault.mjs", async route => {
      const response = await route.fetch();
      const source = await response.text();
      const dispatch = "const result = await extensionRequest(event.data);";
      assert.ok(source.includes(dispatch), "The fixture must intercept the actual vault bridge handler");
      const interception = [
        'if (event.data.type === "state" && window.fixtureDropState) {',
        "  window.fixtureDroppedStateReplies++;",
        "  return;",
        "}",
      ].join("\n");
      await route.fulfill({ response, body: source.replace(dispatch, interception + "\n" + dispatch) });
    });
    const browser = await context.newCDPSession(page);
    const { product } = await browser.send("Browser.getVersion");
    await browser.detach();
    if (legacyChrome) {
      assert.equal(process.platform, "linux");
      assert.match(product, /^Chrome\/120\./);
    }
    t.diagnostic(product + ", unpacked extension " + manifest.version);
    const currentSecret = randomBytes(24).toString("base64url");
    await unlockVault(page);
    const seeded = capture ? {} : await seedLogin(page, loginOrigin, currentSecret);
    if (braveExecutable) {
      assert.equal(await page.evaluate(() => navigator.brave?.isBrave()), true, "Use the pinned Brave build");
      t.diagnostic("Verified Brave on the standalone vault origin.");
    }
    await verifyPopup(context, page, loginOrigin, { ...seeded, capture, currentSecret, log: value => t.diagnostic(value) });
  } finally {
    await context?.close();
    if (site?.listening) await closeHttpsServer(site);
    if (vault?.listening) await closeHttpsServer(vault);
    await issuer?.close();
    await rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

test("Chromium native popup, toolbar fallback, and autofill invalidation", { timeout: 120_000 },
  t => runNativePopup(t));
if (braveExecutable) {
  test("Brave native save and update require one confirmation each", { timeout: 120_000 },
    t => runNativePopup(t, { capture: true }));
}
