import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { promisify } from "node:util";
import { chromium } from "playwright";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { activateEmergencyKit, recoverWithKit } from "../fixtures/desktop-app.mjs";
import { unreachableWallet } from "../fixtures/unreachable-wallet.mjs";
import { employeeFixture } from "../fixtures/employee.ts";
import { verifyEmployeeToolbar } from "../fixtures/employee-toolbar.mjs";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

const vaultOrigin = "https://127.0.0.1:8443";
const testAccount = "autofill-fixture@example.test";
const testTitle = "Native autofill fixture";
const legacyChrome = process.env.OPENPASS_TEST_CHROME_LEGACY === "1";
const installedEdge = process.env.OPENPASS_TEST_EDGE === "1";
const braveExecutable = process.env.OPENPASS_TEST_BRAVE_PATH;
const nvdaReceipt = process.env.OPENPASS_EDGE_NVDA_RECEIPT;
const exec = promisify(execFile);
const sitePermission = { origins: ["https://127.0.0.2/*"] };
const edgePromptScript = fileURLToPath(new URL("../windows/edge-permission-prompt.ps1", import.meta.url));
const loginForm = '<!doctype html><meta charset="utf-8"><title>Autofill fixture</title>'
  + '<main><form method="post"><label>Username <input id="account" autocomplete="username"></label>'
  + '<label>Password <input id="secret" type="password" autocomplete="current-password"></label>'
  + '<button type="submit">Sign in</button></form></main>'
  + '<script>window.activity = { inputs: 0, submissions: 0 };'
  + 'document.addEventListener("input", () => window.activity.inputs++);'
  + 'document.addEventListener("submit", event => { event.preventDefault(); window.activity.submissions++; });</script>';

async function countSpeechMarker(marker) {
  const markers = (await readFile(nvdaReceipt, "utf8")).split(/\r?\n/);
  return markers.filter(line => line === marker).length;
}

async function waitFor(read, predicate, description) {
  for (let attempt = 0; attempt < 100; attempt++) {
    const value = await read();
    if (predicate(value)) return value;
    await delay(75);
  }
  assert.fail(description);
}

function popupConnectionError(error) {
  return /No session with given id|No target with given id found|Native popup timed out: (?:Runtime\.evaluate|Input\.dispatchMouseEvent)/.test(error.message);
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
    const timedOut = new Error("Native popup timed out: " + method);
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
      timer = setTimeout(() => rejectResponse(timedOut), 5000);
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
        approvalAvailable: visible("#approval"),
        approved: document.querySelector("#approval")?.getAttribute("aria-checked") === "true",
        choose: visible("#choose"),
        fill: visible("#fill"),
        picker: visible("#picker"),
        feedback: document.querySelector("#feedback")?.textContent,
      };
    });
  }

  async click(selector, { optional = false } = {}) {
    const findPoint = () => this.evaluate(target => {
      const element = document.querySelector(target);
      if (!element?.getClientRects().length || element.disabled) return null;
      const box = element.getBoundingClientRect();
      const x = box.x + box.width / 2;
      const y = box.y + box.height / 2;
      return element.contains(document.elementFromPoint(x, y)) ? { x, y } : null;
    }, selector);
    const point = optional ? await findPoint() : await waitFor(findPoint, Boolean,
      "Expected a visible, enabled action: " + selector);
    if (!point) return;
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

  async waitForSpeechControl(selector, name, focused) {
    // The popup DOM can be ready before the browser exposes the control to NVDA.
    const { root } = await this.send("DOM.getDocument", { depth: 0 });
    const { nodeId } = await this.send("DOM.querySelector", { nodeId: root.nodeId, selector });
    assert.ok(nodeId, "Missing popup control " + selector);
    await waitFor(async () => {
      const { nodes } = await this.send("Accessibility.getPartialAXTree", { nodeId, fetchRelatives: false });
      const control = nodes.find(node => !node.ignored && node.name?.value === name);
      return control?.properties?.some(prop => prop.name === (focused ? "focused" : "focusable") &&
        prop.value?.value === true);
    }, Boolean, "Edge accessibility tree did not report " + selector + (focused ? " focused" : " focusable"));
  }

  async tabForSpeech(selector, name) {
    await this.waitForSpeechControl(selector, name, false);
    await waitFor(() => this.evaluate(() => document.hasFocus()), Boolean, "The Edge popup must own keyboard focus");
    // Search can already have focus when the picker opens. Keep its original announcement.
    const current = await this.evaluate(target => document.hasFocus() &&
      document.activeElement?.matches(target + ":focus-visible"), selector);
    if (selector !== "#search-logins" || !current) await this.tabTo(selector, { paced: true });
    await this.waitForSpeechControl(selector, name, true);
    assert.ok(await this.evaluate(target => document.hasFocus() &&
      document.activeElement?.matches(target + ":focus-visible"), selector),
      "Expected visible keyboard focus on " + selector);
  }

  async tabTo(selector, { until, paced = false } = {}) {
    for (let attempt = 0; attempt < 16; attempt++) {
      if (until && await this.evaluate(target => document.querySelector(target)?.hidden === false, until)) return false;
      await this.press("Tab", 9);
      if (paced) await delay(150);
      if (await this.evaluate(target => document.activeElement?.matches(target), selector)) return true;
    }
    assert.fail("Keyboard focus did not reach " + selector);
  }

  close() {
    return this.devtools.send("Target.closeTarget", { targetId: this.targetId });
  }
}

async function unlockVault(page, passphrase) {
  await page.goto(vaultOrigin);
  await page.getByRole("link", { name: "Sign in", exact: true }).click();
  await page.locator("#create-personal").click();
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
  const isItemWrite = request => {
    const url = new URL(request.url());
    // The lookup endpoint also accepts "save". Exempt only the read request for this fixture.
    if (diagnostic.outage && request.method() === "POST" && url.origin === vaultOrigin &&
        /^\/v1\/vault\/[^/]+\/items\/[^/]+\/wallet-passkey\/lookup$/.test(url.pathname)) {
      const body = request.postDataJSON();
      return body?.operation !== "lookup" || body.origin !== loginOrigin || body.revision !== null ||
        ![1, 2].includes(body.itemVersion) || Object.keys(body).length !== 4;
    }
    return url.origin === vaultOrigin && /\/items(?:\/|$)/.test(url.pathname) &&
      !["GET", "HEAD"].includes(request.method());
  };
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
  const isVaultWorker = worker => {
    const url = new URL(worker.url());
    return url.protocol === "chrome-extension:" && url.pathname === "/worker.mjs" &&
      (!diagnostic.extensionId || url.hostname === diagnostic.extensionId);
  };
  const worker = context.serviceWorkers().find(isVaultWorker) ??
    await context.waitForEvent("serviceworker", { predicate: isVaultWorker });
  const popupUrl = (await worker.evaluate(() => chrome.action.getPopup({})));
  const approvedOrigins = () => worker.evaluate(async () =>
    (await chrome.storage.local.get("loginPromptOrigins")).loginPromptOrigins ?? []);
  if (legacyChrome) {
    const command = await worker.evaluate(async () =>
      (await chrome.commands.getAll()).find(({ name }) => name === "_execute_action"));
    assert.equal(command?.shortcut, "Ctrl+Shift+Y", "The disposable profile must register its toolbar shortcut");
  }
  const site = await context.newPage();
  const devtools = await context.newCDPSession(site);
  const browserSession = installedEdge ? await context.browser().newBrowserCDPSession() : undefined;
  const popupSession = browserSession ?? devtools;
  const siteUrl = loginOrigin + "/login";
  const inline = site.locator("[data-openpass-fill]");
  const popupTarget = async () => {
    const { targetInfos } = await popupSession.send("Target.getTargets");
    const matches = targetInfos.filter(target => target.url === popupUrl);
    assert.ok(matches.length <= 1, "Only one Chrome popup may own the picker");
    return matches[0] ?? null;
  };
  async function attachPopup() {
    const target = await waitFor(popupTarget, Boolean, "Chrome did not create a native popup target");
    assert.equal(context.pages().some(page => page.url() === popupUrl), false, "The popup is not a browser tab");
    const { sessionId } = await popupSession.send("Target.attachToTarget", { targetId: target.targetId, flatten: false });
    const popup = new NativePopup(popupSession, target.targetId, sessionId);
    await waitFor(() => popup.evaluate(() => ({ viewport: innerWidth, content: document.documentElement?.scrollWidth })),
      ({ viewport, content }) => viewport === 480 && content === viewport,
      "The native popup must be 480 CSS pixels wide without horizontal overflow");
    return popup;
  }
  async function invokeToolbar() {
    await site.bringToFront();
    if (browserSession) {
      const { targetInfos } = await browserSession.send("Target.getTargets", {
        filter: [{ type: "tab" }, { exclude: true }],
      });
      const tabs = targetInfos.filter(target => target.url === site.url());
      assert.equal(tabs.length, 1, "Edge must have exactly one tab for the test document");
      return browserSession.send("Extensions.triggerAction", {
        id: diagnostic.extensionId, targetId: tabs[0].targetId,
      });
    }
    if (!legacyChrome) return worker.evaluate(() => chrome.action.openPopup());
    const options = { timeout: 5000 };
    // X11 can remove a previous popup while xdotool enumerates visible windows.
    let stdout;
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        ({ stdout } = await exec("xdotool", ["search", "--sync", "--onlyvisible", "--name", "^Autofill fixture"], options));
        break;
      } catch (error) {
        if (attempt === 2 || !/BadWindow/.test(error.stderr ?? "")) throw error;
        await delay(100);
      }
    }
    const windowId = stdout.trim();
    assert.match(windowId, /^\d+$/, "Exactly one fixture browser window must be visible on the test display");
    const { stdout: activeWindow } = await exec("xdotool", ["getactivewindow"], options);
    if (activeWindow.trim() !== windowId) await exec("xdotool", ["windowactivate", "--sync", windowId], options);
    // Wait for Chrome to agree with the X11 focus change before sending the native shortcut.
    await waitFor(async () => worker.evaluate(async expected => {
      const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
      return tab?.url === expected && !tab.pendingUrl;
    }, site.url()), Boolean, "Chrome did not activate the current fixture document");
    return exec("xdotool", ["key", "--clearmodifiers", "ctrl+shift+y"], options);
  }
  // Use the disposable profile's registered shortcut for NVDA. Edge can
  // dismiss a programmatically opened popup before keyboard focus settles.
  const speechKey = diagnostic.speech ? (await getEdgeDesktop()).key : undefined;
  async function openToolbar(edgeKey = speechKey) {
    const attempts = legacyChrome || installedEdge ? 3 : 1;
    for (let attempt = 1; attempt <= attempts; attempt++) {
      if (edgeKey) {
        await site.bringToFront();
        // A click now requests inline suggestions, consuming the one-shot
        // historical response before the toolbar picker can read it.
        await site.locator("#account").focus();
        await waitFor(() => site.evaluate(() => document.hasFocus() &&
          document.activeElement?.matches("#account")), Boolean, "The fixture login field must have desktop focus");
        assert.equal(await popupTarget(), null, "The native toolbar must start closed");
        await edgeKey("OpenToolbar");
      } else {
        await invokeToolbar();
      }
      let popup;
      let state;
      try {
        popup = await attachPopup();
        state = await waitFor(() => popup.state(), state => state.vaultState === "Vault unlocked",
          "Toolbar did not report the unlocked vault");
      } catch (error) {
        const dismissed = popupConnectionError(error) || error.message.includes("did not create a native popup target");
        if (!installedEdge || !dismissed || attempt === attempts) throw error;
        const target = await popupTarget();
        if (target) {
          if (!edgeKey) throw error;
          await browserSession.send("Target.closeTarget", { targetId: target.targetId });
          await waitFor(popupTarget, current => !current, "The failed toolbar attempt must close before retry");
        }
        diagnostic.log("Edge dismissed the toolbar before any action; reopening the native popup.");
        continue;
      }
      if (!legacyChrome || state.origin === loginOrigin) return popup;
      assert.equal(state.origin, "", "Toolbar identified a different site");
      assert.equal(state.choose || state.picker || state.fill, false);
      // Reopen only when X11 reports the known loss of focus before any popup action.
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
    const current = await popupTarget();
    if (!current) return;
    assert.equal(current.targetId, popup.targetId, "Refuse to close a replacement popup");
    try {
      await popup.close();
    } catch (error) {
      // Edge can dismiss a completed review between getTargets and closeTarget.
      if (!installedEdge || !error.message.includes("No target with given id found") || await popupTarget()) throw error;
    }
    await waitFor(popupTarget, target => !target, "Chrome did not dismiss the popup");
  }
  async function changeSiteApproval(popup, approved) {
    await waitFor(() => popup.state(), state => state.origin === loginOrigin &&
      state.approvalAvailable && state.approved === approved,
      "The approval control did not become available for the fixture origin");
    await popup.click("#approval");
  }

  async function approveExactOrigin(popup) {
    await changeSiteApproval(popup, false);
    if (installedEdge) {
      // Edge may dismiss the popup before it renders the saved approval.
      await waitFor(approvedOrigins, origins => origins.length === 1 && origins[0] === loginOrigin,
        "Edge did not record exact-origin approval");
    } else {
      await waitFor(() => popup.state(), state => state.approved, "Exact-origin approval was not recorded");
    }
  }

  async function chooseFromToolbar(edgeKey) {
    // A navigation can finish before the extension registers the new document.
    await inline.waitFor();
    const popup = await openToolbar(edgeKey);
    const available = await waitFor(() => popup.state(), state => state.choose || state.fill,
      "Toolbar fallback action not available").catch(async error => {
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
    // The picker may open on its own while the toolbar finishes loading.
    if (!available.fill && await popup.tabTo("#choose", { until: "#picker" })) await popup.press("Enter", 13);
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
  async function clickInlineSuggestion() {
    await site.bringToFront();
    await inline.waitFor();
    await site.locator("#account").click();
    const suggestions = site.locator("[data-openpass-suggestions]");
    await suggestions.waitFor();
    if (installedEdge) {
      // The option is in a closed shadow root. Verify which button has focus
      // before activating it instead of guessing a row from the panel height.
      await site.keyboard.press("ArrowDown");
      await waitFor(async () => {
        const { nodes } = await devtools.send("Accessibility.getFullAXTree");
        return nodes.some(node => !node.ignored && node.role?.value === "button" &&
          node.name?.value.includes(testAccount) &&
          node.properties?.some(property => property.name === "focused" && property.value?.value === true));
      }, Boolean, "Edge did not focus the expected inline login");
      await assertUnfilled();
      await site.keyboard.press("Enter");
      await suggestions.waitFor({ state: "hidden" });
      return;
    }
    const list = await suggestions.boundingBox();
    assert.ok(list, "The matching login must appear below the approved form");
    await site.mouse.click(list.x + list.width / 2, list.y + list.height - 24);
  }
  async function openNativeFieldPicker(activate = clickFieldControl) {
    const attempts = installedEdge ? 3 : 1;
    for (let attempt = 1; attempt <= attempts; attempt++) {
      if (installedEdge) await assertUnfilled();
      await activate();
      try {
        const popup = await attachPopup();
        await waitFor(() => popup.state(), state => state.fill, "Field control did not open the native picker");
        return popup;
      } catch (error) {
        const lostWindow = popupConnectionError(error) || error.message.includes("did not create a native popup target");
        if (attempt === attempts || !lostWindow || await popupTarget()) throw error;
        await assertUnfilled();
        diagnostic.log("Edge dismissed the field popup before confirmation; reinvoking the field control on a fresh document.");
        await site.reload();
      }
    }
    assert.fail("The native field picker could not be opened");
  }

  async function expectFilled(popup) {
    // Observe completion in the native popup before touching the page again.
    if (installedEdge) {
      // Edge can dismiss the native popup after the fill is confirmed.
      await waitFor(async () => {
        if ((await popupTarget())?.targetId !== popup.targetId) return true;
        try {
          return (await popup.state()).feedback === "Login filled.";
        } catch (error) {
          if ((await popupTarget())?.targetId === popup.targetId) throw error;
          return true;
        }
      }, Boolean, "Edge neither acknowledged the fill nor dismissed the popup");
    } else {
      await waitFor(() => popup.state(), state => state.feedback === "Login filled.", "Native fill did not acknowledge completion");
    }
    await waitFor(() => site.evaluate(({ account, password }) =>
      document.querySelector("#account").value === account && document.querySelector("#secret").value === password,
    { account: testAccount, password: diagnostic.currentSecret }), Boolean,
    "Explicit fill did not put the exact current login in the approved document").catch(async error => {
      const state = (await popupTarget())?.targetId === popup.targetId ? await popup.state().catch(() => null) : null;
      const activity = await site.evaluate(() => ({ accountBlank: !document.querySelector("#account").value,
        passwordBlank: !document.querySelector("#secret").value, ...window.activity }));
      diagnostic.log(JSON.stringify({ popupOpen: Boolean(state), approved: state?.approved, feedback: state?.feedback,
        ...activity }));
      throw error;
    });
    assert.equal(await site.evaluate(() => window.activity.submissions), 0);
  }

  async function clickConfirmedFill(popup) {
    try {
      await popup.click("#fill");
    } catch (error) {
      // Edge may dismiss the native popup during the mouse release. Accept
      // that only after the selected revision filled the exact test form.
      if (!installedEdge || !popupConnectionError(error) || await popupTarget() ||
          !await site.evaluate(({ account, password }) =>
            document.querySelector("#account").value === account &&
            document.querySelector("#secret").value === password,
          { account: testAccount, password: diagnostic.currentSecret })) throw error;
      diagnostic.log("Edge dismissed the native popup after the exact login filled.");
    }
  }

  async function hear(marker, action) {
    const previous = await countSpeechMarker(marker);
    await action();
    await waitFor(() => countSpeechMarker(marker), total => total > previous, "NVDA did not announce " + marker);
    diagnostic.log("NVDA announced " + marker + ".");
  }

  async function focusApproval(popup) {
    await hear("popup-origin-approval", () => popup.tabForSpeech("#approval", "Save prompts for this site"));
  }

  async function activateApproval(popup) {
    if (!diagnostic.speech) return popup.click("#approval");
    await focusApproval(popup);
    await popup.press("Enter", 13);
  }

  async function getEdgeDesktop() {
    const { processInfo } = await browserSession.send("SystemInfo.getProcessInfo");
    const browser = processInfo.find(process => process.type === "browser");
    assert.ok(browser?.id, "Identify the disposable Edge browser process");
    const keyScript = fileURLToPath(new URL("../windows/edge-toolbar-keys.ps1", import.meta.url));
    const key = action => exec("powershell.exe", [
      "-NoProfile", "-NonInteractive", "-STA", "-File", keyScript,
      "-BrowserProcessId", String(browser.id), "-Action", action,
    ], { timeout: 8000, windowsHide: true });
    return { processId: browser.id, key };
  }

  async function desktopTabTo(popup, key, selector) {
    for (let step = 0; step <= 14; step++) {
      assert.equal((await popupTarget())?.targetId, popup.targetId, "Edge dismissed the native toolbar");
      if (await popup.evaluate(target => document.hasFocus() &&
        document.activeElement?.matches(target) && document.activeElement.matches(":focus-visible"), selector)) return;
      if (step < 14) await key("Tab");
    }
    assert.fail("Native desktop Tab did not reach " + selector);
  }

  async function verifyEdgeSpeech() {
    async function fill(popup) {
      await hear("popup-confirm-fill", () => popup.tabForSpeech("#fill", "Autofill"));
      await hear("popup-filled", () => popup.press("Enter", 13)).catch(async error => {
        const open = (await popupTarget())?.targetId === popup.targetId;
        const state = open ? await popup.state().catch(() => null) : null;
        const filled = await site.evaluate(({ account, password }) =>
          document.querySelector("#account").value === account && document.querySelector("#secret").value === password,
        { account: testAccount, password: diagnostic.currentSecret });
        diagnostic.log(JSON.stringify({ popupOpen: open, popupReportedSuccess: state?.feedback === "Login filled.",
          matchedRevision: filled }));
        throw error;
      });
      await expectFilled(popup);
      await closePopup(popup);
    }

    const approval = await openToolbar();
    await activateApproval(approval);
    await waitFor(approvedOrigins, origins => origins.length === 1 && origins[0] === loginOrigin,
      "Keyboard approval did not select the exact origin");
    await closePopup(approval);

    await site.reload();
    await fill(await openNativeFieldPicker());
    diagnostic.log("Keyboard confirmation in the native field popup filled revision 2 without submitting.");

    await site.reload();
    await assertUnfilled();
    await inline.waitFor();
    let toolbar;
    await hear("popup-search", async () => {
      const command = await worker.evaluate(async () =>
        (await chrome.commands.getAll()).find(({ name }) => name === "_execute_action"));
      assert.equal(command?.shortcut, "Alt+Shift+Y", "The temporary Edge profile must register the toolbar shortcut");
      await site.bringToFront();
      assert.equal(await popupTarget(), null, "The toolbar must start closed");
      toolbar = await openToolbar();
      const available = await waitFor(() => toolbar.state(), state => state.choose || state.fill,
        "Toolbar picker action was unavailable");
      if (!available.fill && await toolbar.tabTo("#choose", { until: "#picker" })) {
        await toolbar.press("Enter", 13);
      }
      await waitFor(() => toolbar.state(), state => state.fill, "Toolbar did not open the picker");
      await toolbar.tabForSpeech("#search-logins", "Search saved logins");
    });
    await fill(toolbar);
    diagnostic.log("Keyboard confirmation in the native toolbar popup filled revision 2 without submitting.");
    assert.equal(writes, 0, "Autofill must not attempt a write");
  }

  async function prepareCapture(password) {
    await site.locator("#account").fill(testAccount);
    await site.locator("#secret").fill("");
    await site.locator("#secret").pressSequentially(password);
  }

  async function reviewCapture(popup, password, action) {
    const review = await waitFor(() => popup.evaluate(secret => ({
      action: document.querySelector("#save").textContent,
      reviewing: !document.querySelector("#confirmation").hidden,
      account: document.querySelector("#account").textContent,
      origin: document.querySelector("#review-origin").textContent,
      exposed: document.body.innerText.includes(secret) ||
        [...document.querySelectorAll("input")].some(input => input.value.includes(secret)),
    }), password), state => state.reviewing && state.action === action,
    "The native popup did not show the expected confirmation directly");
    assert.equal(review.account, "Account: " + testAccount);
    assert.equal(review.origin, loginOrigin);
    assert.equal(review.exposed, false, "The confirmation must avoid showing the password");
    assert.equal(writes, 0, "Opening the confirmation must not attempt a vault write");
  }

  async function confirmCapture(popup, previousVersion) {
    if (diagnostic.speech) {
      const action = previousVersion === 0 ? "popup-confirm-save" : "popup-confirm-update";
      await hear(action, () => popup.tabForSpeech("#save", previousVersion === 0 ? "Save login" : "Update login"));
    } else if (diagnostic.keyboard) {
      await popup.tabTo("#save");
    }
    const responsePromise = vaultPage.waitForResponse(response => isItemWrite(response.request()));
    allowConfirmedWrite = true;
    const outcome = previousVersion === 0 ? "popup-login-saved" : "popup-login-updated";
    const confirm = () => diagnostic.speech || diagnostic.keyboard ? popup.press("Enter", 13) : popup.click("#save");
    const confirmation = diagnostic.speech ? hear(outcome, confirm) : confirm();
    const [response] = await Promise.all([responsePromise, confirmation]).catch(async error => {
      const state = (await popupTarget())?.targetId === popup.targetId ? await popup.state().catch(() => null) : null;
      diagnostic.log(JSON.stringify({ popupOpen: Boolean(state), feedback: state?.feedback,
        confirmedWriteObserved: !allowConfirmedWrite, unexpectedWrites: writes }));
      throw error;
    });
    assert.equal(response.status(), 201, "The confirmed write must succeed");
    assert.equal(response.request().postDataJSON().expectedVersion, previousVersion);
    assert.equal((await response.json()).version, previousVersion + 1);
    assert.equal(writes, 0, "One confirmation must authorize only one vault write");
    await closePopup(popup);
    return response.url();
  }

  async function confirmCaptureAfterNativeDismissal(popup, previousVersion, password) {
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        return await confirmCapture(popup, previousVersion);
      } catch (error) {
        const target = await popupTarget();
        const noResponseAfterDismissal = /waitForResponse: Timeout/.test(error.message);
        if (!installedEdge || attempt || !(popupConnectionError(error) || noResponseAfterDismissal) || target ||
            !allowConfirmedWrite || writes !== 0) throw error;
        await delay(150);
        assert.equal(allowConfirmedWrite, true, "A dismissed confirmation must not reach the vault");
        allowConfirmedWrite = false;
        diagnostic.log("Edge dismissed the confirmation before any vault write; reopening a fresh review.");
        await site.reload();
        popup = await openCaptureReview(password, previousVersion === 0 ? "Save login" : "Update login");
      }
    }
    assert.fail("The native confirmation did not finish");
  }

  async function openCaptureReview(password, action, { transientOrigin = false } = {}) {
    for (let attempt = 1; attempt <= 3; attempt++) {
      if (attempt > 1) await site.reload();
      await site.bringToFront();
      await inline.waitFor();
      await prepareCapture(password);
      await waitFor(async () => {
        const { strings } = await devtools.send("DOMSnapshot.captureSnapshot", { computedStyles: [] });
        return strings.includes("Open the openPass toolbar to save or update this login.");
      }, Boolean, "The approved page did not announce a registered save offer");
      let popup;
      try {
        if (transientOrigin && attempt === 1) {
          await worker.evaluate(() => { globalThis.fixtureDropNextTabUrl = true; });
        }
        popup = await openToolbar();
        await reviewCapture(popup, password, action);
        if (installedEdge && !diagnostic.speech) {
          await waitFor(() => popup.evaluate(() => document.hasFocus()), Boolean,
            "The Edge capture review must own focus before confirmation");
        }
        if (transientOrigin) {
          assert.equal(await worker.evaluate(() => globalThis.fixtureDropNextTabUrl), false);
          diagnostic.log("The pending capture remained usable after the browser reported the tab origin again.");
        }
        return popup;
      } catch (error) {
        // Reopen only after a native window disappears before any confirmation.
        const target = await popupTarget();
        const interrupted = popupConnectionError(error);
        if (!installedEdge || attempt === 3 || !interrupted || target) {
          const approvals = await approvedOrigins();
          const state = popup && target?.targetId === popup.targetId ? await popup.state().catch(() => null) : null;
          const captureTrace = braveExecutable
            ? await worker.evaluate(() => (globalThis.fixtureCaptureTrace ?? []).slice(-12)).catch(() => null)
            : undefined;
          diagnostic.log(JSON.stringify({ popupOpen: Boolean(target), approved: approvals.includes(loginOrigin),
            attemptedWrites: writes, expectedAction: action, state, captureTrace }));
          throw error;
        }
        assert.equal(writes, 0, "An interrupted review must not attempt a write");
        diagnostic.log("Edge dismissed an unconfirmed review without a vault write; registering fresh input in a new document.");
      }
    }
    assert.fail("Edge did not keep a native popup open for confirmation");
  }

  async function captureLogin(password) {
    const dismissed = await openCaptureReview(password, "Save login",
      { transientOrigin: Boolean(braveExecutable && !diagnostic.keyboard) });
    await closePopup(dismissed);
    assert.equal(writes, 0, "Closing a review must not attempt a vault write");

    await site.reload();
    const cancelled = await openCaptureReview(password, "Save login");
    await cancelled.click("#cancel");
    await waitFor(() => cancelled.state(), state => state.feedback === "Login dismissed.", "Cancelling did not dismiss the review");
    assert.equal(writes, 0, "Cancelling a review must not attempt a vault write");
    await closePopup(cancelled);

    await site.reload();
    const save = await openCaptureReview(password, "Save login");
    const first = await confirmCaptureAfterNativeDismissal(save, 0, password);

    await site.reload();
    const update = await openCaptureReview(diagnostic.currentSecret, "Update login");
    const second = await confirmCaptureAfterNativeDismissal(update, 1, diagnostic.currentSecret);
    assert.equal(second, first, "Update must preserve the original vault item");
    const saved = vaultPage.getByRole("button", { name: new URL(loginOrigin).hostname, exact: true });
    await saved.waitFor();
    assert.equal(await saved.count(), 1, "The update must not create a duplicate item");
    await saved.click();
    await diagnostic.outage?.verifyLookup(vaultPage);
    await readLoginRevisions(vaultPage);
    diagnostic.log("Closing and cancelling attempted zero writes; Save created revision 1 and Update wrote revision 2 to the same item.");
  }

  async function lockAndReopenPicker(picker) {
    await picker.click("#lock");
    const locked = await waitFor(() => picker.state(), state => state.vaultState === "Vault locked",
      "Toolbar lock did not reach the vault");
    assert.equal(locked.picker || locked.choose || locked.fill, false, "Lock must clear the active picker");
    await assertUnfilled();
    await closePopup(picker);
    await vaultPage.bringToFront();
    await vaultPage.locator("#passphrase").fill(diagnostic.passphrase);
    await vaultPage.locator("#unlock").click();
    await vaultPage.locator("#unlocked").waitFor();
    await site.bringToFront();
    await assertUnfilled();
    diagnostic.log("Toolbar lock cleared the picker. Standalone unlock left the login form blank.");
    return chooseFromToolbar();
  }

  async function retireSession(replacement, popup, code, next) {
    const { pending, confirm } = diagnostic.recovery;
    const policy = vaultOrigin + "/v1/travel";
    if (confirm) {
      // Keep the popup actionable even on a slow runner. Its own access check
      // must reject the click independently of the periodic check.
      await vaultPage.route(policy, route => route.abort("internetdisconnected"));
      await recoverWithKit(replacement, code, next);
      const [response] = await Promise.all([
        vaultPage.waitForResponse(r => r.url() === vaultOrigin + "/v1/session" && r.request().method() === "GET"),
        popup.click(pending === "update" ? "#save" : "#fill"),
      ]);
      assert.equal(response.status(), 401);
      diagnostic.log("The stale " + pending + " click was rejected by its own session check.");
    } else {
      // The periodic travel poll or the unlocked owner's monitoring-policy
      // check may observe the ended session first, without a reload.
      await Promise.all([
        vaultPage.waitForResponse(response =>
          (response.url() === policy ||
            /^\/v1\/vault\/[^/]+\/breach-monitoring$/.test(new URL(response.url()).pathname)) &&
          response.request().method() === "GET" && response.status() === 401, { timeout: 45_000 }),
        recoverWithKit(replacement, code, next),
      ]);
    }
    await vaultPage.getByRole("link", { name: "Sign in", exact: true }).waitFor();
  }

  async function verifyPopupRetirement() {
    const { pending } = diagnostic.recovery;
    // Recover through a second browser so the original native popup stays focused.
    const peer = await chromium.launch({ channel: "chromium", headless: true });
    try {
      async function signInProfile() {
        const page = await peer.newPage({ ignoreHTTPSErrors: true });
        page.setDefaultTimeout(8000);
        await page.goto(vaultOrigin);
        await page.getByRole("link", { name: "Sign in", exact: true }).click();
        await page.locator("#passphrase").waitFor();
        return page;
      }
      // Keep the kit download outside the native toolbar profile. Recover
      // from a new context that has never had the prior vault key.
      const owner = await signInProfile();
      await owner.locator("#passphrase").fill(diagnostic.passphrase);
      await owner.locator("#unlock").click();
      await owner.locator("#unlocked").waitFor();
      const code = await activateEmergencyKit(owner, diagnostic.passphrase);
      await owner.close();
      const replacement = await signInProfile();

      await site.reload();
      const proposed = randomBytes(24).toString("base64url");
      const popup = pending === "update" ? await openCaptureReview(proposed, "Update login") : await chooseFromToolbar();
      assert.equal(await popup.evaluate(username => document.body.innerText.includes(username), testAccount), true);
      const next = randomBytes(24).toString("base64url");
      const badge = () => worker.evaluate(() => chrome.action.getBadgeText({}));
      await waitFor(badge, text => text === "ON", "The original vault must signal its unlocked state");
      await retireSession(replacement, popup, code, next);
      const after = await waitFor(() => popup.state(), view => view.vaultState === "Signed out",
        "Recovery did not retire the original toolbar session");
      assert.equal(after.choose || after.fill || after.picker, false);
      assert.equal(await popup.evaluate(username =>
        document.querySelector("#confirmation").hidden && !document.body.textContent.includes(username) &&
        !document.querySelector("#fill-items").childElementCount && !document.querySelector("#search-logins").value,
      testAccount), true, "Clear pending confirmation and picker data on session loss");
      await waitFor(badge, text => text === "", "Recovery did not clear the toolbar badge");
      if (pending === "update") {
        assert.ok(await site.inputValue("#account") === testAccount && await site.inputValue("#secret") === proposed);
        assert.equal(await site.evaluate(() => window.activity.submissions), 0);
      } else {
        await assertUnfilled();
      }
      assert.equal(writes, 0);
      await closePopup(popup);

      await replacement.locator("#passphrase").fill(next);
      await replacement.locator("#unlock").click();
      await replacement.getByRole("button", { name: new URL(loginOrigin).hostname, exact: true }).click();
      await diagnostic.outage?.verifyLookup(replacement);
      await readLoginRevisions(replacement);
      await replacement.getByRole("button", { name: "Show password", exact: true }).click();
      await replacement.getByRole("button", { name: "Hide password", exact: true }).waitFor();
      assert.ok(await replacement.textContent("#protected-fields dd") === diagnostic.currentSecret,
        "The original revision 2 password must survive recovery");
      diagnostic.log("Peer recovery cleared pending " + pending + " and the badge without a write or submission. Revision 2 survived.");
    } finally {
      await peer.close();
    }
  }

  async function answerEdgePermission(decision) {
    const { processId } = await getEdgeDesktop();
    const command = await worker.evaluate(async () =>
      (await chrome.commands.getAll()).find(({ name }) => name === "_execute_action"));
    assert.equal(command?.shortcut, "Alt+Shift+Y", "The temporary Edge profile must register the toolbar shortcut");
    let popup;
    for (let attempt = 1; attempt <= 3; attempt++) {
      await site.bringToFront();
      await site.locator("#account").click();
      await waitFor(() => site.evaluate(() => document.hasFocus() &&
        document.activeElement?.matches("#account")), Boolean, "The fixture login field must have desktop focus");
      assert.equal(await popupTarget(), null, "The toolbar must start closed");
      try {
        popup = await openToolbar();
        const state = await waitFor(() => popup.state(), value =>
          value.vaultState === "Vault unlocked" && value.origin === loginOrigin && value.approvalAvailable,
          "The native toolbar must show the approval control for the fixture origin");
        assert.equal(state.approved, false);
        if (diagnostic.speech) await focusApproval(popup);
        break;
      } catch (error) {
        if (attempt === 3 || !popupConnectionError(error)) throw error;
        // Edge can discard its popup session before approval is activated.
        const target = await popupTarget();
        if (target) await browserSession.send("Target.closeTarget", { targetId: target.targetId });
        await waitFor(popupTarget, current => !current, "The failed toolbar attempt must close before retry");
        assert.deepEqual(await approvedOrigins(), []);
        diagnostic.log("Edge dropped the native toolbar session before the permission request. Retrying on the fixture.");
      }
    }
    const args = ["-NoProfile", "-NonInteractive", "-STA", "-File", edgePromptScript,
      "-BrowserProcessId", String(processId), "-Decision", decision];
    if (diagnostic.speech) {
      const marker = decision === "Allow" ? "edge-permission-allow" : "edge-permission-deny";
      args.push("-SpeechMarker", marker, "-PreviousMarkerCount", String(await countSpeechMarker(marker)));
    }
    const [dialog, gesture] = await Promise.allSettled([
      exec("powershell.exe", args, { timeout: 25_000, windowsHide: true }),
      diagnostic.speech ? popup.press("Enter", 13) : popup.click("#approval"),
    ]);
    if (dialog.status === "rejected") throw dialog.reason;
    // The native permission window can detach the popup before its gesture returns.
    if (gesture.status === "rejected" &&
        (!gesture.reason.message.includes("No session with given id") ||
          (await popupTarget())?.targetId === popup.targetId)) throw gesture.reason;
    diagnostic.log(dialog.value.stdout.trim());
    await closePopup(popup);
  }
  async function verifyEdgePermissionPrompt() {
    const browserAllows = () => worker.evaluate(permissions => chrome.permissions.contains(permissions), sitePermission);
    assert.equal(await browserAllows(), false);
    assert.deepEqual(await approvedOrigins(), []);
    await answerEdgePermission("Deny");
    assert.equal(await browserAllows(), false);
    assert.deepEqual(await approvedOrigins(), []);
    const denied = await openToolbar();
    assert.equal((await denied.state()).choose, false);
    await closePopup(denied);
    await assertUnfilled();

    await answerEdgePermission("Allow");
    await waitFor(browserAllows, Boolean, "Edge did not record the native site permission");
    await waitFor(approvedOrigins, origins => origins.length === 1 && origins[0] === loginOrigin,
      "openPass did not register the exact origin after browser approval");
    await site.reload();
    await assertUnfilled();
    const approved = await chooseFromToolbar();
    if (diagnostic.speech) {
      await hear("popup-confirm-fill", () => approved.tabForSpeech("#fill", "Autofill"));
      await approved.press("Enter", 13);
    } else {
      await approved.click("#fill");
    }
    await expectFilled(approved);
    await closePopup(approved);

    await site.goto(diagnostic.neighboringOrigin + "/login");
    assert.equal(await browserAllows(), true);
    const neighboring = await openToolbar();
    const neighborState = await neighboring.state();
    assert.equal(neighborState.origin, diagnostic.neighboringOrigin);
    assert.equal(neighborState.approved || neighborState.choose, false);
    await closePopup(neighboring);
    await assertUnfilled();

    await site.goto(siteUrl);
    await inline.waitFor();
    const retiring = await openToolbar();
    assert.equal((await retiring.state()).approved, true);
    const withdraw = async () => {
      if (diagnostic.speech) return activateApproval(retiring);
      await retiring.tabTo("#approval");
      await retiring.press("Enter", 13);
    };
    await withdraw().catch(async error => {
      // Edge can close the popup while removing the browser permission.
      if (!error.message.includes("No session with given id") ||
          (await popupTarget())?.targetId === retiring.targetId) throw error;
    });
    await waitFor(browserAllows, allowed => !allowed, "Turning off the site's approval did not remove the browser permission");
    await waitFor(approvedOrigins, origins => origins.length === 0, "Turning off site approval did not remove the exact origin");
    await closePopup(retiring);
    await site.reload();
    const retired = await openToolbar();
    assert.equal((await retired.state()).choose, false);
    await closePopup(retired);
    await assertUnfilled();
    diagnostic.log("Edge denial left both approvals absent; grant enabled only the exact origin; withdrawal removed browser access.");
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
    if (diagnostic.company) {
      await verifyEmployeeToolbar({
        ...diagnostic, vaultPage, site, worker, waitFor, openToolbar, approveExactOrigin,
        closePopup, openCaptureReview, chooseFromToolbar, openNativeFieldPicker, clickInlineSuggestion,
        invokeToolbar, attachPopup, popupTarget, assertUnfilled, expectFilled: async (popup, password) => {
          diagnostic.currentSecret = password;
          await expectFilled(popup);
        },
      });
      assert.equal(writes, 0, "Employee actions must never attempt Personal writes");
      return;
    }
    if (diagnostic.neighboringOrigin) {
      await verifyEdgePermissionPrompt();
      return;
    }
    if (diagnostic.capture) {
      const firstPassword = diagnostic.speech ? "nvda-fixture-original-password" : randomBytes(24).toString("base64url");
      await prepareCapture(firstPassword);
      const unapproved = await openToolbar();
      assert.equal(await unapproved.evaluate(() => document.querySelector("#confirmation").hidden), true);
      assert.equal(writes, 0, "An unapproved site must not attempt a write");
      await activateApproval(unapproved);
      await waitFor(approvedOrigins, origins => origins.length === 1 && origins[0] === loginOrigin,
        "The native popup did not record exact-origin approval");
      await closePopup(unapproved);

      await site.reload();
      if (braveExecutable && diagnostic.keyboard) {
        await worker.evaluate(() => { globalThis.fixtureDropNextOffer = true; });
      }
      await captureLogin(firstPassword);
      if (braveExecutable && diagnostic.keyboard) {
        assert.equal(await worker.evaluate(() => globalThis.fixtureDropNextOffer), false);
        diagnostic.log("The native capture recovered after the first password edit signal was dropped.");
      }
      await site.reload();
      await assertUnfilled();
      const picker = await chooseFromToolbar();
      const saved = diagnostic.outage ? await lockAndReopenPicker(picker) : picker;
      await saved.click("#fill");
      await expectFilled(saved);
      await closePopup(saved);
      assert.equal(writes, 0, "Autofill must not attempt a write");
      diagnostic.log("The native popup autofilled the exact captured revision 2 login without submitting the form.");
      if (diagnostic.recovery) await verifyPopupRetirement();
      return;
    }

    if (diagnostic.speech) {
      await verifyEdgeSpeech();
      return;
    }

    await vaultPage.evaluate(() => {
      window.fixtureDropState = true;
      window.fixtureDroppedStateReplies = 0;
    });
    let interrupted;
    const outageAttempts = installedEdge ? 3 : 1;
    for (let attempt = 1; attempt <= outageAttempts; attempt++) {
      await invokeToolbar();
      try {
        interrupted = await attachPopup();
        const state = await waitFor(() => interrupted.state(), state => state.vaultState === "Signed out",
          "The popup must stop reporting Vault unlocked after a state timeout");
        assert.equal(state.choose || state.picker || state.fill, false, "A disconnected popup must offer no fill action");
        break;
      } catch (error) {
        const target = await popupTarget();
        const detached = popupConnectionError(error) || error.message.includes("did not create a native popup target");
        if (!installedEdge || attempt === outageAttempts || !detached || target) {
          const popup = interrupted && target?.targetId === interrupted.targetId
            ? await interrupted.state().catch(() => "unavailable") : "closed";
          diagnostic.log(JSON.stringify({ popup, dropped: await vaultPage.evaluate(() => window.fixtureDroppedStateReplies) }));
          throw error;
        }
        diagnostic.log("Edge dismissed the outage popup; reopening while the vault bridge is still unresponsive.");
      }
    }
    assert.ok(await vaultPage.evaluate(() => window.fixtureDroppedStateReplies > 0));
    await waitFor(() => worker.evaluate(() => chrome.action.getBadgeText({})), badge => badge === "",
      "The toolbar badge must clear during the vault outage");
    await vaultPage.evaluate(() => { window.fixtureDropState = false; });
    await closePopup(interrupted);
    let popup = await openToolbar();
    diagnostic.log("The toolbar recovered the live vault connection after one unanswered state check.");
    await approveExactOrigin(popup);
    await closePopup(popup);
    await site.reload();
    popup = await openNativeFieldPicker();
    await assertUnfilled();
    await clickConfirmedFill(popup);
    await expectFilled(popup);
    await closePopup(popup);
    diagnostic.log("The native field control opened the toolbar popup, and explicit fill matched revision 2.");

    await site.reload();
    popup = await openNativeFieldPicker(clickInlineSuggestion);
    await assertUnfilled();
    await clickConfirmedFill(popup);
    await expectFilled(popup);
    await closePopup(popup);
    diagnostic.log("Inline selection required native confirmation and filled the current revision.");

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
    const edgeKey = installedEdge ? (await getEdgeDesktop()).key : undefined;
    if (edgeKey) {
      const command = await worker.evaluate(async () =>
        (await chrome.commands.getAll()).find(({ name }) => name === "_execute_action"));
      assert.equal(command?.shortcut, "Alt+Shift+Y", "The temporary Edge profile must register the toolbar shortcut");
      await assertUnfilled();
      popup = await chooseFromToolbar(edgeKey);
      await desktopTabTo(popup, edgeKey, "#fill");
      await edgeKey("Enter");
    } else {
      popup = await chooseFromToolbar();
      await assertUnfilled();
      await clickConfirmedFill(popup);
    }
    await expectFilled(popup);
    await closePopup(popup);
    diagnostic.log(legacyChrome || edgeKey ? "After a simulated popup rejection, the native toolbar shortcut opened the picker." :
      "Simulated browser rejection left the native toolbar picker usable.");

    await site.reload();
    popup = await chooseFromToolbar(edgeKey);
    await site.goto(loginOrigin + "/next-login");
    if (await popupTarget()) {
      const state = await popup.state();
      if (state.fill) await popup.click("#fill");
      await waitFor(async () => (await popupTarget()) && popup.state(), state => !state || !state.fill,
        "Previous page still offered Autofill");
      await closePopup(popup);
    }
    await assertUnfilled();
    popup = await chooseFromToolbar(edgeKey);
    await assertUnfilled();
    await closePopup(popup);
    diagnostic.log("Same-origin navigation invalidated the selected login and left the new form blank.");

    await site.goto(siteUrl);
    await site.locator("form").evaluate(form => form.setAttribute("action", "/login"));
    popup = await chooseFromToolbar(edgeKey);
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
      const pendingFill = await popup.evaluate(() => ({
        enabledActions: document.querySelectorAll("button:enabled").length,
        feedback: document.querySelector("#feedback").textContent,
      }));
      assert.deepEqual(pendingFill, { enabledActions: 0, feedback: "Filling login…" });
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
    popup = await chooseFromToolbar(edgeKey);
    await site.evaluate(() => {
      const original = document.querySelector("form");
      original.replaceWith(original.cloneNode(true));
    });
    // The next view refresh can retire the picker before a click reaches it.
    await popup.click("#fill", { optional: true });
    await waitFor(() => popup.state(), state => !state.fill &&
      (!state.picker || state.feedback.includes("form or vault changed")),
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
    popup = await chooseFromToolbar(edgeKey);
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
    popup = await chooseFromToolbar(edgeKey);
    await changeSiteApproval(popup, true);
    if (installedEdge) {
      await waitFor(approvedOrigins, origins => origins.length === 0, "Withdrawing approval did not clear the exact origin");
      await waitFor(async () => {
        if ((await popupTarget())?.targetId !== popup.targetId) return true;
        try {
          const state = await popup.state();
          return !state.approved && !state.picker && !state.fill;
        } catch (error) {
          if ((await popupTarget())?.targetId === popup.targetId) throw error;
          return true;
        }
      }, Boolean, "Withdrawing approval did not close or clear the Edge picker");
    } else {
      await waitFor(() => popup.state(), state => !state.approved && !state.picker && !state.fill,
        "Withdrawing approval did not clear the existing picker");
    }
    assert.deepEqual(await approvedOrigins(), []);
    await assertUnfilled();
    await closePopup(popup);
    popup = await openToolbar(edgeKey);
    assert.equal((await popup.state()).choose, false);
    await closePopup(popup);
    assert.equal(writes, 0);
    diagnostic.log("Withdrawing exact-origin approval cleared Autofill and kept it unavailable on reopen.");
  } finally {
    await browserSession?.detach();
    await devtools.detach();
  }
}

async function runNativePopup(t, {
  capture = false, keyboard = false, nativePermission = false, speech = false, walletOffline = false, recovery, company,
} = {}) {
  if (speech) assert.ok(await countSpeechMarker("ready"), "NVDA marker probe did not initialize");
  const directory = await mkdtemp(join(resolve(tmpdir()), "openpass-native-autofill-"));
  let issuer;
  let vault;
  let site;
  let neighbor;
  let context;
  try {
    const tls = await createOidcTls();
    const identities = await createIdentityFixture();
    if (company) {
      company.fixture.claims("alice");
    } else {
      issuer = await startOidcIssuer(tls, vaultOrigin + "/auth/callback", identities);
    }
    const createLoginSite = () => createServer(tls, (request, response) => {
      assert.equal(request.method, "GET", "The fixture form must never submit");
      response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }).end(loginForm);
    });
    site = createLoginSite();
    site.listen(0, "127.0.0.2");
    await once(site, "listening");
    const loginOrigin = "https://127.0.0.2:" + site.address().port;
    const outage = walletOffline ? unreachableWallet(loginOrigin) : undefined;
    if (!company) {
      vault = createVaultServer({
        dbPath: join(directory, "vault.sqlite"), origin: vaultOrigin, tls, oidc: issuer,
        walletLookup: outage?.adapter,
        jwks: identities.operatorJwks, oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
        accounts: [{ subject: identities.ids.operatorSubject, tenant: "synthetic-native-autofill" }],
      });
      vault.listen(8443, "127.0.0.1");
      await once(vault, "listening");
    }

    let neighboringOrigin;
    if (nativePermission) {
      neighbor = createLoginSite();
      neighbor.listen(0, "127.0.0.2");
      await once(neighbor, "listening");
      neighboringOrigin = "https://127.0.0.2:" + neighbor.address().port;
    }
    const extension = join(directory, "extension");
    await cp(new URL("../../extensions/chromium/", import.meta.url), extension, { recursive: true });
    if (braveExecutable && capture) {
      const fixtureWorker = join(extension, "vault-popup-worker.mjs");
      const source = await readFile(fixtureWorker, "utf8");
      const dispatch = '    void queue(() => type === "login-edited" ? signal(sender) : openInlinePicker(sender, message.handle))';
      assert.ok(source.includes(dispatch), "The fixture must intercept the actual capture signal handler");
      const drop = [
        '    if (type === "login-edited" && globalThis.fixtureDropNextOffer) {',
        "      globalThis.fixtureDropNextOffer = false;",
        "      reply(false);",
        "      return true;",
        "    }",
      ].join("\n");
      const activeTabReturn = "  return tab;\n}\n\nasync function currentOffer";
      assert.ok(source.includes(activeTabReturn), "The fixture must intercept the popup's actual active tab lookup");
      const offerRegistration = "  offers.set(tab, offer);";
      const offerDiscard = "  if (!offers.delete(tabId)) return;";
      assert.ok(source.includes(offerRegistration) && source.includes(offerDiscard),
        "The fixture must track the actual offer lifecycle");
      const transientOrigin = [
        "  if (tab?.url && globalThis.fixtureDropNextTabUrl) {",
        "    globalThis.fixtureDropNextTabUrl = false;",
        "    return { ...tab, url: undefined };",
        "  }",
      ].join("\n");
      await writeFile(fixtureWorker, source.replace(dispatch, drop + "\n" + dispatch)
        .replace(activeTabReturn, transientOrigin + "\n" + activeTabReturn)
        .replace(offerRegistration, offerRegistration +
          '\n  (globalThis.fixtureCaptureTrace ??= []).push({ event: "registered" });')
        .replace(offerDiscard, offerDiscard +
          '\n  (globalThis.fixtureCaptureTrace ??= []).push({ event: "discarded", caller: new Error().stack.split("\\n").slice(2, 5).map(line => line.trim()) });'));
    }
    const manifestPath = join(extension, "manifest.json");
    const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
    assert.equal(manifest.host_permissions, undefined);
    // Scope the fixture's pre-granted Chrome permission to loopback; the popup still owns exact-origin approval.
    if (!nativePermission) manifest.host_permissions = sitePermission.origins;
    if (legacyChrome) manifest.commands._execute_action.suggested_key = { linux: "Ctrl+Shift+Y" };
    if (installedEdge) manifest.commands._execute_action.suggested_key = { windows: "Alt+Shift+Y" };
    await writeFile(manifestPath, JSON.stringify(manifest));
    const chromeExecutable = process.env.OPENPASS_TEST_CHROME_PATH;
    if (braveExecutable) assert.ok(!chromeExecutable && !installedEdge && !legacyChrome, "Select only one browser profile");
    const executablePath = braveExecutable || chromeExecutable;
    if (installedEdge) {
      assert.ok(!executablePath && !legacyChrome, "Use the installed Edge channel on its own");
    }
    const source = executablePath ? { executablePath } : { channel: "chromium" };
    const extensionArgs = installedEdge
      ? ["--enable-unsafe-extension-debugging"]
      : ["--disable-extensions-except=" + extension, "--load-extension=" + extension];
    context = await chromium.launchPersistentContext(join(directory, "profile"), {
      ...(installedEdge ? { channel: "msedge", ignoreDefaultArgs: ["--disable-extensions"] } : source),
      headless: false,
      viewport: { width: 1100, height: 800 },
      ignoreHTTPSErrors: true,
      args: ["--window-size=1280,900", "--ignore-certificate-errors", ...extensionArgs],
    });
    let extensionId;
    if (installedEdge) {
      // Edge loads the unpacked fixture over the private DevTools pipe in this disposable profile.
      const session = await context.browser().newBrowserCDPSession();
      try {
        ({ id: extensionId } = await session.send("Extensions.loadUnpacked", { path: extension }));
      } finally {
        await session.detach();
      }
      assert.ok(extensionId, "Edge must load the requested unpacked development extension");
    }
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
    if (installedEdge) assert.match(product, /^Edg\/\d+\./);
    t.diagnostic(product + ", unpacked extension " + manifest.version);
    const currentSecret = speech ? "nvda-fixture-protected-password" : randomBytes(24).toString("base64url");
    const passphrase = speech ? "nvda-fixture-vault-passphrase" : randomBytes(24).toString("base64url");
    await unlockVault(page, passphrase);
    if (braveExecutable) {
      assert.equal(await page.evaluate(() => navigator.brave?.isBrave()), true, "Use the pinned Brave build");
      t.diagnostic("Verified Brave on the standalone vault origin.");
    }
    const seeded = capture ? {} : await seedLogin(page, loginOrigin, currentSecret);
    await verifyPopup(context, page, loginOrigin, {
      ...seeded, company, capture, keyboard, speech, currentSecret, extensionId, neighboringOrigin, outage, passphrase, recovery,
      log: value => t.diagnostic(value),
    });
    if (outage) {
      outage.assertNoFurtherRequests();
      t.diagnostic("The offline provider received only origin lookups. Unlock and autofill made no wallet request.");
    }
    if (speech) {
      assert.equal(await countSpeechMarker("protected-value"), 0, "NVDA queued a complete protected fixture value");
    }
  } finally {
    await context?.close();
    if (neighbor?.listening) await closeHttpsServer(neighbor);
    if (site?.listening) await closeHttpsServer(site);
    if (vault?.listening) await closeHttpsServer(vault);
    await issuer?.close();
    await rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

test("Chromium native popup, toolbar fallback, and autofill invalidation", { timeout: 120_000 },
  t => runNativePopup(t));
if (!legacyChrome) {
  test("Native popup saves, updates, locks and fills with an enrolled wallet offline", { timeout: 120_000 },
    t => runNativePopup(t, { capture: true, walletOffline: true,
      recovery: installedEdge || braveExecutable ? undefined : { pending: "update" } }));
}
if (!legacyChrome && !installedEdge && !braveExecutable) {
  for (const action of ["save", "fill"]) {
    test("Employee native toolbar isolates companies and blocks stale " + action, { timeout: 120_000 }, async t => {
      const fixture = await employeeFixture(t, true, 8443);
      await runNativePopup(t, { company: { fixture, action } });
    });
  }
  test("Chromium native save and update require confirmation and fill without openWallet", { timeout: 120_000 },
    t => runNativePopup(t, { capture: true, recovery: { pending: "fill" } }));
  test("Chromium refuses a stale update after recovery without openWallet", { timeout: 120_000 },
    t => runNativePopup(t, { capture: true, recovery: { pending: "update", confirm: true } }));
  test("Chromium refuses stale autofill after recovery with an enrolled wallet offline", { timeout: 120_000 },
    t => runNativePopup(t, { capture: true, walletOffline: true, recovery: { pending: "fill", confirm: true } }));
}
if (braveExecutable) {
  test("Brave native save and update each accept one keyboard confirmation", { timeout: 120_000 },
    t => runNativePopup(t, { capture: true, keyboard: true }));
  test("Brave native save and update each accept one pointer confirmation", { timeout: 120_000 },
    t => runNativePopup(t, { capture: true }));
}
if (installedEdge) {
  test("Edge native save and update require confirmation and autofill the updated login", { timeout: 120_000 },
    t => runNativePopup(t, { capture: true }));
  test("Edge native permission grants are explicit, scoped to one origin, and removable", { timeout: 120_000 },
    t => runNativePopup(t, { nativePermission: true }));
  if (nvdaReceipt) {
    test("Edge NVDA announces keyboard approval and autofill", { timeout: 120_000 },
      t => runNativePopup(t, { speech: true }));
    test("Edge NVDA announces save and update confirmation and results", { timeout: 120_000 },
      t => runNativePopup(t, { capture: true, speech: true }));
    test("Edge NVDA announces the browser-owned permission choices", { timeout: 120_000 },
      t => runNativePopup(t, { nativePermission: true, speech: true }));
  }
}
