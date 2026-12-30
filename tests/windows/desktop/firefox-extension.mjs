
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createServer } from "node:https";
import { once } from "node:events";
import { mkdtemp, rename, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { buildFirefoxExtension } from "../../../scripts/build-firefox-extension.mjs";
import { createVaultServer } from "../../../src/human-vault/server.ts";
import { createIdentityFixture } from "../../fixtures/identity.ts";
import { unreachableWallet } from "../../fixtures/unreachable-wallet.mjs";
import { reservePort } from "../../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../../fixtures/oidc-issuer.ts";

assert.equal(process.platform, "win32", "Run this GeckoDriver fixture on Windows");
const origin = "https://127.0.0.1:8443";
const addon = "openpass-vault@opensoft.one";
const run = promisify(execFile);
const driverPort = await reservePort();
const driverOrigin = "http://127.0.0.1:" + driverPort;
const tempRoot = resolve(tmpdir());
const temp = await mkdtemp(join(tempRoot, "openpass-firefox-extension-"));
assert.equal(dirname(temp), tempRoot);
let driver, issuer, vault, site, neighboringSite, session;

async function command(method, path, body) {
  // GeckoDriver can spend more than one ordinary command deadline starting a
  // fresh browser on a shared Windows runner. Keep later commands bounded.
  const timeout = method === "POST" && path === "/session" ? 45_000 : 18_000;
  const response = await fetch(driverOrigin + path, {
    method, signal: AbortSignal.timeout(timeout),
    ...(body === undefined ? {} : { headers: { "content-type": "application/json" }, body: JSON.stringify(body) }),
  });
  const { value } = await response.json();
  if (!response.ok) {
    const endpoint = session ? path.replace(session, "<session>") : path;
    throw new Error(method + " " + endpoint + " " + value.error + " " + String(value.message ?? "").split("\n")[0]);
  }
  return value;
}

const wd = (method, path, body) => command(method, "/session/" + session + path, body);
const context = value => wd("POST", "/moz/context", { context: value });
const execute = (script, ...args) => wd("POST", "/execute/sync", { script, args });
const navigate = url => wd("POST", "/url", { url });

async function waitFor(label, observe, timeout = 12_000) {
  const until = Date.now() + timeout;
  do {
    const value = await observe();
    if (value) return value;
    await delay(100);
  } while (Date.now() < until);
  assert.fail("Timed out waiting for " + label);
}

async function element(selector) {
  await waitFor(selector, () => execute(
    "const node = document.querySelector(arguments[0]); return !!node && !node.hidden && !!node.getClientRects().length;", selector,
  ));
  const value = await wd("POST", "/element", { using: "css selector", value: selector });
  return value["element-6066-11e4-a52e-4f735466cecf"];
}

async function click(selector) {
  await wd("POST", "/element/" + await element(selector) + "/click", {});
}

async function type(selector, text) {
  const path = "/element/" + await element(selector);
  await wd("POST", path + "/clear", {});
  await wd("POST", path + "/value", { text });
}

async function packageAddon() {
  const unpacked = join(temp, "extension");
  const zip = join(temp, "extension.zip");
  const xpi = join(temp, "extension.xpi");
  await buildFirefoxExtension(unpacked);
  await run("pwsh", ["-NoProfile", "-NonInteractive", "-Command",
    "Compress-Archive -Path (Join-Path $env:OPENPASS_ADDON_SOURCE '*') -DestinationPath $env:OPENPASS_ADDON_ZIP"],
  { timeout: 12_000, windowsHide: true, env: { ...process.env, OPENPASS_ADDON_SOURCE: unpacked, OPENPASS_ADDON_ZIP: zip } });
  await rename(zip, xpi);
  return xpi;
}

let widget;
const popupBrowser = "const popup = [...document.querySelectorAll('browser')].find(browser => " +
  "browser.currentURI?.spec?.startsWith('moz-extension://') && browser.currentURI.spec.endsWith('/popup.html'));";

async function popupEvaluate(script, ...args) {
  const result = await wd("POST", "/execute/async", { args: [script, args], script: popupBrowser + `
    const [code, inputs, done] = arguments;
    const global = popup?.browsingContext?.currentWindowGlobal;
    if (!global) { done(null); return; }
    global.getActor("MarionetteCommands").executeScript(code, inputs, { sandboxName: null, timeout: 5000 })
      .then(done, error => done({ testError: error.message }));
  ` });
  if (result?.testError) throw new Error(result.testError);
  return result;
}

async function popupText(selector, text) {
  await waitFor("popup " + selector, async () => {
    return (await popupEvaluate("return document.querySelector(arguments[0])?.textContent?.trim();", selector)) === text;
  });
}

async function popupClick(selector, { unless } = {}) {
  const state = await waitFor("popup " + selector, () => popupEvaluate(
    "const visible = target => !!document.querySelector(target)?.getClientRects().length;" +
    "if (arguments[1] && visible(arguments[1])) return 'already-open';" +
    "const node = document.querySelector(arguments[0]); return !!node && !node.disabled && visible(arguments[0]);",
    selector, unless ?? null,
  ));
  if (state === "already-open") return;
  const result = await wd("POST", "/execute/async", { args: [selector], script: popupBrowser + `
    const [selector, done] = arguments;
    const actor = popup.browsingContext.currentWindowGlobal.getActor("MarionetteCommands");
    actor.executeScript("return document.querySelector(arguments[0]);", [selector], { sandboxName: null, timeout: 5000 })
      .then(element => actor.clickElement(element, new Map([["moz:webdriverClick", true], ["moz:accessibilityChecks", false]])))
      .then(() => done(true), error => done({ testError: error.message }));
  ` });
  assert.ok(result === true, result?.testError ?? "The native popup click failed");
}

async function popupKey(key) {
  const result = await wd("POST", "/execute/async", { args: [key], script: popupBrowser + `
    const [key, done] = arguments;
    const actor = popup.browsingContext.currentWindowGlobal.getActor("MarionetteCommands");
    actor.executeScript("return document.activeElement;", [], { sandboxName: null, timeout: 5000 })
      .then(element => actor.sendKeysToElement(element, key, new Map([
        ["moz:webdriverClick", true], ["moz:accessibilityChecks", false],
      ])))
      .then(() => done(true), error => done({ testError: error.message }));
  ` });
  assert.ok(result === true, result?.testError ?? "Firefox did not send the popup key");
}

async function popupSemantics(selector, role, label) {
  const getSemantics = () => wd("POST", "/execute/async", { args: [selector, label !== undefined], script: popupBrowser + `
    const [selector, readLabel, done] = arguments;
    const actor = popup.browsingContext.currentWindowGlobal.getActor("MarionetteCommands");
    actor.executeScript("return document.querySelector(arguments[0]);", [selector], { sandboxName: null, timeout: 5000 })
      .then(async element => ({
        role: await actor.getComputedRole(element),
        ...(readLabel && { label: await actor.getComputedLabel(element) }),
      }))
      .then(done, error => done({ testError: error.message }));
  ` });
  let actual;
  for (let attempt = 0; attempt < 32; attempt++) {
    actual = await getSemantics();
    if (actual.role === role && (label === undefined || actual.label === label)) break;
    await delay(100);
  }
  assert.deepEqual(actual, { role, ...(label !== undefined && { label }) });
}

async function popupKeyboardFocus(selector) {
  for (let count = 0; count < 30; count++) {
    const focused = await popupEvaluate(
      "return document.activeElement?.matches(arguments[0]) && document.activeElement.matches(':focus-visible');",
      selector,
    );
    if (focused) return;
    await popupKey(String.fromCodePoint(0xe004));
  }
  const active = await popupEvaluate("return document.activeElement?.id || document.activeElement?.tagName;");
  assert.fail("Tab did not give " + selector + " visible keyboard focus inside the Firefox popup; active=" + active);
}

async function popupKeyboardActivate(selector) {
  await popupKeyboardFocus(selector);
  await popupEvaluate(
    "window.openpassTrustedEnter = false;" +
    "window.addEventListener('keydown', event => {" +
      "window.openpassTrustedEnter = event.key === 'Enter' && event.isTrusted;" +
    "}, {capture:true, once:true});",
  );
  await popupKey(String.fromCodePoint(0xe007));
  assert.equal(await popupEvaluate("return window.openpassTrustedEnter;"), true,
    "The focused control must receive a trusted Enter event");
}

async function openToolbarPopup() {
  await context("chrome");
  await click("#" + widget + " .unified-extensions-item-action-button");
  await waitFor("native Firefox toolbar popup", () => execute(popupBrowser + "return !!popup;"));
  await popupText("#state-label", "Vault unlocked");
}

async function closeToolbarPopup() {
  await execute(popupBrowser + "popup?.closest('panel')?.hidePopup();");
  await waitFor("closed Firefox toolbar popup", () => execute(popupBrowser + "return !popup || !popup.getClientRects().length;"));
  await context("content");
}

async function waitForPickerAction() {
  return waitFor("the extension to inspect the new document", () => popupEvaluate(
    "return ['#picker', '#choose'].find(selector => document.querySelector(selector)?.getClientRects().length);",
  ));
}

async function waitForApprovedForm() {
  await openToolbarPopup();
  await waitForPickerAction();
  await closeToolbarPopup();
}

try {
  const xpi = await packageAddon();
  const [tls, keys] = await Promise.all([createOidcTls(), createIdentityFixture()]);
  issuer = await startOidcIssuer(tls, origin + "/auth/callback", keys);
  let siteSubmissions = 0;
  const renderLogin = (request, response) => {
    if (request.method === "POST") siteSubmissions++;
    response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    response.end(`<!doctype html><title>openPass Firefox fixture</title>
      <form action="/login" method="post">
        <label>Username <input id="username" name="username" autocomplete="username"></label>
        <label>Password <input id="password" name="password" autocomplete="current-password" type="password"></label>
        <button>Sign in to test site</button>
      </form>`);
  };
  site = createServer(tls, renderLogin);
  neighboringSite = createServer(tls, renderLogin);
  site.listen(0, "localhost");
  neighboringSite.listen(0, "localhost");
  await Promise.all([once(site, "listening"), once(neighboringSite, "listening")]);
  const siteUrl = "https://localhost:" + site.address().port + "/login";
  const neighboringUrl = "https://localhost:" + neighboringSite.address().port + "/login";

  const outage = process.env.OPENPASS_TEST_FIREFOX_WALLET_OFFLINE === "1"
    ? unreachableWallet(new URL(siteUrl).origin) : undefined;
  vault = createVaultServer({
    origin, dbPath: ":memory:", tls, oidc: issuer, jwks: keys.operatorJwks,
    accounts: [{ subject: keys.ids.operatorSubject, tenant: "firefox-extension-fixture" }],
    walletLookup: outage?.adapter,
    oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
  });
  vault.listen(8443, "127.0.0.1");
  await once(vault, "listening");

  const driverPath = process.env.OPENPASS_TEST_GECKODRIVER ??
    (process.env.GECKOWEBDRIVER ? join(process.env.GECKOWEBDRIVER, "geckodriver.exe") : "geckodriver");
  driver = spawn(driverPath,
    ["--port", String(driverPort), "--allow-system-access"], { stdio: "ignore", windowsHide: true });
  await waitFor("GeckoDriver", async () => {
    if (driver.exitCode !== null) assert.fail("GeckoDriver exited before listening");
    try { return (await command("GET", "/status")).ready; }
    catch (error) { if (error instanceof TypeError) return false; throw error; }
  });
  const launched = await command("POST", "/session", { capabilities: { alwaysMatch: {
    browserName: "firefox", acceptInsecureCerts: true,
    "moz:firefoxOptions": { args: ["-headless"], prefs: { "signon.rememberSignons": false } },
  } } });
  session = launched.sessionId;
  console.log("Firefox " + launched.capabilities.browserVersion);
  assert.equal(await wd("POST", "/moz/addon/install", { path: xpi, temporary: true }), addon);
  await context("chrome");
  widget = addon.replace(/[^a-z0-9_-]/g, "_") + "-browser-action";
  await waitFor("Firefox toolbar action registered", () => execute(
    "const {CustomizableUI} = ChromeUtils.importESModule('moz-src:///browser/components/customizableui/CustomizableUI.sys.mjs');" +
    "const widget = arguments[0]; if (!CustomizableUI.getWidget(widget)) return false;" +
    "CustomizableUI.addWidgetToArea(widget, CustomizableUI.AREA_NAVBAR); return !!document.getElementById(widget);", widget,
  ));
  await context("content");
  await navigate(origin);
  await click("#sign-in-link");
  const passphrase = randomBytes(24).toString("base64url");
  await click("#create-personal");
  await type("#passphrase", passphrase);
  await type("#confirmation", passphrase);
  await click("#unlock");
  await element("#search");
  const vaultTab = await wd("GET", "/window");
  const { handle: siteTab } = await wd("POST", "/window/new", { type: "tab" });
  await wd("POST", "/window", { handle: siteTab });
  await navigate(siteUrl);
  await openToolbarPopup();
  assert.equal(await popupEvaluate("return document.querySelector('#manual')?.hidden;"), true);
  await popupText("#approval-state", "Off");
  await popupText("#feedback", "");
  await popupSemantics("#feedback", "status");
  await popupSemantics("#approval", "switch", "Save prompts for this site");
  await popupKeyboardActivate("#approval");
  await waitFor("Firefox host permission prompt", () => execute(
    "const panel = document.querySelector('#notification-popup'); if (panel?.state !== 'open') return false;" +
    "const button = panel.querySelector('.popup-notification-primary-button')?.shadowRoot?.querySelector('button');" +
    "if (!button) return false; button.click(); return true;",
  ));
  await context("content");
  await openToolbarPopup();
  await popupText("#approval-state", "On");
  await closeToolbarPopup();
  console.log("PASS Firefox native popup connected to the standalone vault and enabled prompts for the exact site");

  await navigate(siteUrl + "?form=first");
  await waitForApprovedForm();
  const username = "firefox-fixture@example.test";
  const oldPassword = randomBytes(24).toString("base64url");
  const newPassword = randomBytes(24).toString("base64url");
  await type("#username", username);
  await type("#password", oldPassword);
  await openToolbarPopup();
  await popupText("#save", "Save login");
  await popupSemantics("#save", "button", "Save login");
  await popupKeyboardActivate("#save");
  await popupText("#feedback", "Login saved.");
  console.log("PASS Firefox native popup saved the first login");
  await closeToolbarPopup();

  await navigate(siteUrl + "?form=update");
  await waitForApprovedForm();
  await type("#username", username);
  await type("#password", newPassword);
  await openToolbarPopup();
  await popupText("#save", "Update login");
  await popupSemantics("#save", "button", "Update login");
  await popupKeyboardActivate("#save");
  await popupText("#feedback", "Login updated.");
  await closeToolbarPopup();
  console.log("PASS Firefox native popup explicitly saved and updated the synthetic login");

  if (outage) {
    await wd("POST", "/window", { handle: vaultTab });
    await click("#items button");
    await waitFor("offline wallet indicator", () => execute(
      "return document.querySelector('#wallet-passkey-indicator')?.textContent.trim() === 'OpenWallet unavailable';",
    ));
    outage.assertLookup();
    await wd("POST", "/window", { handle: siteTab });
    await navigate(siteUrl + "?form=lock");
    await waitForApprovedForm();
    await openToolbarPopup();
    await popupClick("#choose", { unless: "#picker" });
    await popupSemantics("#fill", "button", "Autofill");
    await popupKeyboardActivate("#lock");
    await popupText("#state-label", "Vault locked");
    assert.equal(await popupEvaluate("return ['#picker','#fill','#choose'].some(selector => " +
      "document.querySelector(selector)?.getClientRects().length);"), false);
    await closeToolbarPopup();
    await wd("POST", "/window", { handle: vaultTab });
    await type("#passphrase", passphrase);
    await click("#unlock");
    await element("#search");
    await wd("POST", "/window", { handle: siteTab });
    assert.ok(await execute("return !document.querySelector('#username').value && !document.querySelector('#password').value;"),
      "Unlock must leave both fields empty");
    console.log("PASS Firefox toolbar lock cleared the picker and standalone unlock left the form blank");
  }

  await navigate(siteUrl + "?form=changed");
  await waitForApprovedForm();
  await openToolbarPopup();
  await popupClick("#choose", { unless: "#picker" });
  await context("content");
  await execute("document.forms[0].action = '/different';");
  await context("chrome");
  await popupKeyboardActivate("#fill");
  await popupText("#feedback", "The form or vault changed. Return to the populated login page and start again.");
  await closeToolbarPopup();
  assert.ok(await execute("return !document.querySelector('#username').value && !document.querySelector('#password').value;"),
    "Changing a selected form must leave its fields empty");
  console.log("PASS Firefox rejected a reviewed fill after the form action changed");

  await navigate(siteUrl + "?form=clean");
  await waitForApprovedForm();
  await openToolbarPopup();
  if (await waitForPickerAction() === "#choose") {
    await popupKeyboardActivate("#choose");
  }
  await popupKeyboardFocus("#search-logins");
  await popupSemantics("#search-logins", "searchbox", "Search saved logins");
  await popupSemantics("#fill", "button", "Autofill");
  await popupKeyboardActivate("#fill");
  await popupText("#feedback", "Login filled.");
  await popupSemantics("#feedback", "status");
  await closeToolbarPopup();
  assert.ok(await execute("return document.querySelector('#username').value === arguments[0] && " +
    "document.querySelector('#password').value === arguments[1];", username, newPassword),
  "The native popup must fill the exact updated synthetic credential");
  console.log("PASS Firefox native popup autofilled the updated password into the approved form");

  await navigate(neighboringUrl);
  await openToolbarPopup();
  await popupText("#origin", new URL(neighboringUrl).origin);
  await popupText("#approval-state", "Off");
  assert.equal(await popupEvaluate("return ['#choose', '#picker', '#fill']" +
    ".some(selector => document.querySelector(selector)?.getClientRects().length);"), false);
  await closeToolbarPopup();
  assert.ok(await execute("return !document.querySelector('#username').value && !document.querySelector('#password').value;"),
    "The same hostname on an unapproved port must remain empty");

  await navigate(siteUrl + "?form=permission-withdrawal");
  await openToolbarPopup();
  await popupText("#approval-state", "On");
  await popupKeyboardActivate("#approval");
  await popupText("#approval-state", "Off");
  assert.equal(await popupEvaluate("return ['#choose', '#picker', '#fill']" +
    ".some(selector => document.querySelector(selector)?.getClientRects().length);"), false);
  await closeToolbarPopup();
  assert.ok(await execute("return !document.querySelector('#username').value && !document.querySelector('#password').value;"),
    "Removing approval must leave the form empty");
  console.log("PASS Firefox refused the neighboring origin and removed the fill option after approval withdrawal");

  if (outage) {
    outage.assertNoFurtherRequests();
    console.log("PASS Firefox observed only origin lookups and used no wallet request for unlock or fill");
  }
  assert.equal(siteSubmissions, 0, "Keyboard fill must leave submission to the user");
  await wd("POST", "/window", { handle: vaultTab });
  const revisions = await wd("POST", "/execute/async", { args: [], script:
    "const done = arguments[0];" +
    "fetch('/v1/vault').then(response => response.json())" +
    ".then(vault => fetch('/v1/vault/' + vault.id + '/items'))" +
    ".then(response => response.json()).then(items => done(items.map(item => item.version)))" +
    ".catch(() => done(null));",
  });
  assert.deepEqual(revisions, [2], "One save and one update must leave exactly one revision-2 login");
  console.log("PASS Firefox keyboard confirmation produced one revision-2 login and no form submission");

} finally {
  if (session) await wd("DELETE", "").catch(() => {});
  if (driver && driver.exitCode === null && driver.signalCode === null) {
    const exited = once(driver, "exit");
    driver.kill();
    await exited;
  }
  if (site?.listening) await closeHttpsServer(site);
  if (neighboringSite?.listening) await closeHttpsServer(neighboringSite);
  if (vault?.listening) await closeHttpsServer(vault);
  await issuer?.close();
  await rm(temp, { recursive: true, force: true, maxRetries: 6, retryDelay: 200 });
}
