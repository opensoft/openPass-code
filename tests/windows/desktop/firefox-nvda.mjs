import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { createVaultServer } from "../../../src/human-vault/server.ts";
import { createIdentityFixture } from "../../fixtures/identity.ts";
import { reservePort } from "../../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../../fixtures/oidc-issuer.ts";

const { GECKOWEBDRIVER, OPENPASS_NVDA_RECEIPT: receipt } = process.env;
assert.ok(process.platform === "win32" && process.env.GITHUB_ACTIONS === "true" && GECKOWEBDRIVER && receipt,
  "Run on a disposable Windows Actions runner with GeckoDriver and the marker-only NVDA probe");
const driverPort = await reservePort();
const driver = spawn(join(GECKOWEBDRIVER, "geckodriver.exe"), ["--host", "127.0.0.1", "--port", String(driverPort)], {
  stdio: "ignore", windowsHide: true,
});
let session, vault, issuer;

async function waitFor(label, predicate, timeout = 10_000) {
  const deadline = Date.now() + timeout;
  do {
    const value = await predicate();
    if (value) return value;
    await delay(150);
  } while (Date.now() < deadline);
  assert.fail("Timed out waiting for " + label);
}

async function command(method, path, body) {
  const url = "http://127.0.0.1:" + driverPort + path;
  const response = await fetch(url, {
    method, ...(body ? { headers: { "content-type": "application/json" }, body: JSON.stringify(body) } : {}),
    signal: AbortSignal.timeout(30_000),
  });
  const { value } = await response.json();
  assert.ok(response.ok, [method, path.replace(session ?? "<no session>", "<session>"), value?.error].join(" "));
  return value;
}

function wd(method, path, body) {
  return command(method, "/session/" + session + path, body);
}

function evaluate(script, ...args) {
  return wd("POST", "/execute/sync", { script, args });
}

const visible = selector => evaluate("return !!document.querySelector(arguments[0])?.getClientRects().length;", selector);
const focused = selector => evaluate("return document.activeElement?.matches(arguments[0]);", selector);
const text = (selector, value) => waitFor(selector + " text", () =>
  evaluate("return document.querySelector(arguments[0])?.textContent.trim() === arguments[1];", selector, value));

async function press(value, shift = false) {
  const actions = [{ type: "keyDown", value }, { type: "keyUp", value }];
  if (shift) {
    actions.unshift({ type: "keyDown", value: "\uE008" });
    actions.push({ type: "keyUp", value: "\uE008" });
  }
  await wd("POST", "/actions", { actions: [{ type: "key", id: "keyboard", actions }] });
}

async function tabTo(selector) {
  await waitFor(selector, () => visible(selector));
  const reverse = await evaluate(
    "return !!(document.activeElement.compareDocumentPosition(document.querySelector(arguments[0])) & Node.DOCUMENT_POSITION_PRECEDING);",
    selector);
  const reached = new Set();
  for (let index = 0; index < 45; index++) {
    if (await focused(selector)) return;
    reached.add(await evaluate("return document.activeElement.id || document.activeElement.localName;"));
    await press("\uE004", reverse);
  }
  assert.fail("Firefox keyboard focus could not reach " + selector + " from " + [...reached].join(", "));
}

async function activate(selector) {
  await tabTo(selector);
  await press("\uE007");
}

async function type(selector, value) {
  await tabTo(selector);
  const element = await wd("POST", "/element", { using: "css selector", value: selector });
  const key = element["element-6066-11e4-a52e-4f735466cecf"];
  await wd("POST", "/element/" + key + "/clear", {});
  await wd("POST", "/element/" + key + "/value", { text: value });
}

const observed = [];
const missing = [];
const markers = async () => (await readFile(receipt, "utf8")).split(/\r?\n/);
async function hear(marker, action) {
  const count = async () => (await markers()).filter(line => line === marker).length;
  const before = await count();
  await action();
  for (let attempt = 0; attempt < 28; attempt++) {
    if (await count() > before) {
      observed.push(marker);
      console.log("PASS Firefox NVDA marker: " + marker);
      return;
    }
    await delay(250);
  }
  missing.push(marker);
  console.log("OPEN Firefox NVDA marker: " + marker);
}

async function signIn(origin, verifySpeech = false) {
  const { sessionId, capabilities } = await command("POST", "/session", { capabilities: { alwaysMatch: {
    browserName: "firefox", acceptInsecureCerts: true,
    "moz:firefoxOptions": { prefs: { "accessibility.force_disabled": 0, "signon.rememberSignons": false } },
  } } });
  session = sessionId;
  assert.equal(capabilities.browserName, "firefox");
  console.log("Installed Firefox " + capabilities.browserVersion + " with GeckoDriver " + capabilities["moz:geckodriverVersion"]);
  await wd("POST", "/url", { url: origin });
  assert.ok(await evaluate("return window.isSecureContext && !!crypto.subtle;"));
  if (verifySpeech) await hear("sign-in", () => tabTo("#sign-in-link"));
  await activate("#sign-in-link");
  await waitFor("vault passphrase field", () => visible("#passphrase"));
}

async function closeBrowser() {
  if (!session) return;
  await wd("DELETE", "");
  session = undefined;
}

try {
  await waitFor("GeckoDriver", async () => {
    if (driver.exitCode !== null) assert.fail("GeckoDriver exited before listening");
    try {
      return (await command("GET", "/status")).ready;
    } catch (error) {
      if (error instanceof TypeError) return false;
      throw error;
    }
  });
  const [port, tls, keys] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const origin = "https://127.0.0.1:" + port;
  issuer = await startOidcIssuer(tls, origin + "/auth/callback", keys);
  vault = createVaultServer({
    origin, tls, dbPath: ":memory:", oidc: issuer, jwks: keys.operatorJwks,
    accounts: [{ subject: keys.ids.operatorSubject, tenant: "firefox-nvda" }],
    oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
  });
  vault.listen(port, "127.0.0.1");
  await once(vault, "listening");

  const passphrase = "nvda-fixture-vault-passphrase";
  const password = "nvda-fixture-protected-password";
  await signIn(origin, true);
  await type("#passphrase", passphrase);
  await type("#confirmation", passphrase);
  await activate("#unlock");
  await waitFor("Firefox search focus after unlock", () => focused("#search"));
  await hear("new-item", () => tabTo("#add"));
  await activate("#add");
  await type("#title", "Firefox NVDA fixture");
  await type("#item-field-password", password);
  await hear("saved-login", () => activate('#item-form button[type="submit"]'));
  await text("#item-title", "Firefox NVDA fixture");
  await hear("no-search-results", () => type("#search", "outside test inventory"));
  await text("#empty-results", "No matching items.");
  await hear("search-results", () => type("#search", "firefox nvda"));
  await text("#empty-results", "1 matching item.");
  await hear("locked", () => activate("#lock"));
  await text("#status", "Vault locked.");
  assert.equal(await visible("#items button"), false);
  await type("#passphrase", passphrase);
  await activate("#unlock");
  await waitFor("saved login after unlock", () => visible("#items button"));
  console.log("PASS Firefox standalone sign-in, save, search, lock and unlock");

  await activate("#kit-settings > summary");
  await type("#kit-passphrase", passphrase);
  await activate('#kit-form button[type="submit"]');
  await activate("#kit-view");
  const code = await waitFor("the displayed emergency kit code", () => evaluate(
    "const value = document.querySelector('#kit-code')?.value; return /^OP1-[A-Za-z0-9_-]{43}$/.test(value) && value;"));
  await tabTo("#kit-confirm-saved");
  await press(" ");
  await activate("#kit-activate");
  await text("#kit-status", "An emergency kit is active.");
  await closeBrowser();
  await signIn(origin);

  await activate("#passphrase-help > summary");
  const replacement = randomBytes(24).toString("base64url");
  await type("#recovery-code", code);
  await type("#recovery-next", replacement);
  await type("#recovery-confirmation", replacement);
  await hear("recovered", () => activate('#recovery-form button[type="submit"]'));
  await text("#status", "Vault recovered. Unlock with your new passphrase.");
  await type("#passphrase", passphrase);
  await hear("unlock-error", () => activate("#unlock"));
  await text("#status", "Could not unlock the vault. Check your vault passphrase and try again.");
  await type("#passphrase", replacement);
  await activate("#unlock");
  await activate("#items button");
  await activate("#show");
  await waitFor("the recovered password", () => evaluate(
    "return [...document.querySelectorAll('#protected-fields dd')].some(field => field.textContent === arguments[0]);",
    password));
  console.log("PASS Firefox emergency-kit recovery reopened the exact password and retired the old passphrase");
  assert.ok(observed.includes("sign-in"), "The Firefox NVDA speech probe did not establish a positive control");
  assert.ok(!(await markers()).includes("protected-value"), "NVDA queued a complete synthetic secret");
  assert.deepEqual(missing, [], "Missing expected Firefox NVDA markers");
} finally {
  try {
    await closeBrowser();
  } finally {
    if (driver.exitCode === null) driver.kill();
    if (vault?.listening) await closeHttpsServer(vault);
    await issuer?.close();
  }
}
