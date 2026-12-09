import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { randomBytes, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

const run = promisify(execFile);
const root = process.env.RUNNER_TEMP;
assert.ok(process.platform === "darwin" && process.env.GITHUB_ACTIONS === "true" && root,
  "This test is for a disposable GitHub-hosted macOS runner");
const keychain = "/Library/Keychains/System.keychain";
const certificate = join(root, "openpass-standalone-loopback.crt");
const [driverPort, vaultPort, tls, keys] = await Promise.all([
  reservePort(), reservePort(), createOidcTls(), createIdentityFixture(),
]);
const fingerprint = new X509Certificate(tls.cert).fingerprint.replaceAll(":", "");
const origin = "https://127.0.0.1:" + vaultPort;
const driverUrl = "http://127.0.0.1:" + driverPort;
const elementKey = "element-6066-11e4-a52e-4f735466cecf";
let session, issuer, vault, driver, trusted = false;

async function waitFor(label, observe, timeout = 10_000) {
  const deadline = Date.now() + timeout;
  do {
    const value = await observe();
    if (value) return value;
    await delay(100);
  } while (Date.now() < deadline);
  assert.fail("Timed out waiting for " + label);
}

async function command(method, path, body) {
  const response = await fetch(driverUrl + path, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(45_000),
  });
  const { value } = await response.json();
  if (!response.ok) {
    const action = session ? path.replace(session, "<session>") : path;
    const launchDetail = path === "/session" ? String(value.message ?? "").split("\n")[0] : "";
    throw new Error([method, action, value.error, launchDetail].filter(Boolean).join(" "));
  }
  return value;
}

function wd(method, action, body) {
  return command(method, "/session/" + session + action, body);
}

function evaluate(script, ...args) {
  return wd("POST", "/execute/sync", { script, args });
}

function visible(selector) {
  return evaluate("return !!document.querySelector(arguments[0])?.getClientRects().length;", selector);
}

function uiText(selector, text) {
  return waitFor(selector + " text", () => evaluate(
    "return document.querySelector(arguments[0])?.textContent.trim() === arguments[1];", selector, text,
  ));
}

async function element(selector) {
  await waitFor(selector, () => visible(selector));
  return (await wd("POST", "/element", { using: "css selector", value: selector }))[elementKey];
}

async function click(selector) {
  await wd("POST", "/element/" + await element(selector) + "/click", {});
}

async function type(selector, text) {
  const path = "/element/" + await element(selector);
  await wd("POST", path + "/clear", {});
  await wd("POST", path + "/value", { text });
}

async function launchSafari() {
  const result = await command("POST", "/session", { capabilities: { alwaysMatch: { browserName: "safari" } } });
  session = result.sessionId;
  assert.equal(result.capabilities.browserName, "safari");
  console.log("Safari " + result.capabilities.browserVersion);
}

async function closeSafari() {
  if (!session) return;
  await wd("DELETE", "");
  session = undefined;
}

async function signIn() {
  await wd("POST", "/url", { url: origin });
  assert.equal(await evaluate("return window.isSecureContext && !!crypto.subtle;"), true);
  await click("#sign-in-link");
  await waitFor("locked vault", () => visible("#passphrase"));
}

async function unlock(passphrase, create = false) {
  await type("#passphrase", passphrase);
  if (create) await type("#confirmation", passphrase);
  await click("#unlock");
  await waitFor("unlocked item list", () => visible("#search"));
}

try {
  await writeFile(certificate, tls.cert, { mode: 0o600 });
  await run("/usr/bin/sudo", ["-n", "/usr/bin/security", "add-trusted-cert", "-d", "-r", "trustRoot",
    "-p", "ssl", "-k", keychain, certificate]);
  trusted = true;
  issuer = await startOidcIssuer(tls, origin + "/auth/callback", keys);
  vault = createVaultServer({
    origin, tls, dbPath: ":memory:", oidc: issuer, jwks: keys.operatorJwks,
    accounts: [{ subject: keys.ids.operatorSubject, tenant: "macos-safari" }],
    oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
  });
  vault.listen(vaultPort, "127.0.0.1");
  await once(vault, "listening");
  driver = spawn("/usr/bin/safaridriver", ["-p", String(driverPort)], { stdio: "ignore" });
  await waitFor("Safari WebDriver", async () => {
    if (driver.exitCode !== null) assert.fail("Safari WebDriver exited before listening");
    try {
      // The driver can accept a session only after its status endpoint is available.
      return (await command("GET", "/status")).ready;
    } catch (error) {
      if (error instanceof TypeError) return false;
      throw error;
    }
  });

  await launchSafari();
  await signIn();
  const passphrase = randomBytes(24).toString("base64url");
  const password = randomBytes(24).toString("base64url");
  const title = "Standalone Safari fixture";
  await unlock(passphrase, true);
  await click("#add");
  await type("#title", title);
  await type("#item-field-username", "safari-fixture@example.test");
  await type("#item-field-website", "https://login.example.test");
  await type("#item-field-password", password);
  await click("#item-form button[type=submit]");
  await uiText("#item-title", title);
  await type("#search", "unmatched login");
  await uiText("#empty-results", "No matching items.");
  await type("#search", "safari fixture");
  await uiText("#empty-results", "1 matching item.");
  console.log("PASS signed in, created the standalone vault, and saved and searched a login");

  await click("#lock");
  await uiText("#status", "Vault locked.");
  assert.equal(await visible("#items button"), false);
  await unlock(passphrase);
  await waitFor("saved login after unlock", () => visible("#items button"));
  console.log("PASS lock hid the login and unlock restored access");

  await click("#kit-settings > summary");
  await type("#kit-passphrase", passphrase);
  await click("#kit-form button[type=submit]");
  await click("#kit-view");
  const recoveryCode = await waitFor("visible emergency kit code", () => evaluate(
    "const code = document.querySelector('#kit-code')?.value; return /^OP1-[A-Za-z0-9_-]{43}$/.test(code) ? code : false;",
  ));
  await click("#kit-confirm-saved");
  await click("#kit-activate");
  await uiText("#kit-status", "An emergency kit is active.");
  await closeSafari();

  await launchSafari();
  await signIn();
  await click("#passphrase-help > summary");
  const replacement = randomBytes(24).toString("base64url");
  await type("#recovery-code", recoveryCode);
  await type("#recovery-next", replacement);
  await type("#recovery-confirmation", replacement);
  await click("#recovery-form button[type=submit]");
  await uiText("#status", "Vault recovered. Unlock with your new passphrase.");
  await type("#passphrase", passphrase);
  await click("#unlock");
  await uiText("#status", "Could not unlock the vault. Check your vault passphrase and try again.");
  await unlock(replacement);
  await click("#items button");
  await uiText("#item-title", title);
  await click("#show");
  await waitFor("exact recovered password", () => evaluate(
    "return [...document.querySelectorAll('#protected-fields dd')].some(field => field.textContent === arguments[0]);",
    password,
  ));
  console.log("PASS emergency kit recovered the exact password in a fresh Safari session and retired the old passphrase");

  await click("#sign-out");
  await waitFor("sign-in after sign-out", () => visible("#sign-in-link"));
  await wd("POST", "/refresh", {});
  await waitFor("sign-in after refresh", () => visible("#sign-in-link"));
  assert.equal(await visible("#items button"), false);
  console.log("PASS sign-out persisted after refresh");
} finally {
  try {
    await closeSafari();
  } finally {
    if (driver && driver.exitCode === null && !driver.killed) driver.kill();
    if (vault?.listening) await closeHttpsServer(vault);
    await issuer?.close();
    if (trusted) {
      await run("/usr/bin/sudo", ["-n", "/usr/bin/security", "remove-trusted-cert", "-d", certificate]);
      await run("/usr/bin/sudo", ["-n", "/usr/bin/security", "delete-certificate", "-Z", fingerprint, keychain]);
    }
  }
}
