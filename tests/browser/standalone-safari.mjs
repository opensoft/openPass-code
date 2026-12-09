import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { connect, createServer } from "node:net";
import { setTimeout as delay } from "node:timers/promises";
import { delimiter, join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

const root = process.env.RUNNER_TEMP;
assert.ok(process.platform === "darwin" && process.env.GITHUB_ACTIONS === "true" && root,
  "This test is for a disposable GitHub-hosted macOS runner");
const [driverPort, vaultPort, tls, keys] = await Promise.all([
  reservePort(), reservePort(), createOidcTls(), createIdentityFixture(),
]);
const origin = "https://127.0.0.1:" + vaultPort;
const driverUrl = "http://127.0.0.1:" + driverPort;
const elementKey = "element-6066-11e4-a52e-4f735466cecf";
let session, issuer, vault, driver, vaultLink;

const runSystem = promisify(execFile);
const voiceOverEnabled = process.env.OPENPASS_TEST_SAFARI_VOICEOVER === "1";
let startedVoiceOver = false;

async function startVoiceOver() {
  try {
    await runSystem("/usr/bin/pgrep", ["-x", "VoiceOver"], { timeout: 2000 });
  } catch (error) {
    if (error.code !== 1) throw error;
    startedVoiceOver = true;
    await runSystem("/usr/bin/defaults",
      ["write", "com.apple.VoiceOverTraining", "doNotShowSplashScreen", "-bool", "true"], { timeout: 4000 });
    await runSystem("/System/Library/CoreServices/VoiceOver.app/Contents/MacOS/VoiceOverStarter",
      [], { timeout: 5000 });
  }
  await waitFor("VoiceOver AppleScript read access", async () => {
    try {
      await runSystem("/usr/bin/osascript", ["-e", 'tell application "VoiceOver" to activate'], { timeout: 5000 });
    } catch (error) {
      if (error.killed) return false;
      throw new Error("VoiceOver could not be activated through AppleScript.");
    }
    return (await lastVoiceOverPhrase()) !== undefined;
  }, 20_000);
  console.log("PASS VoiceOver is running and can report its last phrase");
}

async function lastVoiceOverPhrase() {
  const command = 'tell application "VoiceOver" to return content of last phrase';
  try {
    const { stdout } = await runSystem("/usr/bin/osascript", ["-e", command], { timeout: 7000, maxBuffer: 8192 });
    return stdout.toLowerCase().replace(/\s+/g, " ").trim();
  } catch (error) {
    const code = String(error.stderr ?? "").match(/\((-\d+)\)\s*$/)?.[1];
    if (code === "-1743" || code === "-1708") {
      throw new Error("VoiceOver AppleScript permission is unavailable on this hosted runner (" + code + ").");
    }
    if (error.killed) return undefined;
    throw new Error("VoiceOver could not return a phrase through AppleScript.");
  }
}

async function hearStatus(marker) {
  if (!voiceOverEnabled) return;
  let phraseRead = false;
  try {
    await waitFor("VoiceOver to announce " + marker, async () => {
      const phrase = await lastVoiceOverPhrase();
      if (phrase === undefined) return false;
      phraseRead = true;
      return phrase.includes(marker);
    }, 24_000);
  } catch (error) {
    if (phraseRead || !error.message.startsWith("Timed out")) throw error;
    throw new Error("All VoiceOver phrase reads timed out with Safari open while checking " + marker + ".");
  }
  console.log("PASS VoiceOver announced " + marker);
}

function startVaultLink(upstreamPort) {
  let connected = true;
  let blocked = 0;
  const sockets = new Set();
  const server = createServer(browser => {
    if (!connected) {
      blocked++;
      browser.destroy();
      return;
    }
    const vault = connect(upstreamPort, "127.0.0.1");
    for (const [socket, peer] of [[browser, vault], [vault, browser]]) {
      sockets.add(socket);
      socket.on("error", () => peer.destroy());
      socket.on("close", () => {
        sockets.delete(socket);
        peer.destroy();
      });
    }
    browser.pipe(vault);
    vault.pipe(browser);
  });
  function setConnected(value) {
    connected = value;
    if (!value) for (const socket of sockets) socket.destroy();
  }
  return {
    server, setConnected,
    blockedCount: () => blocked,
    async close() {
      setConnected(false);
      if (server.listening) await new Promise(resolve => server.close(resolve));
    },
  };
}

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
  const result = await command("POST", "/session", { capabilities: { alwaysMatch: {
    browserName: "safari", acceptInsecureCerts: true,
  } } });
  session = result.sessionId;
  assert.equal(result.capabilities.browserName.toLowerCase(), "safari");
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

async function offlineUnlock(passphrase) {
  await type("#passphrase", passphrase);
  await click("#unlock");
  await waitFor("unlocked offline vault", () => visible("#unlocked"));
}

function browserCanReachVault() {
  return wd("POST", "/execute/async", { args: [], script: [
    "const done = arguments[arguments.length - 1];",
    "fetch('/v1/session', { cache: 'no-store' }).then(response => done(response.ok), () => done(false));",
  ].join("\n") });
}

async function qualifyOffline(passphrase, originalTitle, password) {
  await click('a[href="/offline/"]');
  await uiText("#unlock", "Enable offline access");
  await offlineUnlock(passphrase);
  await waitFor("installed offline service worker", () => evaluate("return !!navigator.serviceWorker.controller;"));
  assert.equal(await browserCanReachVault(), true);

  const newTitle = originalTitle + " after offline sync";
  const nextPassword = randomBytes(24).toString("base64url");
  const blockedBefore = vaultLink.blockedCount();
  vaultLink.setConnected(false);
  try {
    assert.equal(await browserCanReachVault(), false);
    assert.ok(vaultLink.blockedCount() > blockedBefore, "Safari must hit the disconnected loopback link");
    await wd("POST", "/refresh", {});
    await offlineUnlock(passphrase);
    await click("#items button");
    await click("#show-protected");
    await waitFor("saved password while the vault is unreachable", () => evaluate(
      "return document.querySelector('#password')?.value === arguments[0];", password,
    ));
    await type("#title", newTitle);
    await type("#password", nextPassword);
    await click("#save-local");
    await uiText("#drafts button", newTitle + " · Pending sync");
    const sealed = await wd("POST", "/execute/async", { args: [newTitle, nextPassword], script: [
      "const done = arguments[arguments.length - 1], markers = [...arguments].slice(0, -1);",
      "import('/assets/offline-cache.mjs').then(async ({readOffline}) => {",
      "  const state = await readOffline(), serialized = JSON.stringify(state);",
      "  done(state?.drafts.length === 1 && markers.every(marker => !serialized.includes(marker)));",
      "}).catch(() => done(false));",
    ].join("\n") });
    assert.ok(sealed, "Safari must hold the pending edit without plaintext title or password");
    await click("#lock");
    assert.equal(await visible("#password"), false);
    await offlineUnlock(passphrase);
    await uiText("#drafts button", newTitle + " · Pending sync");
    await click("#sync");
    await uiText("#status", "Connect to the vault service to sync. Local edits are still stored.");
    await uiText("#drafts button", newTitle + " · Pending sync");
    console.log("PASS service worker reload, encrypted offline draft, lock and unlock, and retention on sync refusal");
  } finally {
    vaultLink.setConnected(true);
  }

  assert.equal(await browserCanReachVault(), true);
  await click("#sync");
  await uiText("#status", "Synced with the online vault.");
  assert.equal(await visible("#drafts button"), false);
  await click('a[href="/"]');
  await unlock(passphrase);
  await verifyOnlinePassword(newTitle, nextPassword);
  console.log("PASS reconnect synced the queued edit and restored the updated password online");
  return { title: newTitle, password: nextPassword };
}

async function selectOnlineLogin(title) {
  const selector = await waitFor("online login " + title, () => evaluate(
    "return [...document.querySelectorAll('#items button')].findIndex(button => button.textContent.trim() === arguments[0]) + 1;",
    title,
  ));
  await click("#items li:nth-child(" + selector + ") button");
  await uiText("#item-title", title);
}

async function verifyOnlinePassword(title, password) {
  await selectOnlineLogin(title);
  await verifySelectedPassword(password);
}

async function verifySelectedPassword(password) {
  if (!(await visible("#protected-fields"))) await click("#show");
  await waitFor("exact online password", () => evaluate(
    "return [...document.querySelectorAll('#protected-fields dd')].some(field => field.textContent === arguments[0]);",
    password,
  ));
}

const walletSite = "https://login.example.test";
let walletProvider, walletLines;
let walletEnrolled = false;
const walletCalls = [];

function startWalletFixture() {
  const { OPENWALLET_FIXTURE_ROOT: providerRoot, OPENWALLET_FIXTURE_PYTHON: python } = process.env;
  assert.ok(providerRoot && python, "The Safari wallet check requires the pinned development provider");
  walletProvider = spawn(python, ["-B", fileURLToPath(new URL("../fixtures/openwallet-passkey-handoff.py", import.meta.url))], {
    cwd: providerRoot,
    env: { ...process.env, PYTHONOPTIMIZE: "", PYTHONPATH: [providerRoot, join(providerRoot, "tests", "passkeys")].join(delimiter) },
    stdio: ["pipe", "pipe", "inherit"],
  });
  walletLines = createInterface({ input: walletProvider.stdout })[Symbol.asyncIterator]();
}

async function walletRequest(request) {
  walletProvider.stdin.write(JSON.stringify(request) + "\n");
  const next = await walletLines.next();
  assert.ok(!next.done, "The openWallet fixture ended before replying");
  return JSON.parse(next.value);
}

function walletLookup() {
  return {
    capabilities: ["passkey-lookup.v1"],
    enrolled: actor => walletEnrolled && actor.issuer === issuer.issuer &&
      actor.tenant === "macos-safari" && actor.subject === keys.ids.operatorSubject,
    async request(actor, query) {
      assert.equal(actor.subject, keys.ids.operatorSubject);
      assert.equal(query.origin, walletSite);
      walletCalls.push(query.operation);
      return walletRequest(query);
    },
    async use({ actor, operation, reference }) {
      assert.equal(actor.subject, keys.ids.operatorSubject);
      assert.equal(operation, "use");
      assert.equal(reference.origin, walletSite);
      walletCalls.push(operation);
      const result = await walletRequest({ fixture: operation, origin: reference.origin, reference: reference.credentialRef });
      assert.deepEqual(Object.keys(result), ["status"]);
      return result.status;
    },
  };
}

async function qualifyWallet(password) {
  await click("#wallet-passkey > summary");
  await uiText("#wallet-passkey-status", "OpenWallet handoff is unavailable.");
  await verifySelectedPassword(password);
  assert.deepEqual(walletCalls, []);
  console.log("PASS standalone Safari saved and revealed the login before wallet enrollment with zero provider requests");

  walletEnrolled = true;
  if (!(await evaluate("return document.querySelector('#wallet-passkey').open;"))) await click("#wallet-passkey > summary");
  await click("#wallet-passkey-refresh");
  await uiText("#wallet-passkey-indicator", "Check in openWallet");
  await click("#wallet-passkey-confirm");
  await uiText("#wallet-passkey-indicator", "Passkey in openWallet");
  assert.equal(await visible("#wallet-passkey-use"), false);
  await click("#wallet-passkey-link");
  await waitFor("linked passkey handoff", () => visible("#wallet-passkey-use"));
  await click("#wallet-passkey-use");
  await uiText("#wallet-passkey-status", "Continue in openWallet to sign in.");
  assert.deepEqual(walletCalls.slice(0, 3), ["lookup", "confirm", "lookup"]);
  assert.equal(walletCalls.filter(operation => operation === "link").length, 1);
  assert.equal(walletCalls.at(-1), "use");
  console.log("PASS Safari confirmed the account, separately linked the passkey, and handed off an assertion verified by the fixture relying party");

  assert.deepEqual(await walletRequest({ fixture: "retire" }), { status: "retired" });
  await click("#wallet-passkey-use");
  await uiText("#status", "The wallet could not authorize this handoff.");
  await click("#wallet-passkey-refresh");
  await uiText("#wallet-passkey-indicator", "Linked passkey unavailable");
  assert.equal(await visible("#wallet-passkey-use"), false);

  walletEnrolled = false;
  const beforeUnlink = walletCalls.length;
  await click("#wallet-passkey-unlink");
  await waitFor("removed wallet link", async () => !(await visible("#wallet-passkey-unlink")));
  await verifySelectedPassword(password);
  assert.equal(walletCalls.length, beforeUnlink);
  console.log("PASS retirement denied handoff, and unlink while disconnected made no provider calls and preserved the exact password");
}


async function qualifyOfflineConflict(passphrase, saved) {
  const separateTitle = "Recovered Safari offline draft";
  const remoteTitle = "Safari login edited in another tab";
  const draftPassword = randomBytes(24).toString("base64url");
  const offlineTab = await wd("GET", "/window");
  await click('a[href="/offline/"]');
  await uiText("#unlock", "Unlock offline vault");
  await offlineUnlock(passphrase);
  vaultLink.setConnected(false);
  try {
    assert.equal(await browserCanReachVault(), false);
    await click("#items button");
    await click("#show-protected");
    await waitFor("saved password for conflict fixture", () => evaluate(
      "return document.querySelector('#password')?.value === arguments[0];", saved.password,
    ));
    await type("#title", separateTitle);
    await type("#password", draftPassword);
    await click("#save-local");
    await uiText("#drafts button", separateTitle + " · Pending sync");
  } finally {
    vaultLink.setConnected(true);
  }

  const { handle } = await wd("POST", "/window/new", { type: "tab" });
  await wd("POST", "/window", { handle });
  await wd("POST", "/url", { url: origin });
  await unlock(passphrase);
  await selectOnlineLogin(saved.title);
  await click("#edit");
  await type("#title", remoteTitle);
  await click("#item-form button[type=submit]");
  await uiText("#item-title", remoteTitle);
  await wd("POST", "/window", { handle: offlineTab });

  if (await visible("#offline-unlock")) await offlineUnlock(passphrase);
  await click("#sync");
  await uiText("#status", "Sync finished. Review the preserved conflicts under Local edits.");
  await uiText("#drafts button", separateTitle + " · Conflict");
  await click("#drafts button");
  await click("#show-protected");
  await waitFor("preserved offline password", () => evaluate(
    "return document.querySelector('#password')?.value === arguments[0];", draftPassword,
  ));
  await click("#recover");
  await uiText("#drafts button", separateTitle + " · Pending sync");
  await click("#sync");
  await uiText("#status", "Synced with the online vault.");
  await click('a[href="/"]');
  await unlock(passphrase);
  await verifyOnlinePassword(remoteTitle, saved.password);
  await verifyOnlinePassword(separateTitle, draftPassword);
  await wd("POST", "/window", { handle });
  await wd("DELETE", "/window");
  await wd("POST", "/window", { handle: offlineTab });
  console.log("PASS stale offline edit preserved as a conflict and both exact passwords survived separate-item recovery");
  return { title: separateTitle, password: draftPassword };
}

try {
  assert.ok(tls.cert.length > 0);
  startWalletFixture();
  issuer = await startOidcIssuer(tls, origin + "/auth/callback", keys);
  vault = createVaultServer({
    origin, tls, dbPath: ":memory:", oidc: issuer, jwks: keys.operatorJwks,
    accounts: [{ subject: keys.ids.operatorSubject, tenant: "macos-safari" }],
    oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
    walletLookup: walletLookup(),
  });
  vault.listen(0, "127.0.0.1");
  await once(vault, "listening");
  vaultLink = startVaultLink(vault.address().port);
  vaultLink.server.listen(vaultPort, "127.0.0.1");
  await once(vaultLink.server, "listening");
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

  if (voiceOverEnabled) await startVoiceOver();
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
  await hearStatus("no matching items");
  await type("#search", "safari fixture");
  await uiText("#empty-results", "1 matching item.");
  console.log("PASS signed in, created the standalone vault, and saved and searched a login");
  await qualifyWallet(password);

  await click("#lock");
  await uiText("#status", "Vault locked.");
  await hearStatus("vault locked");
  assert.equal(await visible("#items button"), false);
  await unlock(passphrase);
  await waitFor("saved login after unlock", () => visible("#items button"));
  console.log("PASS lock hid the login and unlock restored access");

  const synced = await qualifyOffline(passphrase, title, password);
  const updated = await qualifyOfflineConflict(passphrase, synced);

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
  await selectOnlineLogin(updated.title);
  await click("#show");
  await waitFor("exact recovered password", () => evaluate(
    "return [...document.querySelectorAll('#protected-fields dd')].some(field => field.textContent === arguments[0]);",
    updated.password,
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
    if (startedVoiceOver) {
      await runSystem("/usr/bin/pkill", ["-TERM", "-x", "VoiceOver"], { timeout: 2000 }).catch(() => {});
      await runSystem("/usr/bin/defaults",
        ["delete", "com.apple.VoiceOverTraining", "doNotShowSplashScreen"], { timeout: 2000 }).catch(() => {});
    }
    if (driver && driver.exitCode === null && !driver.killed) driver.kill();
    walletProvider?.stdin.end();
    await vaultLink?.close();
    if (vault?.listening) await closeHttpsServer(vault);
    await issuer?.close();
  }
}
