import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createDecipheriv, createHash, pbkdf2Sync, randomBytes, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { chromium, devices, webkit } from "playwright";
import { unreachableWallet } from "../fixtures/unreachable-wallet.mjs";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

const engine = process.env.OPENPASS_TEST_MOBILE_BROWSER ?? "chromium";
assert.ok(["chromium", "webkit"].includes(engine), "Use a supported mobile browser");
const iphone = engine === "webkit";
const includeApple = iphone || process.env.OPENPASS_TEST_APPLE_EXPORTS === "true";
const platforms = includeApple ? ["android", "iphone"] : ["android"];
const deviceName = iphone ? "iPhone 16" : "Pixel 7";

async function readManifest(page, session, origin) {
  if (session) {
    const manifest = await session.send("Page.getAppManifest");
    assert.equal(manifest.url, origin + "/vault.webmanifest");
    assert.deepEqual(manifest.errors, []);
    assert.deepEqual((await session.send("Page.getInstallabilityErrors")).installabilityErrors, []);
    return JSON.parse(manifest.data);
  }
  // WebKit has no Chrome DevTools installability check. Inspect the linked assets only.
  assert.equal(await page.locator('link[rel="manifest"]').getAttribute("href"), "/vault.webmanifest");
  assert.equal(await page.locator('link[rel="apple-touch-icon"]').getAttribute("sizes"), "180x180");
  return page.evaluate(async () => {
    const response = await fetch(document.querySelector('link[rel="manifest"]').href);
    if (!response.ok) throw new Error("Mobile manifest unavailable");
    return response.json();
  });
}

function openTransfer({ salt, iv, data }, passphrase, associatedData) {
  const key = pbkdf2Sync(passphrase, Buffer.from(salt, "base64url"), 600_000, 32, "sha256");
  const ciphertext = Buffer.from(data, "base64url");
  const cipher = createDecipheriv("aes-256-gcm", key, Buffer.from(iv, "base64url"));
  cipher.setAAD(Buffer.from(associatedData));
  cipher.setAuthTag(ciphertext.subarray(-16));
  return JSON.parse(Buffer.concat([cipher.update(ciphertext.subarray(0, -16)), cipher.final()]));
}

const username = "mobile-qa@example.test";
const useSwift = process.env.OPENPASS_TEST_IOS_IMPORT !== undefined;
if (useSwift) {
  assert.equal(process.env.OPENPASS_TEST_IOS_IMPORT, "1");
  assert.ok(iphone && process.platform === "darwin" && process.env.RUNNER_TEMP,
    "The Swift importer requires WebKit and the macOS test executable");
}

async function downloadCopy(page, platform, password, binding) {
  const passphrase = "café-" + randomBytes(24).toString("base64url");
  const input = page.locator("#" + platform + "-autofill-passphrase");
  await input.fill(passphrase);
  const ready = page.waitForEvent("download");
  const name = platform === "iphone" ? "Download encrypted login" : "Download Android encrypted login";
  await page.getByRole("button", { name, exact: true }).tap();
  const download = await ready;
  assert.equal(download.suggestedFilename(), "openpass-" + platform + "-autofill.json");
  const file = await download.path();
  const contents = await readFile(file, "utf8");
  for (const value of [password, passphrase, username, ...binding]) assert.equal(contents.includes(value), false);
  assert.equal(await input.inputValue(), "");
  const envelope = JSON.parse(contents);
  assert.deepEqual(new Set(Object.keys(envelope)), new Set(["data", "format", "iv", "salt"]));
  return { passphrase, file, envelope };
}

function runImporter(command, args, file, expected, revision) {
  const result = spawnSync(command, [...args, file, "--browser"], {
    input: JSON.stringify(expected), encoding: "utf8", timeout: 15_000, windowsHide: true,
  });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, "Native importer rejected the download for revision " + revision);
  return result.stdout.trim();
}

async function checkIPhoneDownload(page, testCase, password, revision, outage) {
  const origin = "https://xn--bcher-kva.example";
  await page.getByText("iPhone Password AutoFill", { exact: true }).tap();
  const { passphrase, file, envelope } = await downloadCopy(page, "iphone", password, ["xn--bcher-kva.example"]);
  assert.equal(envelope.format, "openpass-ios-password-autofill-v1");
  const { password: imported, issuedAt, ...fields } = openTransfer(envelope, passphrase, envelope.format);
  assert.ok(Math.abs(issuedAt - Date.now()) < 10_000);
  assert.ok(imported === password, "iPhone transfer must contain the selected password");
  assert.deepEqual(fields, { origin, username, expiresAt: issuedAt + 3_600_000 });
  outage?.assertNoFurtherRequests();
  testCase.diagnostic("Verified iPhone export for the selected login at revision " + revision);

  // Only the macOS job builds the importer. Feed it the original file and keep test values off the command line.
  if (useSwift) {
    const command = join(process.env.RUNNER_TEMP, "ios-transfer-tests");
    const output = runImporter(command, [], file, { issuedAt, passphrase, username, password, origin }, revision);
    assert.ok(output === "Verified browser export and three refusal cases");
    testCase.diagnostic("Swift importer verified iPhone download and refusal checks at revision " + revision);
  }
}

const packageName = "one.opensoft.openpass.fixture";
const signerSha256 = "31".repeat(32);

async function setAndroidTarget(page) {
  await page.getByText("Android Password Autofill", { exact: true }).tap();
  await page.getByLabel("Android app package name").fill(packageName);
  await page.getByLabel("App signing certificate SHA-256").fill(signerSha256.match(/../g).join(":"));
}

async function checkAndroidDownload(page, testCase, password, revision, outage) {
  const { passphrase, file, envelope } = await downloadCopy(page, "android", password, [packageName, signerSha256]);
  assert.equal(envelope.format, "openpass-android-password-autofill-v1");
  const binding = [envelope.format, packageName, signerSha256].join("\n");
  const { password: imported, issuedAt, ...fields } = openTransfer(envelope, passphrase, binding);
  assert.ok(Math.abs(issuedAt - Date.now()) < 10_000);
  assert.ok(imported === password, "Android transfer must contain the selected password");
  assert.deepEqual(fields, { packageName, signerSha256, revision, username, expiresAt: issuedAt + 3_600_000 });
  assert.throws(() => openTransfer(envelope, passphrase, binding.replace(packageName, packageName + ".other")));
  outage?.assertNoFurtherRequests();

  // Hosted checks run the app's importer against these same bytes, without reconstructing a fixture.
  const classpath = process.env.OPENPASS_TEST_ANDROID_CLASSPATH;
  if (classpath !== undefined) {
    const args = ["-cp", classpath, "one.opensoft.openpass.autofill.TransferTests"];
    const output = runImporter("java", args, file, { issuedAt, passphrase, username, password, revision }, revision);
    assert.ok(output.includes("two round-trip checks and eight refusal checks passed"));
    testCase.diagnostic("Java importer verified Android download and refusal checks at revision " + revision);
  }
}

async function setBackground(page, hidden) {
  await page.evaluate(hidden => {
    if (hidden) Object.defineProperty(document, "hidden", { configurable: true, value: true });
    else delete document.hidden;
    document.dispatchEvent(new Event("visibilitychange"));
  }, hidden);
}

async function simulateBackground(page) {
  await setBackground(page, true);
  await setBackground(page, false);
}

async function useInstalledDisplayMode(page) {
  if (iphone) {
    // Exercise the iOS Home Screen signal independently of the display-mode media query.
    await page.evaluate(() => { Object.defineProperty(navigator, "standalone", { configurable: true, value: true }); });
    assert.equal(await page.evaluate(() => navigator.standalone && !matchMedia("(display-mode: standalone)").matches), true);
    return;
  }
  // Model the installed Android app with touch support and a fine primary pointer.
  await page.evaluate(() => {
    const matchMedia = window.matchMedia.bind(window);
    window.matchMedia = query => {
      const queryResult = matchMedia(query);
      if (query === "(display-mode: standalone)" || query === "(pointer: fine)") {
        Object.defineProperty(queryResult, "matches", { value: true });
      }
      if (query === "(pointer: coarse)") Object.defineProperty(queryResult, "matches", { value: false });
      return queryResult;
    };
  });
  assert.equal(await page.evaluate(() => navigator.maxTouchPoints > 0 && matchMedia("(pointer: fine)").matches &&
    !matchMedia("(pointer: coarse)").matches), true);
}

async function verifyAndroidHelp(page, origin) {
  const help = page.getByRole("link", { name: "Get help with sign-in", exact: true });
  assert.equal(await help.getAttribute("href"), "/help/#sign-in");
  const [request] = await Promise.all([
    page.waitForRequest(req => req.isNavigationRequest() && req.frame() === page.mainFrame()),
    help.tap(),
  ]);
  assert.equal(request.method(), "GET");
  assert.ok(request.url() === origin + "/help/", "Help must use the local path without callback parameters");
  assert.ok(await request.headerValue("referer") === null, "Help must not receive a callback referrer");
  await page.waitForURL(origin + "/help/#sign-in");
  await page.getByRole("heading", { name: "Trouble signing in", exact: true }).waitFor();
  await page.getByText(/Use the private support contact your deployment operator shared/).waitFor();
  await page.getByText(/Use your previously activated emergency kit/).waitFor();
  await page.getByRole("link", { name: "Device help", exact: true }).tap();
  await page.waitForURL(origin + "/help/#device");
  await page.getByRole("heading", { name: "Why is Personal still locked?" }).and(page.locator(":target")).waitFor();
  await page.getByText(/A green Device verified bar confirms/).waitFor();
  const bugs = page.getByRole("link", { name: "open the public GitHub issues", exact: true });
  assert.equal(await bugs.getAttribute("href"), "https://github.com/opensoft/openPass-code/issues");
  assert.equal(await bugs.getAttribute("rel"), "noreferrer");
}

async function retryAndroidSignIn(page, issuer, origin, testCase) {
  const link = name => page.getByRole("link", { name, exact: true });
  issuer.setAuthorizationError(true);
  async function refuse() {
    const [callback] = await Promise.all([
      page.waitForResponse(response => {
        const url = new URL(response.url());
        return url.origin === origin && url.pathname === "/auth/callback";
      }),
      link("Sign in").tap(),
    ]);
    assert.equal(callback.status(), 401);
    assert.equal(callback.headers()["cache-control"], "no-store");
    assert.equal(callback.headers()["referrer-policy"], "no-referrer");
    await page.getByRole("heading", { name: "Could not sign in", exact: true }).waitFor();
    assert.equal(issuer.tokenAttempts.length, 0);
    assert.equal(await page.evaluate(async () => (await fetch("/v1/vault")).status), 401);
  }

  await refuse();
  await verifyAndroidHelp(page, origin);
  await link("Open the vault").tap();
  await refuse();

  issuer.setAuthorizationError(false);
  issuer.setInteractiveAuthorization(true);
  try {
    await link("Try signing in again").tap();
    await link("Continue as disposable operator").tap();
    await page.locator("#confirmation").waitFor();
    assert.deepEqual(issuer.tokenAttempts, [{ validPkce: true }]);
  } finally {
    issuer.setInteractiveAuthorization(false);
  }
  testCase.diagnostic("Mobile sign-in refusal kept the vault closed. Local help, private support guidance and retry passed.");
}

async function checkAndroidAccess(page, expected) {
  // Observe access using this profile's own browser session, without reading any vault data.
  const results = await page.evaluate(async () => Promise.all(["/v1/session", "/v1/vault"].map(async path => {
    const response = await fetch(path);
    return [response.status, response.headers.get("cache-control")];
  })));
  assert.deepEqual(results, [[expected, "no-store"], [expected, "no-store"]]);
  // This fresh Home Screen profile has never opted into offline storage.
  assert.equal(await page.evaluate(async () => (await navigator.serviceWorker.getRegistrations()).length), 0);
  assert.equal(await page.evaluate(async () => (await caches.keys()).length), 0);
}

async function checkAndroidSignedOut(page) {
  await page.locator("#sign-in-link").waitFor();
  assert.equal(await page.locator("#locked").isVisible(), false);
  assert.equal(await page.locator("#unlocked").isVisible(), false);
  assert.equal(await page.locator("#items button, #protected-fields dd").count(), 0);
  assert.equal(await page.locator("#passphrase").inputValue(), "");
}

async function confirmAndroidAction(page, name, path) {
  const url = new URL(path, page.url()).href;
  const [result] = await Promise.all([
    page.waitForResponse(response => response.url() === url && response.request().method() === "POST"),
    page.getByRole("button", { name, exact: true }).tap(),
  ]);
  assert.equal(result.status(), 200);
  assert.equal(result.headers()["cache-control"], "no-store");
}

async function verifyAndroidRecovery(original, replacement) {
  // The kit activation reload reset the original profile's simulated display mode.
  await useInstalledDisplayMode(original);
  await setBackground(original, true);
  await original.getByText("Vault locked in the background.", { exact: true }).waitFor();
  await checkAndroidAccess(original, 200);
  await confirmAndroidAction(replacement, "Recover vault", "/v1/vault/recover");
  await setBackground(original, false);
  await checkAndroidAccess(original, 401);
  // Advance to the next online policy check on the existing page.
  await original.clock.fastForward(30_001);
  await checkAndroidSignedOut(original);
  await original.reload();
  await checkAndroidSignedOut(original);
}

async function verifyAndroidSignOut(page) {
  await checkAndroidAccess(page, 200);
  await page.locator("#account-button").tap();
  await confirmAndroidAction(page, "Sign out", "/v1/sign-out");
  await page.getByText("Signed out of openPass.", { exact: true }).waitFor();
  await checkAndroidSignedOut(page);
  await page.reload();
  await checkAndroidSignedOut(page);
  await checkAndroidAccess(page, 401);
}

async function unlock(page, passphrase) {
  await page.locator("#passphrase").fill(passphrase);
  await page.locator("#unlock").tap();
  await page.locator("#unlocked").waitFor();
}

// Hold the test server's original response while the other profile acts.
// The browser sends its own request. The test never copies authentication headers.
function pauseResponses(vault, path, beforeSend, expectedStatuses) {
  const failure = Promise.withResolvers();
  const statuses = [];
  async function waitForChange(request, response, body) {
    assert.equal(response.statusCode, expectedStatuses[statuses.length]);
    statuses.push(response.statusCode);
    await beforeSend(request.url, body);
  }
  const intercept = (request, response) => {
    if (request.headers["x-openpass-test-page"] !== "export" || request.method !== "GET" || !path.test(request.url)) return;
    const end = response.end.bind(response);
    response.end = (...args) => {
      void waitForChange(request, response, args[0]).catch(failure.reject).finally(() => end(...args));
      return response;
    };
  };
  vault.prependListener("request", intercept);
  return { statuses, failed: failure.promise, stop: () => vault.off("request", intercept) };
}

async function expectBlockedExport(page, platform, vault, path, handler, message, expectedStatuses = [200, 200]) {
  const input = page.locator("#" + platform + "-autofill-passphrase");
  await input.fill(randomBytes(24).toString("base64url"));
  const downloads = [];
  const remember = download => downloads.push(download.suggestedFilename());
  // Exclude the other profile's list refresh and the extra tab used for sign-in.
  await page.setExtraHTTPHeaders({ "x-openpass-test-page": "export" });
  const gate = pauseResponses(vault, path, handler, expectedStatuses);
  page.on("download", remember);
  try {
    const submit = async () => {
      await page.locator("#" + platform + "-autofill-form button").tap();
      await page.waitForFunction(expected => {
        const text = document.querySelector("#status").textContent;
        return text === expected || text.startsWith("Encrypted login downloaded");
      }, message);
    };
    // A replacement session can close the old view before the held response
    // is released. Watch for downloads until the browser receives it, too.
    const held = page.waitForResponse(response => {
      const request = response.request();
      return response.status() === 200 && request.method() === "GET" &&
        request.headers()["x-openpass-test-page"] === "export" && path.test(new URL(request.url()).pathname);
    });
    const [response] = await Promise.race([gate.failed, Promise.all([held, submit()])]);
    await response.finished();
    assert.equal(await page.locator("#status").textContent(), message);
    assert.deepEqual(gate.statuses, expectedStatuses);
    assert.deepEqual(downloads, []);
    assert.equal(await input.inputValue(), "");
  } finally {
    page.off("download", remember);
    gate.stop();
    await page.setExtraHTTPHeaders({});
  }
}

async function verifyConcurrentEdit(page, editor, vault, platform, previousVersion, title) {
  await editor.getByRole("button", { name: title, exact: true }).tap();
  await editor.getByRole("button", { name: "Edit", exact: true }).tap();
  const password = randomBytes(24).toString("base64url");
  await editor.locator("#item-field-password").fill(password);
  const reads = [];
  // Keep the first snapshot in flight until a second signed-in profile commits the new password.
  const holdFirstRead = async (path, body) => {
    const rows = JSON.parse(body);
    reads.push(rows[0].version);
    if (reads.length === 1) {
      const write = editor.waitForResponse(r => r.request().method() === "PUT" && new URL(r.url()).pathname.startsWith(path + "/"));
      await editor.getByRole("button", { name: "Save item", exact: true }).tap();
      const response = await write;
      assert.equal(response.status(), 201);
      assert.equal((await response.json()).version, previousVersion + 1);
    }
  };
  await expectBlockedExport(page, platform, vault, /\/v1\/vault\/[^/]+\/items$/u, holdFirstRead,
    "This login changed. Refresh the vault and select the active login again.");
  assert.deepEqual(reads, [previousVersion, previousVersion + 1]);
  return password;
}

async function verifySessionChange(page, vault, platform, change, message, expectedStatuses) {
  let reads = 0;
  const holdFirstSession = async () => {
    if (++reads === 1) await change();
  };
  await expectBlockedExport(page, platform, vault, /^\/v1\/session$/u, holdFirstSession, message, expectedStatuses);
  assert.equal(reads, 2);
}

for (const disconnected of [false, true]) {
  const scenario = disconnected ? "with an unreachable openWallet" : "without openWallet";
  test("the standalone mobile web vault has install assets and protects the vault across backgrounding and recovery " +
    scenario + " in " + deviceName + " emulation", { timeout: iphone ? 150_000 : 60_000 }, async testCase => {
    const [port, tls, keys] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
    const origin = "https://127.0.0.1:" + port;
    const issuer = await startOidcIssuer(tls, origin + "/auth/callback", keys);
    testCase.after(issuer.close);
    issuer.setClaims({ exp: Math.floor(Date.now() / 1000) + 900 });
    const outage = disconnected ? unreachableWallet("https://xn--bcher-kva.example") : undefined;
    const options = {
      walletLookup: outage?.adapter,
      origin, tls, dbPath: ":memory:", oidc: issuer, jwks: keys.operatorJwks,
      accounts: [{ subject: keys.ids.operatorSubject, tenant: "mobile" }],
      iphoneAutoFill: includeApple, androidAutoFill: true,
      oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
    };
    const vault = createVaultServer(options);
    vault.listen(port, "127.0.0.1");
    testCase.after(() => closeHttpsServer(vault));
    await once(vault, "listening");

    const spki = new X509Certificate(tls.cert).publicKey.export({ format: "der", type: "spki" });
    const fixturePin = createHash("sha256").update(spki).digest("base64");
    const root = resolve(tmpdir());
    const profiles = await mkdtemp(join(root, "openpass-mobile-"));
    assert.equal(dirname(profiles), root);
    const contexts = [];
    testCase.after(async () => {
      try {
        await Promise.all(contexts.map(context => context.close()));
      } finally {
        await rm(profiles, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 });
      }
    });

    async function openMobile(profile) {
      const browser = iphone ? webkit : chromium;
      const settings = iphone ? { ignoreHTTPSErrors: true } : {
        channel: "chromium", args: ["--ignore-certificate-errors-spki-list=" + fixturePin],
      };
      const context = await browser.launchPersistentContext(join(profiles, profile), {
        ...devices[deviceName], ...settings, headless: true,
      });
      if (profile === "owner") testCase.diagnostic(engine + " " + context.browser().version() + " with " + deviceName + " emulation");
      contexts.push(context);
      context.setDefaultTimeout(8000);
      const page = context.pages()[0] ?? await context.newPage();
      const response = await page.goto(origin);
      assert.equal(response.status(), 200);
      return { page, context };
    }

    const { page, context } = await openMobile("owner");
    const session = iphone ? undefined : await context.newCDPSession(page);
    try {
      const { id, start_url: startUrl, scope, display, icons } = await readManifest(page, session, origin);
      assert.deepEqual({ id, startUrl, scope, display }, { id: "/", startUrl: "/", scope: "/", display: "standalone" });
      assert.deepEqual(icons.map(icon => icon.sizes), ["192x192", "512x512"]);

      const assets = icons.map(({ src, sizes }) => [src, Number(sizes.split("x")[0])]);
      if (includeApple) assets.push([await page.locator('link[rel="apple-touch-icon"]').getAttribute("href"), 180]);
      for (const [path, size] of assets) {
        const asset = await page.evaluate(async path => {
          const response = await fetch(path);
          const header = new Uint8Array(await response.arrayBuffer()).slice(0, 24);
          return { status: response.status, mime: response.headers.get("content-type"), header: [...header] };
        }, path);
        assert.equal(asset.status, 200);
        assert.equal(asset.mime, "image/png");
        const bytes = Buffer.from(asset.header);
        assert.deepEqual([...bytes.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10]);
        assert.equal(bytes.readUInt32BE(16), size);
        assert.equal(bytes.readUInt32BE(20), size);
      }
      assert.equal(await page.evaluate(async () => (await navigator.serviceWorker.getRegistrations()).length), 0);

      if (iphone) await page.getByRole("link", { name: "Sign in", exact: true }).tap();
      else await retryAndroidSignIn(page, issuer, origin, testCase);
      const passphrase = randomBytes(24).toString("base64url");
      await page.locator("#confirmation").fill(passphrase);
      await unlock(page, passphrase);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth));
      await page.getByRole("button", { name: "New item", exact: true }).tap();
      const title = "Mobile vault fixture";
      const originalPassword = randomBytes(24).toString("base64url");
      await page.locator("#title").fill(title);
      await page.locator("#item-field-username").fill(username);
      await page.locator("#item-field-website").fill("https://bücher.example/session");
      await page.locator("#item-field-password").fill(originalPassword);
      await page.getByRole("button", { name: "Save item", exact: true }).tap();
      const saved = page.getByRole("button", { name: title, exact: true });
      await saved.tap();
      await outage?.verifyLookup(page);
      if (includeApple) await checkIPhoneDownload(page, testCase, originalPassword, 1, outage);
      await setAndroidTarget(page);
      await checkAndroidDownload(page, testCase, originalPassword, 1, outage);

      const { page: editor } = await openMobile("editor");
      await editor.getByRole("link", { name: "Sign in", exact: true }).tap();
      await unlock(editor, passphrase);
      async function reopenLogin() {
        await page.locator("#lock").tap();
        await unlock(page, passphrase);
        await saved.tap();
        await outage?.verifyLookup(page);
      }

      // Keep both races and the revision 3 readback in the Android-only profile.
      const firstTarget = includeApple ? "iphone" : "android";
      await verifyConcurrentEdit(page, editor, vault, firstTarget, 1, title);
      await reopenLogin();
      await setAndroidTarget(page);
      const password = await verifyConcurrentEdit(page, editor, vault, "android", 2, title);
      await reopenLogin();
      testCase.diagnostic("Exports refused stale logins after a second profile changed the password");

      if (includeApple) await checkIPhoneDownload(page, testCase, password, 3, outage);
      await setAndroidTarget(page);
      await checkAndroidDownload(page, testCase, password, 3, outage);
      testCase.diagnostic("Enabled exports used the current password after reselecting revision 3");

      for (const platform of platforms) {
        let checks = 0;
        const lockBeforeDownload = async () => {
          if (++checks === 2) await page.locator("#lock").tap();
        };
        await expectBlockedExport(page, platform, vault, /^\/v1\/session$/u, lockBeforeDownload, "Vault locked.");
        assert.equal(checks, 2);
        await page.locator("#passphrase").waitFor();
        await unlock(page, passphrase);
        await saved.tap();
        await outage?.verifyLookup(page);
        if (includeApple) await page.getByText("iPhone Password AutoFill", { exact: true }).tap();
        testCase.diagnostic("Lock during the final " + (platform === "android" ? "Android" : "iPhone") + " check prevented the download");
      }

      if (includeApple) {
        await verifySessionChange(page, vault, "iphone", () => { options.iphoneAutoFill = false; },
          "This account cannot create iPhone AutoFill copies.");
        assert.equal(await page.locator("#iphone-autofill").isVisible(), false);
      }
      await setAndroidTarget(page);
      await verifySessionChange(page, vault, "android", () => { options.androidAutoFill = false; },
        "This account cannot create Android Autofill copies.");
      assert.equal(await page.locator("#android-autofill").isVisible(), false);
      options.iphoneAutoFill = includeApple;
      options.androidAutoFill = true;
      if (includeApple) await editor.getByText("iPhone Password AutoFill", { exact: true }).tap();
      else await setAndroidTarget(editor);
      await verifySessionChange(editor, vault, firstTarget, async () => {
        const signIn = await editor.context().newPage();
        try {
          await signIn.goto(origin + "/auth/login");
          await signIn.locator("#passphrase").waitFor();
          // The old tab must fail its bound recheck before the held success can return.
          await editor.locator("#sign-in-link").waitFor();
        } finally {
          await signIn.close();
        }
      }, "This tab could not confirm its session. Reload to check the current account.", [200, 401]);
      await editor.locator("#sign-in-link").waitFor();
      assert.equal(await editor.locator("#unlocked").isVisible(), false);
      testCase.diagnostic("Permission withdrawal and a changed session each blocked the download");

      await page.getByRole("button", { name: "Show password", exact: true }).tap();
      await page.locator("#protected-fields dd").first().waitFor();
      assert.ok((await page.locator("#protected-fields dd").allTextContents()).includes(password), "Wrong refreshed password");

      await simulateBackground(page);
      assert.equal(await saved.isVisible(), true, "ordinary browser tab should retain its existing idle lock policy");
      await useInstalledDisplayMode(page);
      await simulateBackground(page);
      assert.equal(await saved.isVisible(), false);
      assert.equal(await page.locator("#protected-fields dd").count(), 0);
      await page.getByText("Vault locked in the background.", { exact: true }).waitFor();
      await unlock(page, passphrase);
      await saved.waitFor();

      await page.clock.install();
      await page.getByRole("button", { name: "New item", exact: true }).tap();
      await page.locator("#title").fill("Draft after app switch");
      await setBackground(page, true);
      await page.clock.fastForward(30_000);
      await setBackground(page, false);
      assert.equal(await page.locator("#title").inputValue(), "Draft after app switch");
      await page.locator("#item-field-password").fill(randomBytes(24).toString("base64url"));
      await page.getByRole("button", { name: "Save item", exact: true }).tap();
      await page.getByRole("button", { name: "Draft after app switch", exact: true }).waitFor();

      await page.getByRole("button", { name: "New item", exact: true }).tap();
      await page.locator("#title").fill("Expired draft");
      await setBackground(page, true);
      await page.clock.setSystemTime(await page.evaluate(() => Date.now() + 60_000));
      await setBackground(page, false);
      await page.getByText("Vault locked in the background.", { exact: true }).waitFor();
      assert.equal(await page.locator("#title").inputValue(), "");
      await unlock(page, passphrase);
      await saved.waitFor();

      await page.getByRole("button", { name: "New item", exact: true }).tap();
      await page.clock.fastForward(280_000);
      await setBackground(page, true);
      await page.clock.fastForward(20_001);
      await setBackground(page, false);
      await page.getByText("Vault locked after inactivity.", { exact: true }).waitFor();
      await unlock(page, passphrase);

      const generateKit = async () => {
        await page.locator("#kit-passphrase").fill(passphrase);
        await page.getByRole("button", { name: "Generate emergency kit" }).tap();
        await page.getByText("Kit generated", { exact: true }).waitFor();
      };
      const activateKit = page.getByRole("button", { name: "Activate saved kit" });
      const savedCopy = page.getByRole("checkbox", { name: "I saved this kit where I can reach it without openPass." });
      await page.getByText("Emergency kit", { exact: true }).tap();
      await generateKit();
      await page.getByRole("list", { name: "Emergency kit setup" }).waitFor();
      assert.equal(await activateKit.isEnabled(), false);
      assert.equal(await savedCopy.isEnabled(), false);

      const downloading = page.waitForEvent("download");
      await page.getByRole("button", { name: "Download emergency kit" }).tap();
      const kit = await downloading;
      const text = await readFile(await kit.path(), "utf8");
      assert.ok(/^Recovery code: OP1-[A-Za-z0-9_-]{43}$/m.test(text), "Invalid synthetic kit download");
      assert.equal(await savedCopy.isEnabled(), true);
      assert.equal(await activateKit.isEnabled(), false);
      await savedCopy.check();
      assert.equal(await activateKit.isEnabled(), true);

      await page.getByRole("button", { name: "Start over" }).tap();
      await generateKit();
      await page.getByRole("button", { name: "View recovery code", exact: true }).tap();
      const code = await page.locator("#kit-code").inputValue();
      assert.ok(/^OP1-[A-Za-z0-9_-]{43}$/.test(code), "Invalid kit display");
      assert.equal(await savedCopy.isEnabled(), true);
      assert.equal(await activateKit.isEnabled(), false);
      const storedKit = () => page.evaluate(() => sessionStorage.getItem("openpass-saved-kit-activation"));
      const savedActivation = await storedKit();
      assert.deepEqual(new Set(Object.keys(JSON.parse(savedActivation))), new Set(["data", "iv"]));
      assert.equal(savedActivation.includes(code), false);

      await simulateBackground(page);
      await page.getByText("Vault locked in the background.", { exact: true }).waitFor();
      assert.equal(await activateKit.isVisible(), false);
      assert.equal(await page.locator("#kit-code").inputValue(), "");
      await page.reload();
      assert.equal(await storedKit(), savedActivation);
      await unlock(page, passphrase);
      await page.getByText("Confirm you saved the emergency kit to activate it.", { exact: true }).waitFor();
      assert.equal(await page.getByRole("button", { name: "Download emergency kit" }).isVisible(), false);
      assert.equal(await activateKit.isEnabled(), false);
      await savedCopy.check();
      await activateKit.tap();
      await page.getByText("An emergency kit is active.", { exact: true }).waitFor();
      assert.equal(await storedKit(), null);

      const replaceKit = page.getByRole("button", { name: "Replace kit" });
      const kitPassphrase = page.locator("#kit-passphrase");
      const startOver = page.getByRole("button", { name: "Start over" });
      await replaceKit.tap();
      await kitPassphrase.fill(passphrase);
      await startOver.tap();
      assert.equal(await kitPassphrase.isVisible(), false);
      assert.equal(await kitPassphrase.inputValue(), "");
      await replaceKit.tap();
      assert.equal(await kitPassphrase.inputValue(), "");
      await startOver.tap();

      const { page: replacement } = await openMobile("replacement");
      await replacement.getByRole("link", { name: "Sign in", exact: true }).tap();
      const forgot = replacement.getByText("Forgot your vault passphrase?", { exact: true });
      await forgot.tap();
      await useInstalledDisplayMode(replacement);
      await replacement.clock.install();
      const next = randomBytes(24).toString("base64url");
      const fields = ["#recovery-code", "#recovery-next", "#recovery-confirmation"].map(field => replacement.locator(field));
      const values = [code, next, next];
      const fillRecoveryFields = async () => {
        await fields[0].fill(code);
        await fields[1].fill(next);
        await fields[2].fill(next);
      };
      const readRecoveryFields = () => Promise.all(fields.map(field => field.inputValue()));
      await fillRecoveryFields();

      await setBackground(replacement, true);
      await replacement.clock.fastForward(59_000);
      await setBackground(replacement, false);
      assert.equal(await replacement.locator("#locked").isVisible(), true);
      assert.equal(await replacement.locator("#unlocked").isVisible(), false);
      const restored = await readRecoveryFields();
      assert.ok(values.every((value, index) => restored[index] === value), "Recovery fields changed before the deadline");

      await setBackground(replacement, true);
      await replacement.clock.setSystemTime(await replacement.evaluate(() => Date.now() + 60_000));
      await setBackground(replacement, false);
      assert.equal(await replacement.locator("#passphrase-help").evaluate(details => details.open), false);
      assert.ok((await readRecoveryFields()).every(field => field === ""), "Recovery fields retained past the deadline");

      await forgot.tap();
      await fillRecoveryFields();
      if (iphone) {
        await replacement.getByRole("button", { name: "Recover vault", exact: true }).tap();
      } else {
        await verifyAndroidRecovery(page, replacement);
        testCase.diagnostic("Recovery retired the original Android session. Sign-in was required on the next check and after reload.");
      }
      await replacement.getByText("Vault recovered. Unlock with your new passphrase.", { exact: true }).waitFor();
      if (!iphone) {
        await replacement.locator("#passphrase").fill(passphrase);
        await replacement.locator("#unlock").tap();
        await replacement.getByText("Could not unlock the vault. Check your vault passphrase and try again.", { exact: true }).waitFor();
        assert.equal(await replacement.locator("#locked").isVisible(), true);
        assert.equal(await replacement.locator("#unlocked").isVisible(), false);
        testCase.diagnostic("The previous vault passphrase was rejected after Android recovery.");
      }
      await unlock(replacement, next);
      const recovered = replacement.getByRole("button", { name: title, exact: true });
      await recovered.waitFor();
      const search = replacement.getByRole("searchbox", { name: "Search items" });
      await search.fill("no such login");
      await recovered.waitFor({ state: "hidden" });
      await search.fill(title);
      await recovered.tap();
      await outage?.verifyLookup(replacement);
      await replacement.getByRole("button", { name: "Show password", exact: true }).tap();
      await replacement.locator("#protected-fields dd").first().waitFor();
      assert.ok((await replacement.locator("#protected-fields dd").allTextContents()).includes(password), "Wrong recovered password");
      await simulateBackground(replacement);
      await replacement.getByText("Vault locked in the background.", { exact: true }).waitFor();
      assert.equal(await replacement.locator("#protected-fields dd").count(), 0);
      if (!iphone) {
        await verifyAndroidSignOut(replacement);
        outage?.assertNoFurtherRequests();
        testCase.diagnostic("Android sign-out persisted after reload with no active vault view, service worker or Cache Storage entries.");
      }
    } finally {
      await session?.detach();
    }
  });
}
