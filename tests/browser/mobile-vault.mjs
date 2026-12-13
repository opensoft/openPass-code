import assert from "node:assert/strict";
import { createDecipheriv, createHash, pbkdf2Sync, randomBytes, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { chromium, devices } from "playwright";
import { unreachableWallet } from "../fixtures/unreachable-wallet.mjs";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

function openTransfer({ salt, iv, data }, passphrase, associatedData) {
  const key = pbkdf2Sync(passphrase, Buffer.from(salt, "base64url"), 600_000, 32, "sha256");
  const ciphertext = Buffer.from(data, "base64url");
  const cipher = createDecipheriv("aes-256-gcm", key, Buffer.from(iv, "base64url"));
  cipher.setAAD(Buffer.from(associatedData));
  cipher.setAuthTag(ciphertext.subarray(-16));
  return JSON.parse(Buffer.concat([cipher.update(ciphertext.subarray(0, -16)), cipher.final()]));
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

// Model the installed Android app with touch support and a fine primary pointer.
async function useInstalledDisplayMode(page) {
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

async function unlock(page, passphrase) {
  await page.locator("#passphrase").fill(passphrase);
  await page.locator("#unlock").tap();
  await page.locator("#unlocked").waitFor();
}

async function readFixtureResponse(request, fetchVault) {
  const cookie = await request.headerValue("cookie");
  const response = await fetchVault(request.url(), { headers: { cookie } });
  assert.equal(response.status, 200);
  return response.json();
}

async function expectBlockedExport(page, platform, path, handler, message) {
  const input = page.locator("#" + platform + "-autofill-passphrase");
  await input.fill(randomBytes(24).toString("base64url"));
  const downloads = [];
  const remember = download => downloads.push(download.suggestedFilename());
  await page.route(path, handler);
  page.on("download", remember);
  try {
    await page.locator("#" + platform + "-autofill-form button").tap();
    await page.waitForFunction(expected => {
      const text = document.querySelector("#status").textContent;
      return text === expected || text.startsWith("Encrypted login downloaded");
    }, message);
    assert.equal(await page.locator("#status").textContent(), message);
    assert.deepEqual(downloads, []);
    assert.equal(await input.inputValue(), "");
  } finally {
    page.off("download", remember);
    await page.unroute(path, handler);
  }
}

async function verifyConcurrentEdit(page, editor, fetchVault, platform, previousVersion, title) {
  await editor.getByRole("button", { name: title, exact: true }).tap();
  await editor.getByRole("button", { name: "Edit", exact: true }).tap();
  const password = randomBytes(24).toString("base64url");
  await editor.locator("#item-field-password").fill(password);
  const reads = [];
  // Keep the first snapshot in flight until a second signed-in profile commits the new password.
  const holdFirstRead = async route => {
    const request = route.request();
    const rows = await readFixtureResponse(request, fetchVault);
    reads.push(rows[0].version);
    if (reads.length === 1) {
      const write = editor.waitForResponse(r => r.request().method() === "PUT" && r.url().startsWith(request.url() + "/"));
      await editor.getByRole("button", { name: "Save item", exact: true }).tap();
      const response = await write;
      assert.equal(response.status(), 201);
      assert.equal((await response.json()).version, previousVersion + 1);
    }
    await route.fulfill({ status: 200, json: rows });
  };
  await expectBlockedExport(page, platform, /\/v1\/vault\/[^/]+\/items$/u, holdFirstRead,
    "This login changed. Refresh the vault and select the active login again.");
  assert.deepEqual(reads, [previousVersion, previousVersion + 1]);
  return password;
}

async function verifySessionChange(page, fetchVault, platform, change, message) {
  let reads = 0;
  const holdFirstSession = async route => {
    if (++reads !== 1) return route.continue();
    const snapshot = await readFixtureResponse(route.request(), fetchVault);
    await change();
    await route.fulfill({ status: 200, json: snapshot });
  };
  await expectBlockedExport(page, platform, "**/v1/session", holdFirstSession, message);
  assert.equal(reads, 2);
}

for (const disconnected of [false, true]) {
  const scenario = disconnected ? "with an unreachable openWallet" : "without openWallet";
  test("the standalone mobile web vault has install assets and protects the vault across backgrounding and recovery " +
    scenario, { timeout: 60_000 }, async testCase => {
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
      iphoneAutoFill: true, androidAutoFill: true,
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
      const context = await chromium.launchPersistentContext(join(profiles, profile), {
        ...devices["Pixel 7"], channel: "chromium", headless: true,
        args: ["--ignore-certificate-errors-spki-list=" + fixturePin],
      });
      contexts.push(context);
      context.setDefaultTimeout(8000);
      const page = context.pages()[0] ?? await context.newPage();
      const response = await page.goto(origin);
      assert.equal(response.status(), 200);
      return { page, context };
    }

    const { page, context } = await openMobile("owner");
    const session = await context.newCDPSession(page);
    try {
      const manifest = await session.send("Page.getAppManifest");
      assert.equal(manifest.url, origin + "/vault.webmanifest");
      assert.deepEqual(manifest.errors, []);
      assert.deepEqual((await session.send("Page.getInstallabilityErrors")).installabilityErrors, []);
      const { id, start_url: startUrl, scope, display, icons } = JSON.parse(manifest.data);
      assert.deepEqual({ id, startUrl, scope, display }, { id: "/", startUrl: "/", scope: "/", display: "standalone" });
      assert.deepEqual(icons.map(icon => icon.sizes), ["192x192", "512x512"]);

      const assets = [...icons.map(({ src, sizes }) => [src, Number(sizes.split("x")[0])]),
        [await page.locator('link[rel="apple-touch-icon"]').getAttribute("href"), 180]];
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

      await page.getByRole("link", { name: "Sign in", exact: true }).tap();
      const passphrase = randomBytes(24).toString("base64url");
      await page.locator("#confirmation").fill(passphrase);
      await unlock(page, passphrase);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth));
      await page.getByRole("button", { name: "New item", exact: true }).tap();
      const title = "Mobile vault fixture";
      const originalPassword = randomBytes(24).toString("base64url");
      await page.locator("#title").fill(title);
      await page.locator("#item-field-username").fill("iphone-qa@example.test");
      await page.locator("#item-field-website").fill("https://bücher.example/session");
      await page.locator("#item-field-password").fill(originalPassword);
      await page.getByRole("button", { name: "Save item", exact: true }).tap();
      const saved = page.getByRole("button", { name: title, exact: true });
      await saved.tap();
      await outage?.verifyLookup(page);
      const transferPassphrase = randomBytes(24).toString("base64url");
      await page.getByText("iPhone Password AutoFill", { exact: true }).tap();
      await page.locator("#iphone-autofill-passphrase").fill(transferPassphrase);
      const autofillDownload = page.waitForEvent("download");
      await page.getByRole("button", { name: "Download encrypted login" }).tap();
      const copy = await autofillDownload;
      assert.equal(copy.suggestedFilename(), "openpass-iphone-autofill.json");
      const contents = await readFile(await copy.path(), "utf8");
      for (const secret of [originalPassword, transferPassphrase, "iphone-qa@example.test", "xn--bcher-kva.example"]) {
        assert.equal(contents.includes(secret), false);
      }
      const envelope = JSON.parse(contents);
      assert.equal(envelope.format, "openpass-ios-password-autofill-v1");
      const decoded = openTransfer(envelope, transferPassphrase, envelope.format);
      assert.deepEqual(decoded, {
        origin: "https://xn--bcher-kva.example", username: "iphone-qa@example.test", password: originalPassword,
        issuedAt: decoded.issuedAt, expiresAt: decoded.issuedAt + 3_600_000,
      });
      assert.ok(Math.abs(decoded.issuedAt - Date.now()) < 10_000);
      assert.equal(await page.locator("#iphone-autofill-passphrase").inputValue(), "");

      const packageName = "one.opensoft.openpass.fixture";
      const signerSha256 = "31".repeat(32);
      const androidPassphrase = randomBytes(24).toString("base64url");
      async function setAndroidTarget() {
        await page.getByText("Android Password Autofill", { exact: true }).tap();
        await page.getByLabel("Android app package name").fill(packageName);
        await page.getByLabel("App signing certificate SHA-256").fill(signerSha256.match(/../g).join(":"));
      }
      await setAndroidTarget();
      await page.getByLabel("New Android transfer passphrase").fill(androidPassphrase);
      const androidDownload = page.waitForEvent("download");
      const downloadAndroid = page.getByRole("button", { name: "Download Android encrypted login" });
      await downloadAndroid.tap();
      const androidCopy = await androidDownload;
      assert.equal(androidCopy.suggestedFilename(), "openpass-android-autofill.json");
      const androidContents = await readFile(await androidCopy.path(), "utf8");
      for (const value of [originalPassword, androidPassphrase, "iphone-qa@example.test", packageName, signerSha256]) {
        assert.equal(androidContents.includes(value), false);
      }
      const androidEnvelope = JSON.parse(androidContents);
      assert.equal(androidEnvelope.format, "openpass-android-password-autofill-v1");
      const androidBinding = [androidEnvelope.format, packageName, signerSha256].join("\n");
      const androidLogin = openTransfer(androidEnvelope, androidPassphrase, androidBinding);
      assert.deepEqual(androidLogin, {
        packageName, signerSha256, revision: 1, username: "iphone-qa@example.test", password: originalPassword,
        issuedAt: androidLogin.issuedAt, expiresAt: androidLogin.issuedAt + 3_600_000,
      });
      assert.throws(() => openTransfer(androidEnvelope, androidPassphrase, androidBinding.replace(packageName, packageName + ".other")));
      assert.equal(await page.getByLabel("New Android transfer passphrase").inputValue(), "");

      const { page: editor } = await openMobile("editor");
      await editor.getByRole("link", { name: "Sign in", exact: true }).tap();
      await unlock(editor, passphrase);
      const fetchVault = trustedLoopbackFetch(tls.cert, [origin]);
      async function reopenLogin() {
        await page.locator("#lock").tap();
        await unlock(page, passphrase);
        await saved.tap();
        await outage?.verifyLookup(page);
      }

      await verifyConcurrentEdit(page, editor, fetchVault, "iphone", 1, title);
      await reopenLogin();
      await setAndroidTarget();
      const password = await verifyConcurrentEdit(page, editor, fetchVault, "android", 2, title);
      await reopenLogin();
      testCase.diagnostic("iPhone and Android exports refused stale logins after a second profile changed the password");

      await page.getByText("iPhone Password AutoFill", { exact: true }).tap();
      await page.locator("#iphone-autofill-passphrase").fill(transferPassphrase);
      const retry = page.waitForEvent("download");
      await page.getByRole("button", { name: "Download encrypted login" }).tap();
      const latest = JSON.parse(await readFile(await (await retry).path(), "utf8"));
      assert.ok(openTransfer(latest, transferPassphrase, envelope.format).password === password);
      testCase.diagnostic("Reselecting the current login exported the updated password");

      let checks = 0;
      const lockBeforeDownload = async route => {
        if (++checks === 2) await page.locator("#lock").tap();
        await route.continue();
      };
      await expectBlockedExport(page, "iphone", "**/v1/session", lockBeforeDownload, "Vault locked.");
      assert.equal(checks, 2);
      await page.locator("#passphrase").waitFor();
      await unlock(page, passphrase);
      await saved.tap();
      await outage?.verifyLookup(page);
      await page.getByText("iPhone Password AutoFill", { exact: true }).tap();
      testCase.diagnostic("Locking during the final iPhone export check prevented the download");

      await verifySessionChange(page, fetchVault, "iphone", () => { options.iphoneAutoFill = false; },
        "This account cannot create iPhone AutoFill copies.");
      assert.equal(await page.locator("#iphone-autofill").isVisible(), false);
      await setAndroidTarget();
      await verifySessionChange(page, fetchVault, "android", () => { options.androidAutoFill = false; },
        "This account cannot create Android Autofill copies.");
      assert.equal(await page.locator("#android-autofill").isVisible(), false);
      options.iphoneAutoFill = true;
      options.androidAutoFill = true;
      await editor.getByText("iPhone Password AutoFill", { exact: true }).tap();
      await verifySessionChange(editor, fetchVault, "iphone", async () => {
        const signIn = await editor.context().newPage();
        try {
          await signIn.goto(origin + "/auth/login");
          await signIn.locator("#passphrase").waitFor();
        } finally {
          await signIn.close();
        }
      }, "Your session ended. Sign in again to unlock your vault.");
      await editor.locator("#sign-in-link").waitFor();
      assert.equal(await editor.locator("#unlocked").isVisible(), false);
      testCase.diagnostic("Withdrawal of either export permission and a changed session all blocked the download");

      await page.getByRole("button", { name: "Show password", exact: true }).tap();
      assert.equal(await page.locator("#protected-fields").getByText(password, { exact: true }).isVisible(), true);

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
      assert.match(text, /^Recovery code: OP1-[A-Za-z0-9_-]{43}$/m);
      assert.equal(await savedCopy.isEnabled(), true);
      assert.equal(await activateKit.isEnabled(), false);
      await savedCopy.check();
      assert.equal(await activateKit.isEnabled(), true);

      await page.getByRole("button", { name: "Start over" }).tap();
      await generateKit();
      await page.getByRole("button", { name: "View recovery code", exact: true }).tap();
      const code = await page.locator("#kit-code").inputValue();
      assert.match(code, /^OP1-[A-Za-z0-9_-]{43}$/);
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
      assert.deepEqual(await readRecoveryFields(), values);

      await setBackground(replacement, true);
      await replacement.clock.setSystemTime(await replacement.evaluate(() => Date.now() + 60_000));
      await setBackground(replacement, false);
      assert.equal(await replacement.locator("#passphrase-help").evaluate(details => details.open), false);
      assert.deepEqual(await readRecoveryFields(), ["", "", ""]);

      await forgot.tap();
      await fillRecoveryFields();
      await replacement.getByRole("button", { name: "Recover vault", exact: true }).tap();
      await replacement.getByText("Vault recovered. Unlock with your new passphrase.", { exact: true }).waitFor();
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
      await replacement.locator("#protected-fields").getByText(password, { exact: true }).waitFor();
      await simulateBackground(replacement);
      await replacement.getByText("Vault locked in the background.", { exact: true }).waitFor();
      assert.equal(await replacement.locator("#protected-fields dd").count(), 0);
    } finally {
      await session.detach();
    }
  });
}
