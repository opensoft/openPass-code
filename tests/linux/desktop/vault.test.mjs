import assert from "node:assert/strict";
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { execFile } from "node:child_process";
import { once } from "node:events";
import { lstat, mkdir, mkdtemp, readFile, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { chromium } from "playwright";
import { createVaultServer } from "../../../src/human-vault/server.ts";
import { createIdentityFixture } from "../../fixtures/identity.ts";
import { reservePort } from "../../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../../fixtures/oidc-issuer.ts";

const launcher = fileURLToPath(new URL("../../../desktop/linux/openpass-desktop.mjs", import.meta.url));
const exec = promisify(execFile);

async function devToolsPort(profile) {
  for (let attempt = 0; attempt < 100; attempt++) {
    const data = await readFile(join(profile, "DevToolsActivePort"), "utf8").catch(error => {
      if (error.code !== "ENOENT") throw error;
      return "";
    });
    if (data.includes("\n")) return Number(data.split("\n")[0]);
    await delay(100);
  }
  assert.fail("The launched Chromium app did not start");
}

test("Linux desktop launches the standalone vault with an isolated profile",
  { skip: process.platform !== "linux", timeout: 90_000 }, async t => {
    const tempRoot = resolve(tmpdir());
    const temp = await mkdtemp(join(tempRoot, "openpass-linux-desktop-"));
    assert.equal(dirname(temp), tempRoot);

    const [port, tls, keys] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
    const origin = "https://127.0.0.1:" + port;
    const issuer = await startOidcIssuer(tls, origin + "/auth/callback", keys);
    const vault = createVaultServer({
      origin, tls, dbPath: ":memory:", oidc: issuer, jwks: keys.operatorJwks,
      accounts: [{ subject: keys.ids.operatorSubject, tenant: "linux-desktop" }],
      oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
    });
    const spki = new X509Certificate(tls.cert).publicKey.export({ format: "der", type: "spki" });
    const fixturePin = createHash("sha256").update(spki).digest("base64");
    const browsers = [];
    const argsPath = join(temp, "browser-args");
    const env = {
      ...process.env,
      OPENPASS_FIXTURE_CHROMIUM: chromium.executablePath(),
      OPENPASS_FIXTURE_SPKI: fixturePin, OPENPASS_FIXTURE_ARGS: argsPath,
    };
    const expectedDigest = createHash("sha256").update(origin + "/").digest("hex");
    const profileFor = state => join(state, "openpass", "desktop", "profiles", expectedDigest);
    const runLauncher = state => exec(launcher, ["--origin", origin], {
      env: { ...env, XDG_STATE_HOME: state }, timeout: 8000,
    });
    async function launch(state) {
      await runLauncher(state);
      const profile = profileFor(state);
      const browser = await chromium.connectOverCDP("http://127.0.0.1:" + await devToolsPort(profile));
      browsers.push(browser);
      const args = (await readFile(argsPath, "utf8")).trimEnd().split("\n");
      assert.deepEqual(args, ["--user-data-dir=" + profile, "--no-first-run", "--app=" + origin + "/"]);
      const details = await lstat(profile);
      assert.equal(details.uid, process.getuid());
      assert.equal(details.mode & 0o077, 0);
      const [context] = browser.contexts();
      const [window] = context.pages();
      assert.ok(window, "The launcher must open an app window");
      await window.waitForURL(origin + "/", { timeout: 10_000 });
      return window;
    }
    try {
      for (const invalid of [
        "http://127.0.0.1:8443", "https://example.test", "https://127.1:8443",
        "https://127.0.0.1:0", "https://user@127.0.0.1:8443",
        "https://127.0.0.1:8443/admin", "https://127.0.0.1:8443?query", "https://127.0.0.1:8443/#fragment",
      ]) {
        await assert.rejects(exec(launcher, ["--origin", invalid], { env, timeout: 4000 }),
          { code: 1, stderr: /canonical HTTPS loopback/ });
      }
      const publicState = join(temp, "public-profile");
      await mkdir(profileFor(publicState), { recursive: true, mode: 0o755 });
      await assert.rejects(runLauncher(publicState), { code: 1, stderr: /private directory/ });
      const linkedState = join(temp, "linked-profile");
      await mkdir(dirname(profileFor(linkedState)), { recursive: true, mode: 0o700 });
      await symlink(profileFor(publicState), profileFor(linkedState), "dir");
      await assert.rejects(runLauncher(linkedState), { code: 1, stderr: /private directory/ });
      await assert.rejects(readFile(argsPath, "utf8"), { code: "ENOENT" });
      t.diagnostic("Unsafe launch addresses and profiles were refused before starting Chromium");

      vault.listen(port, "127.0.0.1");
      await once(vault, "listening");
      const page = await launch(join(temp, "owner"));
      const signIn = window => window.getByRole("link", { name: "Sign in", exact: true }).click();
      const passphrase = randomBytes(24).toString("base64url");
      const newPassphrase = randomBytes(24).toString("base64url");
      const password = randomBytes(24).toString("base64url");
      const title = "Linux desktop fixture";
      const passphraseInput = window => window.getByLabel("Vault passphrase", { exact: true });
      const login = window => window.getByRole("button", { name: title, exact: true });
      async function unlock(window, value) {
        await passphraseInput(window).fill(value);
        await window.getByRole("button", { name: "Unlock", exact: true }).click();
      }

      await signIn(page);
      await passphraseInput(page).fill(passphrase);
      await page.getByLabel("Repeat passphrase", { exact: true }).fill(passphrase);
      await page.getByRole("button", { name: "Create vault", exact: true }).click();
      await page.getByRole("button", { name: "New item", exact: true }).click();
      await page.locator("#title").fill(title);
      await page.getByLabel("Password", { exact: true }).fill(password);
      await page.getByRole("button", { name: "Save item", exact: true }).click();
      const search = page.getByRole("searchbox", { name: "Search items" });
      await search.fill("not the fixture");
      await page.getByText("No matching items.", { exact: true }).waitFor();
      await search.fill("Linux desktop");
      await login(page).waitFor();
      await page.getByRole("button", { name: "Lock vault", exact: true }).click();
      await passphraseInput(page).waitFor();
      assert.equal(await login(page).isVisible(), false);
      await unlock(page, passphrase);
      await login(page).waitFor();
      t.diagnostic("The Linux app signed in, saved and found the login, locked, and unlocked independently");

      await page.locator("#kit-settings > summary").click();
      await page.locator("#kit-form").getByLabel("Current vault passphrase", { exact: true }).fill(passphrase);
      await page.getByRole("button", { name: "Generate emergency kit" }).click();
      const downloading = page.waitForEvent("download");
      await page.getByRole("button", { name: "Download emergency kit" }).click();
      const code = /^Recovery code: (OP1-[A-Za-z0-9_-]{43})$/m.exec(
        await readFile(await (await downloading).path(), "utf8"),
      )?.[1];
      assert.ok(code);
      await page.getByRole("checkbox", { name: "I saved this kit where I can reach it without openPass." }).check();
      await page.getByRole("button", { name: "Activate saved kit" }).click();
      await page.getByText("An emergency kit is active.", { exact: true }).waitFor();

      const replacement = await launch(join(temp, "replacement"));
      await signIn(replacement);
      await replacement.locator("#passphrase-help > summary").click();
      const recovery = replacement.locator("#recovery-form");
      await recovery.getByLabel("Emergency kit code", { exact: true }).fill(code);
      await recovery.getByLabel("New vault passphrase", { exact: true }).fill(newPassphrase);
      await recovery.getByLabel("Repeat new vault passphrase", { exact: true }).fill(newPassphrase);
      await replacement.getByRole("button", { name: "Recover vault", exact: true }).click();
      await replacement.getByText("Vault recovered. Unlock with your new passphrase.", { exact: true }).waitFor();
      await unlock(replacement, passphrase);
      await replacement.getByText("Could not unlock the vault. Check your vault passphrase and try again.", { exact: true }).waitFor();
      await unlock(replacement, newPassphrase);
      await login(replacement).click();
      await replacement.getByRole("button", { name: "Show password", exact: true }).click();
      await replacement.getByRole("button", { name: "Hide password", exact: true }).waitFor();
      assert.ok(await replacement.locator("#protected-fields dd").textContent() === password,
        "Recovery must preserve the exact saved password");
      await replacement.getByRole("button", { name: "Sign out", exact: true }).click();
      await replacement.getByRole("link", { name: "Sign in", exact: true }).waitFor();
      await replacement.reload();
      await replacement.getByRole("link", { name: "Sign in", exact: true }).waitFor();
      t.diagnostic("Fresh-profile recovery preserved the exact saved login and sign-out survived a reload");
    } finally {
      for (const browser of browsers) {
        const session = await browser.newBrowserCDPSession();
        await session.send("Browser.close");
        await browser.close();
      }
      if (vault.listening) await closeHttpsServer(vault);
      await issuer.close();
      await rm(temp, { recursive: true, force: true, maxRetries: 6, retryDelay: 100 });
    }
  });
