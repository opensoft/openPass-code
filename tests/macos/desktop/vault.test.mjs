import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { execFile, spawn } from "node:child_process";
import { once } from "node:events";
import { lstat, mkdir, mkdtemp, readFile, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { chromium } from "playwright";
import { closeHttpsServer } from "../../fixtures/oidc-issuer.ts";
import { createDesktopVaultFixture } from "../../fixtures/desktop-vault.mjs";

const launcher = fileURLToPath(new URL("../../../dist/macos/openPass.app/Contents/MacOS/openPass", import.meta.url));
const exec = promisify(execFile);
const visibleWindowProbe = fileURLToPath(new URL("./visible-window.swift", import.meta.url));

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

test("macOS desktop launches the standalone vault with an isolated profile",
  { skip: process.platform !== "darwin", timeout: 90_000 }, async t => {
    const tempRoot = resolve(tmpdir());
    const temp = await mkdtemp(join(tempRoot, "openpass-macos-desktop-"));
    assert.equal(dirname(temp), tempRoot);

    const { origin, port, issuer, vault, fixturePin } = await createDesktopVaultFixture("macos-desktop");
    const browsers = [];
    const argsPath = join(temp, "browser-args");
    const env = {
      ...process.env,
      OPENPASS_FIXTURE_CHROMIUM: chromium.executablePath(),
      OPENPASS_FIXTURE_SPKI: fixturePin, OPENPASS_FIXTURE_ARGS: argsPath,
    };
    const expectedDigest = createHash("sha256").update(origin + "/").digest("hex");
    const profileFor = state => join(state, "Library", "Application Support", "openPass", "Desktop", "Profiles", expectedDigest);
    const runLauncher = state => exec(launcher, ["--cli", "--origin", origin], {
      env: { ...env, HOME: state }, timeout: 8000,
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
        await assert.rejects(exec(launcher, ["--cli", "--origin", invalid], { env, timeout: 4000 }),
          { code: 1, stderr: /canonical HTTPS loopback/ });
      }
      const publicState = join(temp, "public-profile");
      await mkdir(profileFor(publicState), { recursive: true, mode: 0o755 });
      await assert.rejects(runLauncher(publicState), { code: 1, stderr: /private directory/ });
      const target = join(temp, "private-profile");
      await mkdir(profileFor(target), { recursive: true, mode: 0o700 });
      const linkedState = join(temp, "linked-profile");
      await mkdir(dirname(profileFor(linkedState)), { recursive: true, mode: 0o700 });
      await symlink(profileFor(target), profileFor(linkedState), "dir");
      await assert.rejects(runLauncher(linkedState), { code: 1, stderr: /private directory/ });
      await assert.rejects(readFile(argsPath, "utf8"), { code: "ENOENT" });
      t.diagnostic("Unsafe launch addresses and profiles were refused before starting Chromium");

      const alertProcess = spawn(launcher, ["--origin", "https://example.test"], { env, stdio: "ignore" });
      const alertExited = once(alertProcess, "exit");
      try {
        assert.ok(alertProcess.pid, "The graphical launcher must start");
        await exec("/usr/bin/xcrun", ["swift", visibleWindowProbe, String(alertProcess.pid)], { timeout: 20_000 });
      } finally {
        alertProcess.kill();
        await alertExited;
      }
      await assert.rejects(readFile(argsPath, "utf8"), { code: "ENOENT" });
      t.diagnostic("The graphical launch failure displayed a window without starting Chromium");

      vault.listen(port, "127.0.0.1");
      await once(vault, "listening");
      const page = await launch(join(temp, "owner"));
      const signIn = window => window.getByRole("link", { name: "Sign in", exact: true }).click();
      const passphrase = randomBytes(24).toString("base64url");
      const newPassphrase = randomBytes(24).toString("base64url");
      const password = randomBytes(24).toString("base64url");
      const title = "macOS desktop fixture";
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
      await page.locator("#empty-results").filter({ hasText: /^No matching items\.$/ }).waitFor();
      await search.fill("macOS desktop");
      await login(page).waitFor();
      await page.getByRole("button", { name: "Lock vault", exact: true }).click();
      await passphraseInput(page).waitFor();
      assert.equal(await login(page).isVisible(), false);
      await unlock(page, passphrase);
      await login(page).waitFor();
      t.diagnostic("The macOS app signed in, saved and found the login, locked, and unlocked independently");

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
