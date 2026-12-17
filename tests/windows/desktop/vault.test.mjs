import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { chromium } from "playwright";
import { prepareLauncher, requireDisposableRunner } from "./launcher-fixture.mjs";
import { accessibilityTree, activate, assertFocus, enterText, tabTo } from "../../fixtures/browser-accessibility.mjs";
import { closeHttpsServer } from "../../fixtures/oidc-issuer.ts";
import { createDesktopVaultFixture, testVaultRecovery } from "../../fixtures/desktop-vault.mjs";

const desktopLauncher = process.env.OPENPASS_TEST_DESKTOP_LAUNCHER;

test("the published Windows launcher opens Edge for the selected HTTPS loopback origin",
  { skip: process.platform !== "win32" || !desktopLauncher, timeout: 20_000 }, async () => {
    requireDisposableRunner();
    const sockets = new Set();
    const server = createServer(socket => {
      sockets.add(socket);
      socket.once("close", () => sockets.delete(socket));
      socket.on("error", () => socket.destroy());
      socket.on("readable", () => {
        const header = socket.read(5);
        if (!header) return;
        if (header[0] === 22 && header[1] === 3) server.emit("tls-client-hello");
        socket.destroy();
      });
    });
    try {
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      const origin = "https://127.0.0.1:" + server.address().port;
      // Observe the browser starting TLS without changing Windows or Edge certificate trust.
      const connection = once(server, "tls-client-hello", { signal: AbortSignal.timeout(15_000) });
      const launcher = spawn(resolve(desktopLauncher), ["--origin", origin], {
        stdio: "ignore", windowsHide: true, signal: AbortSignal.timeout(10_000),
      });
      const launch = once(launcher, "exit").then(([code]) => assert.equal(code, 0, "The launcher must exit successfully"));
      await Promise.all([launch, connection]);
    } finally {
      for (const socket of sockets) socket.destroy();
      if (server.listening) await new Promise(resolve => server.close(resolve));
    }
  });

async function selectPersonal(page, expectedState) {
  const menu = page.getByRole("button", { name: "Account menu", exact: true });
  await activate(page, menu);
  assert.equal(await page.innerText("#account-name"), "operator-synthetic");
  await activate(page, page.getByRole("button", { name: "Vaults", exact: true }));
  const picker = page.getByRole("dialog", { name: "Vaults" });
  await picker.waitFor();
  const selected = picker.locator('li [aria-current="true"]');
  assert.equal(await picker.locator("li").count(), 1);
  assert.match(await selected.innerText(), /Personal/);
  assert.equal(await picker.getByRole("button", { name: "Add vault" }).isDisabled(), true);
  await activate(page, selected);
  await picker.waitFor({ state: "hidden" });
  await assertFocus(menu);
  assert.equal(await page.innerText("#current-state"), expectedState);
  assert.equal(await page.isVisible("#unlocked"), expectedState === "Unlocked");
}

async function readCompletedKit(download, testCase) {
  const { signal } = testCase;
  const cancel = () => { void download.cancel().catch(() => {}); };
  const started = performance.now();
  signal.addEventListener("abort", cancel, { once: true });
  try {
    if (signal.aborted) cancel();
    signal.throwIfAborted();
    const path = await download.path();
    signal.throwIfAborted();
    testCase.diagnostic("Edge completed the emergency kit download in " + Math.round(performance.now() - started) + " ms");
    return await readFile(path, "utf8");
  } finally {
    signal.removeEventListener("abort", cancel);
  }
}

for (const throughLauncher of [false, true]) {
  const name = throughLauncher
    ? "Published Windows executable supports standalone recovery and sign-out"
    : "Windows Edge app supports standalone vault workflows with the keyboard";
  const skip = process.platform !== "win32" || (throughLauncher && !desktopLauncher);
  // Edge can take 60 seconds to finalize the kit after emitting the download
  // event. Keep the existing UI deadlines and allow for that separate wait.
  testVaultRecovery(name, { skip, timeout: 115_000 }, async (testCase, outage) => {
    const tempRoot = resolve(tmpdir());
    const temp = await mkdtemp(join(tempRoot, "openpass-windows-desktop-"));
    assert.equal(dirname(temp), tempRoot);
    const { origin, port, issuer, vault, fixturePin } = await createDesktopVaultFixture("windows-desktop", outage);
    const contexts = [];
    const unexpected = new Set();
    const fixtureOrigins = new Set([origin, issuer.issuer]);
    let launchApp;
    async function instrument(profile) {
      const context = await chromium.launchPersistentContext(profile, {
        channel: "msedge", headless: !throughLauncher, timeout: 12_000,
        args: ["--no-first-run", "--ignore-certificate-errors-spki-list=" + fixturePin,
          ...(throughLauncher ? [] : ["--app=" + origin + "/"])],
      });
      contexts.push(context);
      context.setDefaultTimeout(8000);
      // Keep the approved loopback redirects on Edge's native network path.
      await context.route(url => !fixtureOrigins.has(url.origin), route => {
        unexpected.add(new URL(route.request().url()).origin);
        return route.abort();
      });
      return context;
    }

    async function openApp(profile) {
      const window = launchApp ? await launchApp() : (await instrument(join(temp, profile))).pages()[0];
      assert.ok(window, "Edge should open an app window");
      await window.waitForURL(origin + "/");
      await activate(window, window.getByRole("link", { name: "Sign in", exact: true }));
      return window;
    }

    const passphraseField = page => page.getByLabel("Vault passphrase", { exact: true });
    const searchField = page => page.getByRole("searchbox", { name: "Search items", exact: true });
    async function unlock(page, passphrase, creating = false) {
      await enterText(page, passphraseField(page), passphrase);
      if (creating) await enterText(page, page.getByLabel("Repeat passphrase", { exact: true }), passphrase);
      await activate(page, page.getByRole("button", { name: creating ? "Create vault" : "Unlock", exact: true }));
      await assertFocus(searchField(page));
    }

    // The executable reuses one profile for its origin. Only app mode keeps
    // the original profile open alongside an independently signed-in peer.
    async function checkOriginalProfile(page, expectedStatus) {
      const [response] = await Promise.all([
        page.waitForResponse(r => r.url() === origin + "/v1/session" && r.request().method() === "GET"),
        page.reload(),
      ]);
      assert.equal(response.status(), expectedStatus);
      if (expectedStatus === 200) {
        await passphraseField(page).waitFor();
      } else {
        await page.getByRole("link", { name: "Sign in", exact: true }).waitFor();
        assert.equal(await passphraseField(page).isVisible(), false);
      }
      assert.equal(await page.locator("#unlocked").isVisible(), false);
      assert.equal(await page.locator("#items button, #protected-fields dd").count(), 0);
    }

    async function expectLiveStatus(page, message) {
      await page.getByRole("status").getByText(message, { exact: true }).waitFor();
      const tree = await accessibilityTree(page);
      const region = tree.find(node => node.role?.value === "status" &&
        node.properties?.some(property => property.name === "live" && property.value?.value === "polite") &&
        tree.some(child => child.parentId === node.nodeId && child.name?.value === message));
      assert.ok(region, "Edge must expose the status as a polite live announcement");
    }

    try {
      vault.listen(port, "127.0.0.1");
      await once(vault, "listening");
      testCase.diagnostic("Vault listener is ready");
      if (throughLauncher) launchApp = await prepareLauncher(testCase, desktopLauncher, origin, instrument);
      const page = await openApp("owner");
      testCase.diagnostic("Owner signed in through Edge app mode");
      const passphrase = randomBytes(24).toString("base64url");
      await unlock(page, passphrase, true);
      const title = "Windows desktop fixture";
      const details = page.getByRole("heading", { name: title, exact: true });
      await activate(page, page.getByRole("button", { name: "New item", exact: true }));
      await enterText(page, page.locator("#title"), title);
      await enterText(page, page.locator("#item-field-website"), outage.website);
      const fixturePassword = randomBytes(24).toString("base64url");
      await enterText(page, page.getByLabel("Password", { exact: true }), fixturePassword);
      await activate(page, page.getByRole("button", { name: "Save item", exact: true }));
      await assertFocus(details);
      await outage.verifyLookup(page);
      await enterText(page, searchField(page), "item outside fixture");
      await expectLiveStatus(page, "No matching items.");
      await enterText(page, searchField(page), "windows desktop");
      await expectLiveStatus(page, "1 matching item.");
      const saved = page.getByRole("button", { name: title, exact: true });
      await saved.waitFor();

      await selectPersonal(page, "Unlocked");
      await saved.waitFor();
      await activate(page, page.getByRole("button", { name: "Lock vault", exact: true }));
      await assertFocus(passphraseField(page));
      await expectLiveStatus(page, "Vault locked.");
      assert.equal(await saved.isVisible(), false);
      await selectPersonal(page, "Locked");
      await activate(page, page.getByRole("button", { name: "Unlock vault", exact: true }));
      await assertFocus(passphraseField(page));
      assert.equal(await passphraseField(page).inputValue(), "");
      assert.equal(await page.locator("#items button, #protected-fields dd").count(), 0);
      await unlock(page, passphrase);
      await saved.waitFor();
      await activate(page, page.locator("#kit-settings > summary").filter({ hasText: "Emergency kit" }));
      await enterText(page, page.locator("#kit-form").getByLabel("Current vault passphrase", { exact: true }), passphrase);
      await activate(page, page.getByRole("button", { name: "Generate emergency kit" }));
      const downloading = page.waitForEvent("download");
      await activate(page, page.getByRole("button", { name: "Download emergency kit" }));
      const kit = await downloading;
      const text = await readCompletedKit(kit, testCase);
      const code = /^Recovery code: (OP1-[A-Za-z0-9_-]{43})$/m.exec(text)?.[1];
      assert.ok(code);
      await tabTo(page, page.getByRole("checkbox", { name: "I saved this kit where I can reach it without openPass." }));
      await page.keyboard.press("Space");
      await activate(page, page.getByRole("button", { name: "Activate saved kit" }));
      await page.getByText("An emergency kit is active.", { exact: true }).waitFor();

      testCase.diagnostic("Emergency kit activated");
      if (throughLauncher) await page.close();
      const replacement = await openApp("replacement");
      if (!throughLauncher) {
        await passphraseField(replacement).waitFor();
        await checkOriginalProfile(page, 200);
      }
      await activate(replacement, replacement.locator("#passphrase-help > summary").filter({ hasText: "Forgot your vault passphrase?" }));
      const recoveryForm = replacement.locator("#recovery-form");
      const next = randomBytes(24).toString("base64url");
      await enterText(replacement, recoveryForm.getByLabel("Emergency kit code", { exact: true }), code);
      await enterText(replacement, recoveryForm.getByLabel("New vault passphrase", { exact: true }), next);
      await enterText(replacement, recoveryForm.getByLabel("Repeat new vault passphrase", { exact: true }), next);
      await activate(replacement, replacement.getByRole("button", { name: "Recover vault", exact: true }));
      await expectLiveStatus(replacement, "Vault recovered. Unlock with your new passphrase.");
      await assertFocus(passphraseField(replacement));
      if (!throughLauncher) {
        await checkOriginalProfile(page, 401);
        testCase.diagnostic("Original Edge profile stayed signed in after peer sign-in and lost access on recovery");
      }

      await enterText(replacement, passphraseField(replacement), passphrase);
      await activate(replacement, replacement.getByRole("button", { name: "Unlock", exact: true }));
      await expectLiveStatus(replacement, "Could not unlock the vault. Check your vault passphrase and try again.");
      await assertFocus(passphraseField(replacement));
      await unlock(replacement, next);
      await activate(replacement, replacement.getByRole("button", { name: title, exact: true }));
      await assertFocus(replacement.getByRole("heading", { name: title, exact: true }));
      await outage.verifyLookup(replacement);
      const passwordVisible = replacement.getByRole("button", { name: "Hide password", exact: true });
      await activate(replacement, replacement.getByRole("button", { name: "Show password", exact: true }));
      await passwordVisible.waitFor();
      assert.ok(await replacement.locator("#protected-fields dd").textContent() === fixturePassword,
        "Recovery must preserve the exact saved password");
      await activate(replacement, replacement.getByRole("button", { name: "Account menu", exact: true }));
      await activate(replacement, replacement.getByRole("button", { name: "Sign out", exact: true }));
      await expectLiveStatus(replacement, "Signed out of openPass.");
      const signIn = replacement.getByRole("link", { name: "Sign in", exact: true });
      await assertFocus(signIn);
      assert.equal(await replacement.isVisible("#current-vault"), false);
      assert.equal(await replacement.textContent("#account-name"), "");
      assert.equal(await replacement.textContent("#profile-name"), "");
      assert.equal(await replacement.locator("#protected-fields dd").count(), 0);
      assert.equal(await replacement.locator("#items button").count(), 0);
      await replacement.reload();
      await signIn.waitFor();
      assert.equal(await replacement.locator("#unlocked").isVisible(), false);
      testCase.diagnostic("Sign-out cleared the revealed password and persisted after reload");
      assert.deepEqual([...unexpected], [], "Vault app requests must stay on the standalone vault and identity provider");
    } finally {
      await Promise.all(contexts.map(context => context.close()));
      if (vault.listening) await closeHttpsServer(vault);
      await issuer.close();
      await rm(temp, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 });
    }
  });
}
