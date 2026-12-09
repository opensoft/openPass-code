import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, realpath, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { chromium } from "playwright";
import { createVaultServer } from "../../../src/human-vault/server.ts";
import { accessibilityTree, activate, assertFocus, enterText, tabTo } from "../../fixtures/browser-accessibility.mjs";
import { createIdentityFixture } from "../../fixtures/identity.ts";
import { reservePort } from "../../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../../fixtures/oidc-issuer.ts";

const desktopLauncher = process.env.OPENPASS_TEST_DESKTOP_LAUNCHER;
const throughLauncher = process.env.OPENPASS_TEST_DESKTOP_THROUGH_LAUNCHER === "1";

test("the published Windows launcher opens Edge for the selected HTTPS loopback origin",
  { skip: process.platform !== "win32" || !desktopLauncher, timeout: 20_000 }, async () => {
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

test("Windows Edge app supports standalone vault workflows with the keyboard",
  { skip: process.platform !== "win32", timeout: 55_000 }, async testCase => {
    const tempRoot = resolve(tmpdir());
    const temp = await mkdtemp(join(tempRoot, "openpass-windows-desktop-"));
    assert.equal(dirname(temp), tempRoot);
    const [port, tls, keys] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
    const origin = "https://127.0.0.1:" + port;
    const issuer = await startOidcIssuer(tls, origin + "/auth/callback", keys);
    const vault = createVaultServer({
      origin, tls, dbPath: ":memory:", oidc: issuer, jwks: keys.operatorJwks,
      accounts: [{ subject: keys.ids.operatorSubject, tenant: "windows-desktop" }],
      oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
    });
    const spki = new X509Certificate(tls.cert).publicKey.export({ format: "der", type: "spki" });
    const fixturePin = createHash("sha256").update(spki).digest("base64");
    const contexts = [];
    const unexpected = new Set();
    const fixtureOrigins = new Set([origin, issuer.issuer]);
    let launcherProfile;
    let launcherContext;
    const observed = [];

    async function instrumentEdge(profile, appMode) {
      const context = await chromium.launchPersistentContext(profile, {
        channel: "msedge", headless: appMode, timeout: 12_000, ignoreHTTPSErrors: throughLauncher,
        args: ["--no-first-run", "--ignore-certificate-errors-spki-list=" + fixturePin,
          ...(appMode ? ["--app=" + origin + "/"] : [])],
      });
      contexts.push(context);
      context.setDefaultTimeout(8000);
      context.on("response", response => {
        if (!response.request().isNavigationRequest()) return;
        const target = new URL(response.url());
        if (fixtureOrigins.has(target.origin)) {
          observed.push([target.origin === origin ? "vault" : "provider", target.pathname, response.status()]);
        }
      });
      context.on("requestfailed", request => {
        if (!request.isNavigationRequest()) return;
        const target = new URL(request.url());
        if (fixtureOrigins.has(target.origin)) {
          observed.push([target.origin === origin ? "vault" : "provider", target.pathname, request.failure()?.errorText]);
        }
      });
      await context.route("**/*", route => {
        const target = new URL(route.request().url()).origin;
        if (fixtureOrigins.has(target.origin)) return route.continue();
        unexpected.add(target.origin);
        return route.abort();
      });
      return context;
    }

    async function windowId(context, page) {
      const session = await context.newCDPSession(page);
      try {
        return (await session.send("Browser.getWindowForTarget")).windowId;
      } finally {
        await session.detach();
      }
    }

    async function openThroughExecutable() {
      assert.ok(desktopLauncher && process.env.LOCALAPPDATA && process.env.GITHUB_ACTIONS === "true",
        "Test the published executable only on the disposable Windows runner");
      if (!launcherContext) {
        const name = createHash("sha256").update(origin + "/").digest("hex").toUpperCase();
        const candidate = resolve(process.env.LOCALAPPDATA, "openPass", "Desktop", "Profiles", name);
        assert.equal(existsSync(candidate), false, "The disposable Edge profile must be new");
        launcherProfile = candidate;
        launcherContext = await instrumentEdge(launcherProfile, false);
      } else {
        await launcherContext.clearCookies();
      }
      const [initial] = launcherContext.pages();
      assert.ok(initial);
      const opened = launcherContext.waitForEvent("page");
      const launcher = spawn(resolve(desktopLauncher), ["--origin", origin], {
        stdio: "ignore", windowsHide: true, signal: AbortSignal.timeout(10_000),
      });
      const launch = once(launcher, "exit").then(([code]) => assert.equal(code, 0, "The launcher must exit successfully"));
      const [window] = await Promise.all([opened, launch]);
      await window.waitForURL(origin + "/");
      assert.notEqual(await windowId(launcherContext, window), await windowId(launcherContext, initial),
        "The executable must open the vault in a separate Edge window");
      testCase.diagnostic("Published launcher opened a distinct Edge app window at the pinned TLS fixture");
      return window;
    }

    async function openApp(profile) {
      const window = throughLauncher ? await openThroughExecutable() : (await instrumentEdge(join(temp, profile), true)).pages()[0];
      assert.ok(window, "Edge should open an app window");
      await window.waitForURL(origin + "/");
      if (throughLauncher && !(await window.getByRole("link", { name: "Sign in", exact: true }).isVisible())) {
        // The app window can start its initial TLS request before the test controller attaches.
        await window.reload();
      }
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
      const page = await openApp("owner");
      testCase.diagnostic("Owner signed in through Edge app mode");
      const passphrase = randomBytes(24).toString("base64url");
      await unlock(page, passphrase, true);
      const title = "Windows desktop fixture";
      const details = page.getByRole("heading", { name: title, exact: true });
      await activate(page, page.getByRole("button", { name: "New item", exact: true }));
      await enterText(page, page.locator("#title"), title);
      const fixturePassword = randomBytes(24).toString("base64url");
      await enterText(page, page.getByLabel("Password", { exact: true }), fixturePassword);
      await activate(page, page.getByRole("button", { name: "Save item", exact: true }));
      await assertFocus(details);
      await enterText(page, searchField(page), "item outside fixture");
      await expectLiveStatus(page, "No matching items.");
      await enterText(page, searchField(page), "windows desktop");
      await expectLiveStatus(page, "1 matching item.");
      const saved = page.getByRole("button", { name: title, exact: true });
      await saved.waitFor();

      await activate(page, page.getByRole("button", { name: "Lock vault", exact: true }));
      await assertFocus(passphraseField(page));
      await expectLiveStatus(page, "Vault locked.");
      assert.equal(await saved.isVisible(), false);
      await unlock(page, passphrase);
      await saved.waitFor();
      await activate(page, page.locator("#kit-settings > summary").filter({ hasText: "Emergency kit" }));
      await enterText(page, page.locator("#kit-form").getByLabel("Current vault passphrase", { exact: true }), passphrase);
      await activate(page, page.getByRole("button", { name: "Generate emergency kit" }));
      const downloading = page.waitForEvent("download");
      await activate(page, page.getByRole("button", { name: "Download emergency kit" }));
      const kit = await downloading;
      const text = await readFile(await kit.path(), "utf8");
      const code = /^Recovery code: (OP1-[A-Za-z0-9_-]{43})$/m.exec(text)?.[1];
      assert.ok(code);
      await tabTo(page, page.getByRole("checkbox", { name: "I saved this kit where I can reach it without openPass." }));
      await page.keyboard.press("Space");
      await activate(page, page.getByRole("button", { name: "Activate saved kit" }));
      await page.getByText("An emergency kit is active.", { exact: true }).waitFor();

      testCase.diagnostic("Emergency kit activated");
      if (throughLauncher) await page.close();
      const replacement = await openApp("replacement");
      await activate(replacement, replacement.locator("#passphrase-help > summary").filter({ hasText: "Forgot your vault passphrase?" }));
      const recoveryForm = replacement.locator("#recovery-form");
      const next = randomBytes(24).toString("base64url");
      await enterText(replacement, recoveryForm.getByLabel("Emergency kit code", { exact: true }), code);
      await enterText(replacement, recoveryForm.getByLabel("New vault passphrase", { exact: true }), next);
      await enterText(replacement, recoveryForm.getByLabel("Repeat new vault passphrase", { exact: true }), next);
      await activate(replacement, replacement.getByRole("button", { name: "Recover vault", exact: true }));
      await expectLiveStatus(replacement, "Vault recovered. Unlock with your new passphrase.");
      await assertFocus(passphraseField(replacement));

      await enterText(replacement, passphraseField(replacement), passphrase);
      await activate(replacement, replacement.getByRole("button", { name: "Unlock", exact: true }));
      await expectLiveStatus(replacement, "Could not unlock the vault. Check your vault passphrase and try again.");
      await assertFocus(passphraseField(replacement));
      await unlock(replacement, next);
      await activate(replacement, replacement.getByRole("button", { name: title, exact: true }));
      await assertFocus(replacement.getByRole("heading", { name: title, exact: true }));
      const passwordVisible = replacement.getByRole("button", { name: "Hide password", exact: true });
      await activate(replacement, replacement.getByRole("button", { name: "Show password", exact: true }));
      await passwordVisible.waitFor();
      assert.ok(await replacement.locator("#protected-fields dd").textContent() === fixturePassword,
        "Recovery must preserve the exact saved password");
      await activate(replacement, replacement.getByRole("button", { name: "Sign out", exact: true }));
      await replacement.getByText("Signed out of openPass.", { exact: true }).waitFor();
      await replacement.reload();
      await replacement.getByRole("link", { name: "Sign in", exact: true }).waitFor();
      testCase.diagnostic("Standalone sign-in, save, search, lock, recovery, exact readback, and sign-out passed");
      assert.deepEqual([...unexpected], [], "Vault app requests must stay on the standalone vault and identity provider");
    } catch (error) {
      testCase.diagnostic("Fixture navigation (paths and statuses only): " + JSON.stringify(observed));
      throw error;
    } finally {
      await Promise.all(contexts.map(context => context.close()));
      if (launcherProfile && existsSync(launcherProfile)) {
        const physical = await realpath(launcherProfile);
        assert.equal(physical.toLowerCase(), launcherProfile.toLowerCase(),
          "Only remove the disposable profile at its resolved Windows path");
        await rm(physical, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
      }
      if (vault.listening) await closeHttpsServer(vault);
      await issuer.close();
      await rm(temp, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 });
    }
  });
