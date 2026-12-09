import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "playwright";
import { createVaultServer } from "../../../src/human-vault/server.ts";
import { accessibilityTree, activate, assertFocus, enterText, tabTo } from "../../fixtures/browser-accessibility.mjs";
import { createIdentityFixture } from "../../fixtures/identity.ts";
import { reservePort } from "../../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../../fixtures/oidc-issuer.ts";

const desktopLauncher = process.env.OPENPASS_TEST_DESKTOP_LAUNCHER;
const speechProbePath = process.env.OPENPASS_NVDA_RECEIPT;
const chromiumTab = process.env.OPENPASS_TEST_CHROMIUM_TAB === "1";
const clientName = chromiumTab ? "Chromium tab" : "Windows Edge app";

async function hear(marker, action) {
  const count = async () => {
    const receipt = await readFile(speechProbePath, "utf8");
    return receipt.split(/\r?\n/).filter(line => line === marker).length;
  };
  const before = speechProbePath ? await count() : 0;
  await action();
  if (!speechProbePath) return;
  for (let attempt = 0; attempt < 40; attempt++) {
    if (await count() > before) return;
    await delay(200);
  }
  assert.fail("NVDA did not queue the expected speech marker: " + marker);
}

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

test(clientName + " supports standalone vault workflows with the keyboard",
  { skip: process.platform !== "win32", timeout: speechProbePath ? 120_000 : 55_000 }, async testCase => {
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
    async function openApp(profile) {
      const context = await chromium.launchPersistentContext(join(temp, profile), {
        channel: chromiumTab ? "chromium" : "msedge", headless: !speechProbePath, timeout: 12_000,
        args: ["--no-first-run", "--ignore-certificate-errors-spki-list=" + fixturePin,
          ...(chromiumTab ? [] : ["--app=" + origin + "/"]),
          ...(speechProbePath ? ["--force-renderer-accessibility"] : [])],
      });
      contexts.push(context);
      context.setDefaultTimeout(8000);
      await context.route("**/*", route => {
        const target = new URL(route.request().url());
        if (fixtureOrigins.has(target.origin)) return route.continue();
        unexpected.add(target.origin);
        return route.abort();
      });
      const [window] = context.pages();
      assert.ok(window, clientName + " should open a page");
      if (chromiumTab) await window.goto(origin + "/");
      else await window.waitForURL(origin + "/");
      const signIn = window.getByRole("link", { name: "Sign in", exact: true });
      if (chromiumTab && speechProbePath) {
        await signIn.waitFor();
        await window.bringToFront();
        await window.waitForFunction(() => document.hasFocus());
        testCase.diagnostic("The regular Chromium tab had focus before the sign-in announcement check");
      }
      await hear("sign-in", () => tabTo(window, signIn));
      await activate(window, signIn);
      if (speechProbePath) {
        await window.locator("#passphrase").waitFor();
        await window.bringToFront();
        assert.ok(await window.evaluate(() => document.hasFocus()), clientName + " vault must have Windows focus after sign-in");
      }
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
      assert.ok(region, clientName + " must expose the status as a polite live announcement");
    }

    try {
      vault.listen(port, "127.0.0.1");
      await once(vault, "listening");
      testCase.diagnostic("Vault listener is ready");
      const page = await openApp("owner");
      if (chromiumTab) {
        const devtools = await page.context().newCDPSession(page);
        try {
          const { product } = await devtools.send("Browser.getVersion");
          testCase.diagnostic(product + " regular web tab");
        } finally {
          await devtools.detach();
        }
      }
      testCase.diagnostic("Owner signed in through " + clientName);
      const passphrase = speechProbePath ? "nvda-fixture-vault-passphrase" : randomBytes(24).toString("base64url");
      await unlock(page, passphrase, true);
      const title = "Windows desktop fixture";
      const details = page.getByRole("heading", { name: title, exact: true });
      const add = page.getByRole("button", { name: "New item", exact: true });
      await hear("new-item", () => speechProbePath ? add.focus() : tabTo(page, add));
      await activate(page, add);
      await enterText(page, page.locator("#title"), title);
      const fixturePassword = speechProbePath ? "nvda-fixture-protected-password" : randomBytes(24).toString("base64url");
      await enterText(page, page.getByLabel("Password", { exact: true }), fixturePassword);
      await hear("saved-login", () => activate(page, page.getByRole("button", { name: "Save item", exact: true })));
      await assertFocus(details);
      if (chromiumTab) await hear("no-search-results", () => enterText(page, searchField(page), "item outside fixture"));
      else await enterText(page, searchField(page), "item outside fixture");
      await expectLiveStatus(page, "No matching items.");
      await hear("search-results", () => enterText(page, searchField(page), "windows desktop"));
      await expectLiveStatus(page, "1 matching item.");
      const saved = page.getByRole("button", { name: title, exact: true });
      await saved.waitFor();

      await hear("locked", () => activate(page, page.getByRole("button", { name: "Lock vault", exact: true })));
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
      const replacement = await openApp("replacement");
      await activate(replacement, replacement.locator("#passphrase-help > summary").filter({ hasText: "Forgot your vault passphrase?" }));
      const recoveryForm = replacement.locator("#recovery-form");
      const next = randomBytes(24).toString("base64url");
      await enterText(replacement, recoveryForm.getByLabel("Emergency kit code", { exact: true }), code);
      await enterText(replacement, recoveryForm.getByLabel("New vault passphrase", { exact: true }), next);
      await enterText(replacement, recoveryForm.getByLabel("Repeat new vault passphrase", { exact: true }), next);
      const recover = () => activate(replacement, replacement.getByRole("button", { name: "Recover vault", exact: true }));
      if (chromiumTab) await hear("recovered", recover);
      else await recover();
      await expectLiveStatus(replacement, "Vault recovered. Unlock with your new passphrase.");
      await assertFocus(passphraseField(replacement));

      await enterText(replacement, passphraseField(replacement), passphrase);
      await hear("unlock-error", () => activate(replacement, replacement.getByRole("button", { name: "Unlock", exact: true })));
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
      if (speechProbePath) {
        assert.ok(!(await readFile(speechProbePath, "utf8")).split(/\r?\n/).includes("protected-value"),
          "NVDA must not queue a full synthetic protected value");
      }
      if (chromiumTab) {
        await activate(replacement, replacement.getByRole("button", { name: "Sign out", exact: true }));
        const signIn = replacement.getByRole("link", { name: "Sign in", exact: true });
        await signIn.waitFor();
        await replacement.reload();
        await signIn.waitFor();
        assert.equal(await passwordVisible.isVisible(), false);
        testCase.diagnostic("Sign-out persisted after reloading the standalone Chromium tab");
      }
      assert.deepEqual([...unexpected], [], "Vault app requests must stay on the standalone vault and identity provider");
    } finally {
      await Promise.all(contexts.map(context => context.close()));
      if (vault.listening) await closeHttpsServer(vault);
      await issuer.close();
      await rm(temp, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 });
    }
  });
