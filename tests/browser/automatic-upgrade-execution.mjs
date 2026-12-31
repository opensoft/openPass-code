import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { chromium } from "playwright";
import { openHumanVault } from "../../src/human-vault/store.ts";
import { bindApprovedUpgradeBatch, executeApprovedUpgradeAttempt } from
  "../../src/human-vault/web/automatic-upgrades.mjs";
import { createKey, openPassword, sealLogin } from "../../src/human-vault/web/crypto.mjs";

const origin = "https://example.test";
const account = "owner@example.test";
const actor = { issuer: "https://fixture.invalid", tenant: "fixture", subject: "owner" };

function sitePage(kind) {
  const settings = kind === "settings";
  return `<!doctype html><html><body>
    <label>Account <input id="account" value="${account}"></label>
    ${settings ? `<label>Current password <input id="current" type="password"></label>
      <button id="check">Check account</button>
      <label>New password <input id="candidate" type="password"></label>
      <button id="change">Change password</button>` :
    `<label>Password <input id="login-password" type="password"></label>
      <button id="login">Sign in</button>`}
    <p id="status"></p>
    <script>
      async function send(path, password, candidatePassword) {
        const response = await fetch(path, { method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ account: document.querySelector("#account").value,
            password, candidatePassword }) });
        document.querySelector("#status").dataset.result = response.ok ? "accepted" : "rejected";
      }
      ${settings ? `document.querySelector("#check").onclick = () =>
        send("/check", document.querySelector("#current").value);
      document.querySelector("#change").onclick = () =>
        send("/change", document.querySelector("#current").value,
          document.querySelector("#candidate").value);` :
    `document.querySelector("#login").onclick = () =>
        send("/signin", document.querySelector("#login-password").value);`}
    </script></body></html>`;
}

test("reviewed synthetic HTTPS form changes one account and fresh sign-in proves the candidate before vault commit",
  { timeout: 60_000 }, async t => {
    const folder = await mkdtemp(join(tmpdir(), "openpass-site-upgrade-"));
    t.after(() => rm(folder, { recursive: true, force: true }));
    const browser = await chromium.launch({ headless: true,
      ...(process.env.OPENPASS_TEST_BRAVE_PATH ?
        { executablePath: process.env.OPENPASS_TEST_BRAVE_PATH } : { channel: "chromium" }) });
    t.after(() => browser.close());
    const page = await browser.newPage();
    const vault = randomUUID();
    const item = randomUUID();
    const oldPassword = "old-synthetic-password";
    let sitePassword = oldPassword;
    const store = openHumanVault(join(folder, "vault.sqlite"));
    t.after(() => store.close());
    const { key, ...wrap } = await createKey(vault, "fixture-passphrase-0123456789");
    store.createVault(actor, vault, wrap, randomUUID());
    const website = `${origin}/account`;
    const envelope = await sealLogin(key, vault, item, 1,
      { title: "Synthetic", username: account, website, password: oldPassword });
    store.put(actor, vault, item, 0, envelope, undefined, randomUUID());
    const entry = { id: item, version: 1, envelope, archived: false, hasAttachment: false,
      summary: { type: "login", title: "Synthetic", username: account, website } };
    const adapter = { id: "reviewed-synthetic-form", version: "1", origin,
      passwordRules: { minimumLength: 16, maximumLength: 24,
        allowedCharacters: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        requiredGroups: ["abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"] } };
    const batch = bindApprovedUpgradeBatch(vault, [entry], [item], new Map([[origin, adapter]]));
    const siteRequests = [];
    await page.route(`${origin}/**`, async route => {
      const url = new URL(route.request().url());
      if (route.request().method() === "GET" && url.pathname === "/settings/password") {
        return route.fulfill({ status: 200, contentType: "text/html", body: sitePage("settings") });
      }
      if (route.request().method() === "GET" && url.pathname === "/login") {
        return route.fulfill({ status: 200, contentType: "text/html", body: sitePage("login") });
      }
      if (route.request().method() !== "POST" ||
          !["/check", "/change", "/signin"].includes(url.pathname)) {
        return route.fulfill({ status: 404, body: "" });
      }
      const { account: submittedAccount, password, candidatePassword } = route.request().postDataJSON();
      siteRequests.push(url.pathname);
      const accepted = submittedAccount === account && password === sitePassword;
      if (accepted && url.pathname === "/change" &&
          typeof candidatePassword === "string" && candidatePassword.length === 24) {
        sitePassword = candidatePassword;
      }
      return route.fulfill({ status: accepted ? 200 : 403, body: "" });
    });
    await page.goto(`${origin}/settings/password`);
    const status = async () => {
      await page.locator("#status[data-result]").waitFor({ state: "attached" });
      return page.locator("#status").getAttribute("data-result");
    };
    const site = {
      observe: async () => page.evaluate(() => ({ documentUrl: location.href,
        account: document.querySelector("#account").value })),
      checkAccount: async ({ account: selected, password }) => {
        assert.equal(selected, account);
        await page.locator("#current").fill(password);
        await page.locator("#check").click();
        return { verified: await status() === "accepted", account: selected };
      },
      submitChange: async ({ account: selected, previousPassword, candidatePassword }) => {
        assert.equal(selected, account);
        await page.locator("#current").fill(previousPassword);
        await page.locator("#candidate").fill(candidatePassword);
        await page.locator("#status").evaluate(node => delete node.dataset.result);
        await page.locator("#change").click();
        const accepted = await status() === "accepted";
        await page.goto(`${origin}/login`);
        return { accepted, account: selected };
      },
      verifyOutcome: async ({ account: selected, candidatePassword }) => {
        assert.equal(selected, account);
        await page.locator("#login-password").fill(candidatePassword);
        await page.locator("#login").click();
        return { accepted: await status() === "accepted", account: selected };
      },
    };
    const result = await executeApprovedUpgradeAttempt({ batch, id: item, entry, vaultId: vault,
      adapter, currentOrigin: origin, key, active: () => true,
      readEntry: async () => ({ ...store.latest(actor, vault).find(row => row.id === item),
        summary: entry.summary }),
      readPending: async () => store.pendingUpgrade(actor, vault, randomUUID()),
      begin: async ({ item: selected, expectedVersion, sealed }) =>
        store.beginUpgrade(actor, vault, selected, expectedVersion, sealed, randomUUID()),
      replace: async ({ attempt, expectedStateVersion, sealed }) =>
        store.replaceUpgrade(actor, vault, attempt, expectedStateVersion, sealed, randomUUID()),
      promote: async ({ attempt, expectedStateVersion, item: selected, expectedVersion,
        envelope: replacement }) => store.promoteUpgrade(actor, vault, attempt, expectedStateVersion,
        { item: selected, expectedVersion, envelope: replacement }, randomUUID()),
      site });
    assert.deepEqual(siteRequests, ["/check", "/change", "/signin"]);
    assert.deepEqual(result, { status: "updated", item, version: 2, previousVersion: 1, vaultId: vault, origin, account });
    assert.equal(store.pendingUpgrade(actor, vault, randomUUID()), null);
    assert.equal(await openPassword(key, vault, item, store.history(actor, vault, item)[0]), sitePassword);
    assert.notEqual(sitePassword, oldPassword);
  });
