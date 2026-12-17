import assert from "node:assert/strict";
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { test } from "node:test";
import { chromium } from "playwright";
import { vaultListener } from "../../src/human-vault/qa-profile.ts";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls } from "../fixtures/oidc-issuer.ts";

const origin = "https://vault.qa.example.test";
const issuer = "https://login.qa.example.test/realms/example";
const clientId = "vault-qa";
const oidc = { issuer, clientId, authorizationEndpoint: issuer + "/protocol/openid-connect/auth",
  tokenEndpoint: issuer + "/protocol/openid-connect/token" };
const extensionId = "ab".repeat(16);

function providerFixture(identities) {
  const state = { allowed: false, nonce: "", grants: [] };
  let current;
  async function exchange(url, init) {
    assert.equal(String(url), oidc.tokenEndpoint);
    const form = new URLSearchParams(init.body);
    assert.equal(form.get("client_id"), clientId);
    const grant = form.get("grant_type");
    state.grants.push(grant);
    const initial = grant === "authorization_code";
    if (!initial) {
      assert.equal(grant, "refresh_token");
      assert.ok(current && current === form.get("refresh_token"));
    }
    if (!state.allowed) return Response.json({}, { status: 400 });
    current = randomBytes(24).toString("base64url");
    return Response.json({
      id_token: await identities.signOperator({ iss: issuer, aud: clientId,
        ...(initial && { nonce: state.nonce, preferred_username: "QA operator" }) }),
      refresh_token: current,
    });
  }
  async function routeRequest(route) {
    const url = new URL(route.request().url());
    if (url.origin === origin) return route.continue();
    if (url.origin + url.pathname !== oidc.authorizationEndpoint) {
      state.unexpected = true;
      return route.abort();
    }
    assert.equal(url.searchParams.get("redirect_uri"), origin + "/auth/callback");
    assert.equal(url.searchParams.get("code_challenge_method"), "S256");
    state.nonce = url.searchParams.get("nonce");
    const correlation = encodeURIComponent(url.searchParams.get("state"));
    return route.fulfill({ status: 200, contentType: "text/html",
      body: '<a href="' + origin + '/auth/callback?code=fixture&amp;state=' + correlation + '">Test operator</a>' });
  }
  return { state, exchange, routeRequest };
}

async function signIn(page) {
  await page.locator("#sign-in-link").click();
  await page.getByRole("link", { name: "Test operator" }).click();
}

async function sessionStatus(page) {
  return page.evaluate(async () => (await fetch("/v1/session", { cache: "no-store" })).status);
}

test("QA renewal leaves an idle vault locked and provider revocation ends an active session", { timeout: 60_000 }, async t => {
  let now = Date.now();
  const clock = () => now;
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture(clock)]);
  const config = { origin, extensionId, listenAddress: "127.0.0.1", listenPort: port };
  const { qa } = vaultListener({ ...config, oidc }, { ...config, issuer, clientId, renew: true }, "1");
  const provider = providerFixture(identities);
  const vault = createVaultServer({ origin, oidc, qa, tls, clock, dbPath: ":memory:", jwks: identities.operatorJwks,
    accounts: [{ subject: identities.ids.operatorSubject, tenant: "qa-test" }], oidcFetch: provider.exchange });
  vault.listen(port, "127.0.0.1");
  await once(vault, "listening");
  t.after(() => closeHttpsServer(vault));

  const spki = new X509Certificate(tls.cert).publicKey.export({ format: "der", type: "spki" });
  const brave = process.env.OPENPASS_TEST_BRAVE_PATH;
  const browser = await chromium.launch({ headless: true, ...(brave ? { executablePath: brave } : { channel: "chromium" }),
    args: ["--disable-background-networking", "--no-proxy-server",
      "--host-resolver-rules=MAP vault.qa.example.test:443 127.0.0.1:" + port + ", MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
      "--ignore-certificate-errors-spki-list=" + createHash("sha256").update(spki).digest("base64")] });
  t.after(() => browser.close());
  t.diagnostic((brave ? "Brave " : "Chromium ") + browser.version());
  const context = await browser.newContext({ serviceWorkers: "block", viewport: { width: 360, height: 780 } });
  await context.route("**/*", provider.routeRequest);
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.name));
  await page.clock.install({ time: new Date(now) });
  await page.goto(origin);
  await page.locator("#sign-in-link").waitFor();
  const binding = await page.evaluate(async () => {
    const { extensionId, vaultOrigin } = await import("./assets/extension-binding.mjs");
    return { extensionId, vaultOrigin };
  });
  assert.deepEqual(binding, { extensionId, vaultOrigin: origin });
  await page.getByRole("link", { name: "Help and support" }).click();
  assert.equal(page.url(), origin + "/help/");
  assert.equal(await page.locator("form, input").count(), 0);
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await page.getByRole("link", { name: "Open the vault" }).click();
  await signIn(page);
  await page.locator('a[href="/help/#sign-in"]').click();
  assert.equal(page.url(), origin + "/help/#sign-in");
  assert.equal(await sessionStatus(page), 401);
  await page.getByRole("link", { name: "Open the vault" }).click();

  provider.state.allowed = true;
  await signIn(page);
  await page.getByRole("heading", { name: "Create your personal vault" }).waitFor();
  const passphrase = randomBytes(24).toString("base64url");
  await page.locator("#passphrase").fill(passphrase);
  await page.locator("#confirmation").fill(passphrase);
  await page.locator("#unlock").click();
  await page.locator("#unlocked").waitFor();
  assert.deepEqual(provider.state.grants, ["authorization_code", "authorization_code"]);

  const menu = page.getByRole("button", { name: "Account menu", exact: true });
  await menu.click();
  await page.getByRole("button", { name: "Vaults", exact: true }).click();
  const picker = page.getByRole("dialog", { name: "Vaults" });
  await picker.waitFor();
  now += 301_000;
  await page.clock.fastForward(301_000);
  await page.getByText("Vault locked after inactivity.", { exact: true }).waitFor();
  assert.equal(await sessionStatus(page), 200);
  assert.equal(await page.locator("#unlocked").isVisible(), false);
  assert.equal(await page.locator("#passphrase").inputValue(), "");
  assert.equal(provider.state.grants.at(-1), "refresh_token");
  assert.equal(await picker.isVisible(), false);
  assert.equal(await page.innerText("#current-state"), "Locked");
  assert.equal(await page.textContent("#account-name"), "QA operator");
  await page.getByRole("button", { name: "Unlock vault", exact: true }).click();
  assert.equal(await page.evaluate(() => document.activeElement.id), "passphrase");
  assert.equal(await page.isVisible("#unlocked"), false);
  await page.locator("#passphrase").fill(passphrase);
  await page.locator("#unlock").click();
  await page.locator("#unlocked").waitFor();

  // Expire the renewed assertion while keyboard activity keeps the vault open.
  now += 240_000;
  await page.clock.fastForward(240_000);
  await page.keyboard.press("Tab");
  assert.equal(await page.locator("#unlocked").isVisible(), true);
  await menu.click();
  await page.getByRole("button", { name: "Account", exact: true }).click();
  const profile = page.getByRole("dialog", { name: "Account" });
  await profile.getByText("QA operator", { exact: true }).waitFor();
  provider.state.allowed = false;
  now += 61_000;
  await page.clock.fastForward(61_000);
  await page.getByText("Your session ended. Sign in again to unlock your vault.", { exact: true }).waitFor();
  assert.equal(await page.locator("#unlocked").isVisible(), false);
  assert.equal(await profile.isVisible(), false);
  assert.equal(await menu.isVisible(), false);
  assert.equal(await page.isVisible("#current-vault"), false);
  for (const id of ["profile-name", "account-name", "vault-account"]) {
    assert.equal(await page.textContent("#" + id), "");
  }
  assert.equal(await sessionStatus(page), 401);
  assert.deepEqual(provider.state.grants, ["authorization_code", "authorization_code", "refresh_token", "refresh_token"]);
  assert.equal(provider.state.unexpected, undefined);
  assert.deepEqual(errors, []);
});
