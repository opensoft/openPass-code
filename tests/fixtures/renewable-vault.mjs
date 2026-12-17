import assert from "node:assert/strict";
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:https";
import { chromium } from "playwright";
import { vaultListener } from "../../src/human-vault/qa-profile.ts";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "./identity.ts";
import { reservePort } from "./oidc.ts";
import { closeHttpsServer, createOidcTls } from "./oidc-issuer.ts";

export const origin = "https://vault.qa.example.test";
const issuer = "https://login.qa.example.test/realms/example";
const clientId = "vault-qa";
const oidc = { issuer, clientId, authorizationEndpoint: issuer + "/protocol/openid-connect/auth",
  tokenEndpoint: issuer + "/protocol/openid-connect/token" };
export const extensionId = "ab".repeat(16);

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
  function authorize(request, response) {
    const url = new URL(request.url, issuer);
    if (request.method !== "GET" || request.headers.host !== url.host ||
        url.origin + url.pathname !== oidc.authorizationEndpoint ||
        url.searchParams.get("redirect_uri") !== origin + "/auth/callback" ||
        url.searchParams.get("code_challenge_method") !== "S256") {
      state.unexpected = true;
      response.writeHead(400).end();
      return;
    }
    state.nonce = url.searchParams.get("nonce");
    const correlation = encodeURIComponent(url.searchParams.get("state"));
    response.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "no-store" });
    response.end('<link rel="icon" href="data:,"><a href="' + origin + '/auth/callback?code=fixture&amp;state='
      + correlation + '">Test operator</a>');
  }
  return { state, exchange, authorize };
}

// Exercise the approved QA renewal path with a local provider and a
// separate browser context for every client, including the Android return.
export async function renewableVault(t, { trustedAndroidCertificate, walletLookup } = {}) {
  let now = Date.now();
  const clock = () => now;
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture(clock)]);
  const config = { origin, extensionId, listenAddress: "127.0.0.1", listenPort: port };
  const { qa } = vaultListener({ ...config, oidc }, { ...config, issuer, clientId, renew: true }, "1");
  const provider = providerFixture(identities);
  const vault = createVaultServer({ origin, oidc, qa, tls, clock, dbPath: ":memory:", jwks: identities.operatorJwks,
    trustedAndroidCertificate, walletLookup,
    accounts: [{ subject: identities.ids.operatorSubject, tenant: "qa-test" }], oidcFetch: provider.exchange });
  vault.listen(port, "127.0.0.1");
  await once(vault, "listening");
  t.after(() => closeHttpsServer(vault));

  // An Android return starts in an external browser. Serve the actual
  // redirect destination on loopback without depending on a DNS retry.
  const login = createServer(tls, provider.authorize);
  login.listen(0, "127.0.0.1");
  await once(login, "listening");
  t.after(() => closeHttpsServer(login));
  const spki = new X509Certificate(tls.cert).publicKey.export({ format: "der", type: "spki" });
  const brave = process.env.OPENPASS_TEST_BRAVE_PATH;
  const browser = await chromium.launch({ headless: true, ...(brave ? { executablePath: brave } : { channel: "chromium" }),
    args: ["--disable-background-networking", "--no-proxy-server",
      "--host-resolver-rules=MAP vault.qa.example.test:443 127.0.0.1:" + port
        + ", MAP login.qa.example.test:443 127.0.0.1:" + login.address().port + ", MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
      "--ignore-certificate-errors-spki-list=" + createHash("sha256").update(spki).digest("base64")] });
  t.after(() => browser.close());
  t.diagnostic((brave ? "Brave " : "Chromium ") + browser.version());
  const errors = [];
  async function newPage() {
    const context = await browser.newContext({ serviceWorkers: "block", viewport: { width: 360, height: 780 } });
    await context.route("**/*", route => {
      const url = new URL(route.request().url());
      if (url.origin === origin || url.origin + url.pathname === oidc.authorizationEndpoint) return route.continue();
      provider.state.unexpected = true;
      return route.abort();
    });
    const page = await context.newPage();
    page.setDefaultTimeout(10_000);
    page.on("pageerror", error => errors.push(error.name));
    await page.clock.install({ time: new Date(now) });
    return page;
  }
  async function advance(page, ms) {
    now += ms;
    await page.clock.fastForward(ms);
  }
  return { provider, newPage, clock, advance, errors };
}
