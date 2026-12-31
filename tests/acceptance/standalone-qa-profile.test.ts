import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { vaultListener } from "../../src/human-vault/qa-profile.ts";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

const origin = "https://vault.qa.example.test";
const issuer = "https://login.qa.example.test/realms/example";
const clientId = "vault-qa";
const extensionId = "ab".repeat(16);
const listener = { origin, extensionId, listenAddress: "127.0.0.1", listenPort: 8443 };
const policy = { ...listener, issuer, clientId, renew: true };
const oidc = { issuer, clientId, authorizationEndpoint: issuer + "/protocol/openid-connect/auth",
  tokenEndpoint: issuer + "/protocol/openid-connect/token" };
const config = { ...listener, oidc };
const androidCertificate = Array(32).fill("AB").join(":");
const association = "/.well-known/assetlinks.json";

test("only a matching operator profile permits the hosted vault", () => {
  const local = { origin: "https://127.0.0.1:8443" };
  assert.equal(vaultListener(local, undefined).qa, undefined);
  assert.throws(() => vaultListener(local, undefined, "1"));
  assert.throws(() => vaultListener(config, undefined));
  assert.throws(() => vaultListener({ ...listener, ...local }, undefined));
  assert.deepEqual(vaultListener(config, policy, "1"), {
    address: "127.0.0.1", port: 8443, origin, qa: { extensionId, renew: true },
  });
  assert.equal(vaultListener(config, { ...policy, renew: false }).qa?.renew, false);
  for (const change of [{ origin: "https://other.example.test" }, { origin: origin + "/" },
    { listenPort: 443 }, { listenAddress: "0.0.0.0" }, { extensionId: "cd".repeat(16) },
    { providers: [] }, { oidc: { ...oidc, issuer: issuer + "2" } },
    { oidc: { ...oidc, clientId: clientId + "2" } }, { oidc: { ...oidc, tokenEndpoint: issuer + "/other" } },
    { oidc: { ...oidc, authorizationEndpoint: issuer + "/other" } }]) {
    assert.throws(() => vaultListener({ ...config, ...change }, policy, "1"));
  }
  for (const change of [{ origin: "http://app.example.test" }, { origin: "https://*.example.test" },
    { origin: local.origin }, { listenPort: -1 }, { listenAddress: "::" }, { extensionId: "x".repeat(32) }]) {
    assert.throws(() => vaultListener({ ...config, ...change }, { ...policy, ...change }, "1"));
  }
  for (const invalid of [issuer + "?extra=value", issuer + "#", issuer + "/../other"]) {
    assert.throws(() => vaultListener({ ...config, oidc: { ...oidc, issuer: invalid,
      authorizationEndpoint: invalid + "/protocol/openid-connect/auth",
      tokenEndpoint: invalid + "/protocol/openid-connect/token" } }, { ...policy, issuer: invalid }, "1"));
  }
  assert.throws(() => vaultListener(config, policy));
  assert.throws(() => vaultListener(config, policy, "0"));
  assert.throws(() => vaultListener(config, { ...policy, renew: false }, "1"));
});

test("QA help works before sign-in, with exact browser binding and no token exchange", async t => {
  const [port, tls, keys] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const listener = vaultListener(config, policy, "1");
  let calls = 0;
  const vault = createVaultServer({ origin, oidc, qa: listener.qa, tls, dbPath: ":memory:",
    jwks: keys.operatorJwks, accounts: [{ subject: keys.ids.operatorSubject, tenant: "test" }],
    oidcFetch: async () => { calls++; throw new Error("unexpected token request"); } });
  vault.listen(port, "127.0.0.1");
  t.after(() => closeHttpsServer(vault));
  await once(vault, "listening");
  const base = "https://127.0.0.1:" + port;
  const transport = trustedLoopbackFetch(tls.cert, [base]);
  const request = (path: string, host = new URL(origin).host) => transport(base + path, { headers: { host } });
  assert.match(await (await request("/")).text(), /href="\/help\/"/);
  // An approved listener alone must not enable the native return channel.
  for (const path of [association, "/auth/android/finish", "/auth/android/return"]) {
    assert.equal((await request(path)).status, 401);
  }
  const signedOut = await request("/help/");
  assert.equal(signedOut.status, 200);
  assert.equal(signedOut.headers.get("set-cookie"), null);
  assert.match(await signedOut.text(), /Help and support/);
  assert.equal((await request("/v1/session")).status, 401);
  assert.equal((await request("/v1/vault")).status, 401);
  assert.equal((await request("/help/", "127.0.0.2")).status, 400);
  const binding = await request("/assets/extension-binding.mjs");
  assert.equal(binding.headers.get("cache-control"), "no-store");
  assert.equal(await binding.text(), 'export const extensionId = "' + extensionId + '";\nexport const vaultOrigin = "' + origin + '";\n');
  const signIn = await request("/auth/login");
  assert.equal(new URL(signIn.headers.get("location")!).searchParams.get("redirect_uri"), origin + "/auth/callback");
  assert.equal(calls, 0);
});

test("QA renewal stays within the approved account and fixed session, even while signing out", { timeout: 30_000 }, async t => {
  const start = Math.floor(Date.now() / 1000) * 1000;
  let now = start;
  const clock = () => now;
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture(clock)]);
  const local = "https://127.0.0.1:" + port;
  let nonce = "";
  let attempts = 0;
  let current = "";
  let outcome: string = "ok";
  const entered = Promise.withResolvers<void>();
  const resume = Promise.withResolvers<void>();
  const provider: typeof fetch = async (url, init) => {
    assert.equal(String(url), oidc.tokenEndpoint);
    assert.equal(init?.redirect, "error");
    const form = new URLSearchParams(init?.body as URLSearchParams);
    assert.equal(form.get("client_id"), clientId);
    const token = (claims = {}) => identities.signOperator({ iss: issuer, aud: clientId, ...claims });
    if (form.get("grant_type") === "authorization_code") {
      assert.ok(form.get("code_verifier"));
      if (outcome === "empty-assertion") return Response.json({ id_token: "", refresh_token: "unused" });
      if (outcome === "invalid-refresh") return Response.json({ id_token: await token({ nonce }), refresh_token: 42 });
      if (outcome === "long-refresh") return Response.json({ id_token: await token({ nonce }), refresh_token: "x".repeat(16_385) });
      current = "fixture-initial";
      return Response.json({ id_token: await token({ nonce }), ...(outcome !== "missing" && { refresh_token: current }) });
    }
    assert.equal(form.get("grant_type"), "refresh_token");
    assert.equal(form.get("refresh_token"), current);
    attempts++;
    if (outcome === "unavailable") return Response.json({}, { status: 503 });
    if (outcome === "revoked") return Response.json({}, { status: 400 });
    if (outcome === "paused") { entered.resolve(); await resume.promise; }
    const claims = new Map<string, object>([
      ["other", { sub: "other-tester" }], ["issuer", { iss: issuer + "-other" }],
      ["audience", { aud: "other" }], ["nonce", { nonce: "different" }], ["expiry", { exp: Math.floor(now / 1000) }],
    ]);
    current = "fixture-rotated-" + attempts;
    return Response.json({ id_token: await token(claims.get(outcome)), refresh_token: current });
  };
  const vault = createVaultServer({ origin, tls, dbPath: ":memory:", clock, qa: vaultListener(config, policy, "1").qa,
    oidcFetch: provider, oidc, jwks: identities.operatorJwks, accounts: [
      { subject: identities.ids.operatorSubject, tenant: "qa-tenant" }, { subject: "other-tester", tenant: "qa-tenant" },
    ] });
  vault.listen(port, "127.0.0.1");
  t.after(() => closeHttpsServer(vault));
  await once(vault, "listening");
  const transport = trustedLoopbackFetch(tls.cert, [local]);
  const request = (path: string, cookie?: string, csrf?: string) => transport(local + path, {
    method: csrf ? "POST" : "GET", redirect: "manual", headers: { host: new URL(origin).host, ...(cookie && { cookie }),
      ...(csrf && { origin, "x-csrf-token": csrf }) },
  });
  async function signIn(expectRefusal = false) {
    const begin = await request("/auth/login");
    const providerUrl = new URL(begin.headers.get("location")!);
    nonce = providerUrl.searchParams.get("nonce")!;
    const correlation = begin.headers.getSetCookie()[0]!.split(";", 1)[0];
    const response = await request("/auth/callback?code=test&state=" + providerUrl.searchParams.get("state"), correlation);
    if (expectRefusal) {
      assert.equal(response.status, 503);
      assert.ok(!response.headers.getSetCookie().some(value => value.startsWith("__Host-openpass-vault=")));
      return "";
    }
    assert.equal(response.status, 303);
    const cookie = response.headers.getSetCookie().find(value => value.startsWith("__Host-openpass-vault="));
    assert.ok(cookie);
    assert.match(cookie, /(?:^|; )Max-Age=86400(?:;|$)/);
    assert.ok(!cookie.includes("fixture-"));
    return cookie.split(";", 1)[0]!;
  }

  const cookie = await signIn();
  const initial = await (await request("/v1/session", cookie)).json() as { expires: number };
  assert.equal(initial.expires, start + 86_400_000);
  assert.equal((await request("/v1/vault", cookie)).status, 200);
  assert.equal(attempts, 0);
  now += 301_000;
  const concurrent = await Promise.all([request("/v1/session", cookie), request("/v1/vault", cookie)]);
  assert.deepEqual(concurrent.map(response => response.status), [200, 200]);
  assert.deepEqual(await concurrent[0]!.json(), initial);
  assert.equal(attempts, 1);
  now += 301_000;
  outcome = "unavailable";
  assert.equal((await request("/v1/vault", cookie)).status, 503);
  outcome = "ok";
  assert.equal((await request("/v1/vault", cookie)).status, 200);
  assert.equal(attempts, 3);
  now = start + 86_400_000;
  assert.equal((await request("/v1/session", cookie)).status, 401);
  assert.equal(attempts, 3);

  for (const invalid of ["missing", "empty-assertion", "invalid-refresh", "long-refresh"]) {
    outcome = invalid;
    await signIn(true);
  }
  for (const refusal of ["other", "issuer", "audience", "nonce", "expiry", "revoked"]) {
    outcome = refusal;
    const fresh = await signIn();
    now += 301_000;
    assert.equal((await request("/v1/vault", fresh)).status, 401);
    const previous: number = attempts;
    assert.equal((await request("/v1/vault", fresh)).status, 401);
    assert.equal(attempts, previous);
  }

  outcome = "paused";
  const pending = await signIn();
  const { csrf } = await (await request("/v1/session", pending)).json() as { csrf: string };
  now += 301_000;
  const read = request("/v1/vault", pending);
  try {
    await Promise.race([entered.promise, read.then(() => { throw new Error("renewal was not paused"); })]);
    assert.equal((await request("/v1/sign-out", pending, csrf)).status, 200);
  } finally {
    resume.resolve();
  }
  assert.equal((await read).status, 401);
  assert.equal((await request("/v1/session", pending)).status, 401);
});

test("the packaged vault requires the separate QA profile before listening", { timeout: 30_000 }, async t => {
  const [port, tls, fixture] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const directory = await mkdtemp(join(tmpdir(), "openpass-qa-launch-"));
  t.after(() => rm(directory, { force: true, recursive: true }));
  const certificatePath = join(directory, "public.pem"), privateKeyPath = join(directory, "key.pem");
  const file = join(directory, "vault.json"), profile = join(directory, "operator.json");
  const jwks = { keys: fixture.operatorJwks.keys.map(({ kid, kty, crv, x, y }) => ({ kid, kty, crv, x, y })) };
  const settings = { ...listener, listenPort: port, certificatePath, privateKeyPath, dbPath: join(directory, "test.sqlite"),
    trustedAndroidCertificate: androidCertificate,
    oidc: { ...oidc, jwks }, accounts: [{ subject: fixture.ids.operatorSubject, tenant: "qa-test" }] };
  await writeFile(certificatePath, tls.cert);
  await writeFile(privateKeyPath, tls.key, { mode: 0o600 });
  await writeFile(file, JSON.stringify(settings), { mode: 0o600 });
  await writeFile(profile, JSON.stringify({ ...policy, listenPort: port }), { mode: 0o600 });
  function launch(approved: boolean) {
    return spawn(process.execPath, ["src/human-vault/start.ts"], {
      windowsHide: true, stdio: ["ignore", "pipe", "pipe"], timeout: 12_000,
      env: { ...process.env, OPENPASS_VAULT_CONFIG_FILE: file, OPENPASS_QA_SESSION_RENEWAL: "1",
        OPENPASS_QA_PROFILE_FILE: approved ? profile : undefined },
    });
  }
  const refused = launch(false);
  const [exit] = await once(refused, "close");
  assert.equal(exit, 1);
  // A malformed fingerprint must fail before the server starts.
  await writeFile(file, JSON.stringify({ ...settings, trustedAndroidCertificate: "AB:CD" }));
  const [invalidExit] = await once(launch(true), "close");
  assert.equal(invalidExit, 1);
  await writeFile(file, JSON.stringify(settings));
  const app = launch(true);
  try {
    const ready = await Promise.race([
      once(app.stdout, "data").then(([line]) => String(line).trim()),
      once(app, "close").then(([code]) => `Vault exited before listening (${code})`),
    ]);
    assert.equal(ready, "Standalone vault listening at " + origin);
    const local = "https://127.0.0.1:" + port;
    const get = trustedLoopbackFetch(tls.cert, [local]);
    const headers = { host: new URL(origin).host };
    assert.equal((await get(local + "/help/", { headers })).status, 200);
    const links = await get(local + association, { headers, redirect: "error" });
    assert.equal(links.status, 200);
    assert.match(links.headers.get("content-type") ?? "", /^application\/json(?:;|$)/);
    assert.equal(links.headers.get("set-cookie"), null);
    assert.deepEqual(await links.json(), [{
      relation: ["delegate_permission/common.handle_all_urls"],
      target: { namespace: "android_app", package_name: "one.opensoft.openpass.vault",
        sha256_cert_fingerprints: [androidCertificate] },
    }]);
    assert.equal((await get(local + association, { headers: { host: "127.0.0.2" } })).status, 400);
    for (const path of ["/auth/android/finish", "/auth/android/return", "/assets/device-controls.mjs",
      "/assets/android-return.mjs", "/assets/security-progress-client.mjs", "/assets/security-progress.mjs"]) {
      const response = await get(local + path, { headers, redirect: "error" });
      assert.equal(response.status, 200, path);
      assert.equal(response.headers.get("set-cookie"), null);
    }
    assert.equal((await get(local + "/v1/session", { headers })).status, 401);
    assert.equal((await get(local + "/v1/vault", { headers })).status, 401);
  } finally {
    if (app.exitCode === null && app.signalCode === null) {
      const done = once(app, "close");
      app.kill();
      await done;
    }
  }
});

test("Android QA sign-in renews only the app session and cannot reuse the browser return", async t => {
  const start = Math.floor(Date.now() / 1000) * 1000;
  let now = start;
  const clock = () => now;
  const [port, tls, keys] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture(clock)]);
  const local = "https://127.0.0.1:" + port;
  const host = new URL(origin).host;
  let nonce = "";
  const grants: string[] = [];
  const vault = createVaultServer({ origin, qa: vaultListener(config, policy, "1").qa, oidc, tls, clock,
    trustedAndroidCertificate: androidCertificate, dbPath: ":memory:", jwks: keys.operatorJwks,
    accounts: [{ subject: keys.ids.operatorSubject, tenant: "qa-test" }],
    oidcFetch: async (url, init) => {
      assert.equal(String(url), oidc.tokenEndpoint);
      const form = new URLSearchParams(init?.body as URLSearchParams);
      grants.push(form.get("grant_type")!);
      if (grants.length > 1) assert.equal(form.get("refresh_token"), "fixture-1");
      return Response.json({ id_token: await keys.signOperator({ iss: issuer, aud: clientId, nonce }),
        refresh_token: "fixture-" + grants.length });
    } });
  vault.listen(port, "127.0.0.1");
  t.after(() => closeHttpsServer(vault));
  await once(vault, "listening");
  const send = trustedLoopbackFetch(tls.cert, [local]);
  // A single-provider Auth Tab must restart in the app too.
  const startUrl = local + "/auth/android/start/";
  const denied = await send(startUrl + randomBytes(32).toString("base64url"), { headers: { host } });
  const state = new URL(denied.headers.get("location")!).searchParams.get("state");
  const failed = await send(local + "/auth/callback?error=access_denied&state=" + state, { headers: {
    host, cookie: denied.headers.getSetCookie()[0]!.split(";", 1)[0]!,
    "sec-fetch-mode": "navigate", "sec-fetch-dest": "document",
  } });
  assert.equal(failed.status, 401);
  const guidance = await failed.text();
  assert.match(guidance, /return to the openPass app and tap Sign in/);
  assert.doesNotMatch(guidance, /href="\/auth\/|another provider/);
  assert.equal(grants.length, 0);

  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const begin = await send(startUrl + challenge, { headers: { host } });
  const query = new URL(begin.headers.get("location")!).searchParams;
  nonce = query.get("nonce")!;
  const browser = begin.headers.getSetCookie()[0]!.split(";", 1)[0]!;
  const callback = await send(local + "/auth/callback?code=test&state=" + query.get("state"),
    { headers: { host, cookie: browser } });
  assert.equal(callback.status, 303);
  assert.ok(!callback.headers.getSetCookie().some(value => value.startsWith("__Host-openpass-vault=")));
  const target = new URL(callback.headers.get("location")!, origin);
  assert.equal(target.origin + target.pathname + target.search, origin + "/auth/android/finish");
  assert.match(target.hash, /^#[a-zA-Z0-9_-]{43}$/);
  const redeem = () => send(local + "/auth/android/redeem", { method: "POST",
    headers: { host, origin, "content-type": "application/json" },
    body: JSON.stringify({ code: target.hash.slice(1), verifier }) });
  const app = await redeem();
  assert.equal(app.status, 200);
  const appSession = app.headers.getSetCookie().find(value => value.startsWith("__Host-openpass-vault="));
  assert.ok(appSession);
  const cookie = appSession.split(";", 1)[0]!;
  assert.equal((await redeem()).status, 401);
  const session = (value: string) => send(local + "/v1/session", { headers: { host, cookie: value } });
  assert.equal((await session(browser)).status, 401);
  const first = await (await session(cookie)).json() as { expires: number; trustedDevices: boolean };
  assert.equal(first.trustedDevices, true);
  assert.equal(first.expires, start + 86_400_000);
  assert.deepEqual(grants, ["authorization_code"]);
  now += 301_000;
  assert.deepEqual(await (await session(cookie)).json(), first);
  assert.deepEqual(grants, ["authorization_code", "refresh_token"]);
  assert.equal((await session(browser)).status, 401);
  now = first.expires;
  assert.equal((await session(cookie)).status, 401);
  assert.equal(grants.length, 2);
});

async function verifySessionExpiry(t: TestContext, recentAuth: boolean) {
  const start = Math.floor(Date.now() / 1000) * 1000;
  let now = start;
  const clock = () => now;
  const [port, tls, keys] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture(clock)]);
  const local = "https://127.0.0.1:" + port;
  let nonce = "";
  let calls = 0;
  const acr = "urn:openpass:test:recent";
  const qa = recentAuth ? vaultListener(config, policy, "1").qa : undefined;
  const host = new URL(recentAuth ? origin : local).host;
  const vault = createVaultServer({ origin: recentAuth ? origin : local, qa,
    oidc: recentAuth ? { ...oidc, requiredAcrValues: [acr] } : oidc, tls, dbPath: ":memory:", clock,
    jwks: keys.operatorJwks, accounts: [{ subject: keys.ids.operatorSubject, tenant: "qa-test" }],
    oidcFetch: async (_url, init) => {
      const grant = new URLSearchParams(init?.body as URLSearchParams).get("grant_type");
      assert.equal(grant, calls ? "refresh_token" : "authorization_code");
      calls++;
      return Response.json({ id_token: await keys.signOperator({ iss: issuer, aud: clientId, nonce, acr, auth_time: start / 1000 }),
        refresh_token: "fixture-refresh" });
    } });
  vault.listen(port, "127.0.0.1");
  t.after(() => closeHttpsServer(vault));
  await once(vault, "listening");
  const get = trustedLoopbackFetch(tls.cert, [local]);
  const begin = await get(local + "/auth/login", { headers: { host } });
  const query = new URL(begin.headers.get("location")!).searchParams;
  nonce = query.get("nonce")!;
  if (recentAuth) {
    assert.equal(query.get("acr_values"), acr);
    assert.equal(query.get("max_age"), "300");
  }
  const callback = await get(local + "/auth/callback?code=test&state=" + query.get("state"),
    { headers: { host, cookie: begin.headers.getSetCookie()[0]!.split(";", 1)[0]! } });
  assert.equal(callback.status, 303);
  const cookie = callback.headers.getSetCookie().find(value => value.startsWith("__Host-openpass-vault="))!;
  assert.match(cookie, recentAuth ? /; Max-Age=86400(?:;|$)/ : /; Max-Age=300(?:;|$)/);
  const headers = { host, cookie: cookie.split(";", 1)[0]! };
  assert.equal((await get(local + "/v1/session", { headers })).status, 200);
  now += recentAuth ? 301_000 : 300_000;
  assert.equal((await get(local + "/v1/session", { headers })).status, 401);
  assert.equal((await get(local + "/v1/vault", { headers })).status, 401);
  assert.equal(calls, recentAuth ? 2 : 1);
}

test("standalone sessions never redeem a refresh token returned by the provider", t => verifySessionExpiry(t, false));
test("QA renewal refuses a new assertion whose required authentication is stale", t => verifySessionExpiry(t, true));
