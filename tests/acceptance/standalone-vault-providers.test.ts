import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from "jose";
import type { JWTPayload } from "jose";
import { createVaultServer } from "../../src/human-vault/server.ts";
import type { VaultServerOptions } from "../../src/human-vault/server.ts";
import { additionalProviders, primaryOidc } from "../../src/human-vault/sign-in-config.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

test("configured providers bind exact subjects to canonical vault accounts and enforce per-account fallback", async t => {
  const [port, tls, primaryIdentity, enterpriseIdentity, rsa] = await Promise.all([
    reservePort(), createOidcTls(), createIdentityFixture(), createIdentityFixture(), generateKeyPair("RS256"),
  ]);
  const directory = await mkdtemp(join(tmpdir(), "openpass-configured-sign-in-"));
  const origin = "https://127.0.0.1:" + port;
  const secret = randomBytes(24).toString("base64url");
  const primary = await startOidcIssuer(tls, origin + "/auth/callback", primaryIdentity);
  const enterprise = await startOidcIssuer(tls, origin + "/auth/callback/work", enterpriseIdentity, secret);
  const trusted = trustedLoopbackFetch(tls.cert, [origin, primary.issuer, enterprise.issuer]);
  let server: ReturnType<typeof createVaultServer> | undefined;
  t.after(async () => {
    try {
      if (server?.listening) await closeHttpsServer(server);
      await Promise.all([primary.close(), enterprise.close()]);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  function configuredOidc({ issuer, clientId, authorizationEndpoint, tokenEndpoint }: typeof primary) {
    return { issuer, clientId, authorizationEndpoint, tokenEndpoint };
  }
  const trust = primaryIdentity.operatorJwks.keys[0]!;
  const primaryConfig = primaryOidc({ ...configuredOidc(primary),
    jwks: { keys: [{ kty: trust.kty, crv: trust.crv, x: trust.x, y: trust.y, kid: trust.kid }] } });
  const { n, e } = await exportJWK(rsa.publicKey);
  const rsaKid = "synthetic-rsa";
  const path = join(directory, "oidc-client-secret");
  await writeFile(path, secret + "\n", { mode: 0o600 });
  const providerConfig = { ...configuredOidc(enterprise), id: "work", label: "Work <SSO> & MFA", algorithm: "RS256",
    jwks: { keys: [{ kty: "RSA", n, e, kid: rsaKid }] }, clientSecretFile: path,
    requiredAcrValues: ["urn:openpass:test:mfa"] };
  assert.throws(() => additionalProviders([{ ...providerConfig, algorithm: "ES256" }]), TypeError);
  const providers = additionalProviders([providerConfig]);

  function setEnterprise(claims: JWTPayload, signingKey = rsa.privateKey) {
    const now = Math.floor(Date.now() / 1000);
    enterprise.setClaims({ acr: "urn:openpass:test:mfa", auth_time: now - 1, iat: now, exp: now + 120, ...claims });
    enterprise.setTransform(token => new SignJWT(decodeJwt(token))
      .setProtectedHeader({ alg: "RS256", kid: rsaKid }).sign(signingKey));
  }
  const employee = "canonical-employee";
  const required = "canonical-sso-required";
  const extEmployee = "enterprise-employee";
  const extRequired = "enterprise-required";
  const tenant = "configured-tenant";
  const binding = (subject: string, external: string, allowPrimary: boolean) =>
    ({ subject, tenant, signIn: { allowPrimary, bindings: [{ issuer: enterprise.issuer, subject: external }] } });
  const accounts = [
    { ...binding(employee, extEmployee, true), organization: { id: "team", role: "member" as const } },
    binding(required, extRequired, false),
    { subject: "unrelated", tenant: "separate-tenant" },
  ];
  const options: VaultServerOptions = { origin, tls, dbPath: join(directory, "vault.sqlite"), accounts,
    trustedAndroidCertificate: Array(32).fill("BA").join(":"),
    oidc: primaryConfig, jwks: primaryConfig.jwks, providers, oidcFetch: trusted };
  assert.throws(() => createVaultServer({ ...options, providers: [...providers, ...providers] }), /Duplicate provider/);
  assert.throws(() => createVaultServer({ ...options, providers: [] }), /Unknown provider/);
  assert.throws(() => createVaultServer({ ...options, providers: providers.map(value =>
    ({ ...value, issuer: enterprise.issuer + "/replacement" })) }), /Unknown provider/);
  assert.throws(() => createVaultServer({ ...options, accounts: [...accounts, binding("duplicate", extEmployee, false)] }),
    /duplicate identity binding/);
  async function start(accounts: VaultServerOptions["accounts"]) {
    server = createVaultServer({ ...options, accounts });
    server.listen(port, "127.0.0.1");
    await once(server, "listening");
  }
  await start(accounts);

  const fetch = (target: string, headers?: Record<string, string>, method = "GET", body?: object) =>
    trusted(new URL(target, origin), { headers, method, body: body && JSON.stringify(body),
      redirect: "manual", signal: AbortSignal.timeout(7000) });
  function cookie(response: Response, prefix: string) {
    const value = response.headers.getSetCookie().find(line => line.startsWith(prefix));
    return value?.split(";", 1)[0];
  }
  async function begin(provider: "work" | "primary", previous?: string, challenge?: string) {
    const start = challenge ? "/auth/android/start/" + challenge : "/auth/login";
    const authorization = await fetch(start + "/" + provider, previous ? { Cookie: previous } : undefined);
    assert.equal(authorization.status, 303);
    const url = new URL(authorization.headers.get("Location")!);
    const callback = await fetch(url.href);
    assert.equal(callback.status, 302);
    return { auth: url, callback: new URL(callback.headers.get("Location")!), pending: cookie(authorization, "__Host-openpass-oidc=")! };
  }
  async function finish(tx: Awaited<ReturnType<typeof begin>>, status: number) {
    const result = await fetch(tx.callback.href, { Cookie: tx.pending });
    assert.equal(result.status, status);
    const session = cookie(result, "__Host-openpass-vault=");
    if (status === 303) assert.ok(session);
    else assert.equal(session, undefined);
    return { result, session: session! };
  }

  const menu = await fetch("/auth/login");
  assert.equal(menu.status, 200);
  assert.equal(menu.headers.get("Cache-Control"), "no-store");
  const page = await menu.text();
  assert.match(page, /Work &lt;SSO&gt; &amp; MFA/);
  assert.ok(!page.includes(secret));
  assert.equal((await fetch("/auth/login/unknown")).status, 401);

  primary.setClaims({ sub: employee });
  const { session: original } = await finish(await begin("primary"), 303);
  const { csrf } = await (await fetch("/v1/session", { Cookie: original })).json() as { csrf: string };
  const id = randomUUID();
  const encoded = (size: number) => Buffer.alloc(size).toString("base64url");
  const create = await fetch("/v1/vault", {
    Cookie: original, "Content-Type": "application/json", "X-CSRF-Token": csrf, Origin: origin,
  }, "PUT", { id, salt: encoded(16), wrapped: { iv: encoded(12), data: encoded(48) } });
  assert.equal(create.status, 201);

  setEnterprise({ sub: extEmployee, tenant_id: "ignored-provider-tenant" });
  const pending = await begin("work");
  assert.equal(pending.auth.searchParams.get("redirect_uri"), origin + "/auth/callback/work");
  assert.equal(pending.auth.searchParams.get("code_challenge_method"), "S256");
  assert.equal(pending.auth.searchParams.get("acr_values"), "urn:openpass:test:mfa");
  assert.ok(!pending.auth.href.includes(secret));
  const wrongCallback = new URL("/auth/callback", origin);
  wrongCallback.search = pending.callback.search;
  const beforeWrong = primary.tokenAttempts.length;
  assert.equal((await fetch(wrongCallback.href, { Cookie: pending.pending })).status, 401);
  assert.equal(primary.tokenAttempts.length, beforeWrong);
  assert.equal(enterprise.tokenAttempts.length, 0);
  const { session: linked } = await finish(pending, 303);
  assert.equal(enterprise.tokenAttempts[0]?.validPkce, true);
  const linkedVault = await (await fetch("/v1/vault", { Cookie: linked })).json() as { id: string };
  assert.equal(linkedVault.id, id);
  const directoryView = await fetch("/v1/vault-directory", { Cookie: linked });
  assert.deepEqual(await directoryView.json(), { family: null, businesses: [{ id: "team", vaults: [] }], shared: [] });
  assert.equal((await fetch("/v1/vault-directory", { Cookie: linked, "X-CSRF-Token": csrf })).status, 401);
  await finish(pending, 401);

  const replaced = await begin("work");
  const primaryRetry = await begin("primary", replaced.pending);
  await finish(replaced, 401);
  await finish(primaryRetry, 303);

  for (const invalid of [
    { sub: employee, email: employee + "@example.test" }, { sub: extEmployee, iss: primary.issuer },
    { sub: extEmployee, aud: "other-client" }, { sub: extEmployee, nonce: "unrelated" }, { sub: extEmployee, acr: "weaker" },
  ]) {
    setEnterprise(invalid);
    await finish(await begin("work"), 401);
  }
  setEnterprise({ sub: extEmployee }, (await generateKeyPair("RS256")).privateKey);
  await finish(await begin("work"), 401);
  enterprise.setTransform(undefined);
  enterprise.setClaims({ sub: extEmployee });
  await finish(await begin("work"), 401);

  primary.setClaims({ sub: required });
  await finish(await begin("primary"), 401);
  setEnterprise({ sub: extRequired });
  await finish(await begin("work"), 303);
  enterprise.setMode("failure");
  const { result: outage } = await finish(await begin("work"), 503);
  const fallback = await outage.text();
  assert.match(fallback, /href="\/auth\/login"/);
  assert.ok(!fallback.includes("synthetic-provider-detail"));
  async function failedAppSignIn(status: 401 | 503) {
    const challenge = randomBytes(32).toString("base64url");
    const tx = await begin("work", undefined, challenge);
    const { result } = await finish(tx, status);
    const body = await result.text();
    assert.doesNotMatch(body, /href="\/auth\//);
    assert.match(body, /return to the openPass app and tap Sign in/);
    assert.match(body, /href="\/help\/#sign-in"/);
    assert.equal(result.headers.get("Location"), null);
    assert.equal(result.headers.get("Cache-Control"), "no-store");
    assert.equal(result.headers.get("Referrer-Policy"), "no-referrer");
    for (const value of [challenge, tx.callback.searchParams.get("state")!, secret, "synthetic-provider-detail"]) {
      assert.ok(!body.includes(value));
    }
    const replay = await finish(tx, 401);
    assert.doesNotMatch(await replay.result.text(), /href="\/auth\//);
  }
  await failedAppSignIn(503);
  enterprise.setAuthorizationError(true);
  await failedAppSignIn(401);
  enterprise.setAuthorizationError(false);
  primary.setClaims({ sub: employee });
  await finish(await begin("primary"), 303);
  enterprise.setMode("valid");

  await closeHttpsServer(server!);
  await start(accounts.filter(account => account.subject !== employee));
  assert.equal((await fetch("/v1/vault", { Cookie: linked })).status, 401);
  assert.equal((await fetch("/v1/vault-directory", { Cookie: linked })).status, 401);
  await finish(await begin("primary"), 401);
  setEnterprise({ sub: extEmployee });
  await finish(await begin("work"), 401);
  setEnterprise({ sub: extRequired });
  await finish(await begin("work"), 303);
});
