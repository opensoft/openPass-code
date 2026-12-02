
import assert from "node:assert/strict";
import { once } from "node:events";
import { test } from "node:test";
import type { JWTPayload } from "jose";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { requiredAcrValues } from "../../src/human-vault/assurance.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

const approved = ["urn:openpass:test:mfa", "urn:openpass:test:passkey"];

test("standalone MFA trusts the signed, fresh provider assurance class before creating a session", async t => {
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const origin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, origin + "/auth/callback", identities);
  const now = Date.now();
  const iat = Math.floor(now / 1000);
  const https = trustedLoopbackFetch(tls.cert, [origin, issuer.issuer]);
  let server: ReturnType<typeof createVaultServer> | undefined;
  t.after(async () => {
    try {
      if (server?.listening) await closeHttpsServer(server);
    } finally {
      await issuer.close();
    }
  });
  server = createVaultServer({
    origin, tls, dbPath: ":memory:", oidc: { ...issuer, requiredAcrValues: approved }, jwks: identities.operatorJwks,
    oidcFetch: https, clock: () => now, accounts: [{ subject: identities.ids.operatorSubject, tenant: "synthetic-mfa" }],
  });
  server.listen(port, "127.0.0.1");
  await once(server, "listening");
  const request = (url: string, cookie?: string) => https(new URL(url, origin), {
    redirect: "manual", headers: cookie ? { Cookie: cookie } : undefined, signal: AbortSignal.timeout(5000),
  });

  async function signIn(payload: JWTPayload) {
    issuer.setClaims({ iat, exp: iat + 600, ...payload });
    const begin = await request("/auth/login");
    assert.equal(begin.status, 303);
    const provider = new URL(begin.headers.get("Location")!);
    assert.equal(provider.searchParams.get("acr_values"), approved.join(" "));
    assert.equal(provider.searchParams.get("max_age"), "300");
    const correlation = begin.headers.getSetCookie()[0]!.split(";", 1)[0]!;
    const redirect = await request(provider.href);
    const callback = redirect.headers.get("Location")!;
    const finish = await request(callback, correlation);
    assert.equal((await request(callback, correlation)).status, 401);
    return finish;
  }

  for (const [label, payload] of [
    ["amr without acr", { amr: ["pwd", "otp"], auth_time: iat }],
    ["unapproved acr", { acr: "urn:openpass:test:unapproved", auth_time: iat }],
    ["missing auth_time", { acr: approved[0] }],
    ["string auth_time", { acr: approved[0], auth_time: String(iat) }],
    ["stale auth_time", { acr: approved[0], auth_time: iat - 301 }],
    ["future auth_time", { acr: approved[0], auth_time: iat + 1 }],
    ["auth_time after issuance", { acr: approved[0], iat: iat - 1, auth_time: iat }],
  ] as const) {
    await t.test(label, async () => {
      const rejected = await signIn(payload);
      assert.equal(rejected.status, 401);
      assert.ok(rejected.headers.getSetCookie().every(value => !value.startsWith("__Host-openpass-vault=")));
    });
  }

  const accepted = await signIn({ acr: approved[1], auth_time: iat - 300 });
  assert.equal(accepted.status, 303);
  const session = accepted.headers.getSetCookie().find(cookie => cookie.startsWith("__Host-openpass-vault="));
  assert.ok(session);
  assert.equal((await request("/v1/session", session.split(";", 1)[0])).status, 200);
});

test("assurance configuration requires a nonempty distinct list of provider claim values", () => {
  assert.equal(requiredAcrValues(undefined), undefined);
  assert.deepEqual(requiredAcrValues(approved), approved);
  for (const invalid of [[], null, "mfa", ["a b"], [1], ["mfa", "mfa"], ["\t"], ["a".repeat(129)]]) {
    assert.throws(() => requiredAcrValues(invalid), TypeError);
  }
});
