import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { createIdentityFixture } from "./identity.ts";
import { startOidcIssuer, trustedLoopbackFetch } from "./oidc-issuer.ts";
import { providerPasskeyInteraction } from "./provider-passkey.ts";
import { createFixtureTls } from "./tls.ts";

test("loopback certificates tolerate brief clock rollback without broadening trust", async () => {
  const day = 86_400_000;
  for (const profile of ["oidc", "status", "client"] as const) {
    const before = Date.now();
    const { cert } = await createFixtureTls(profile);
    const leaf = new X509Certificate(cert);
    const now = Date.now();
    assert.ok(leaf.validFromDate.getTime() >= before - 90_000);
    assert.ok(leaf.validFromDate.getTime() <= now - 30_000);
    assert.ok(leaf.validToDate.getTime() >= before + day - 90_000);
    assert.ok(leaf.validToDate.getTime() <= now + day + 5_000);
    assert.equal(leaf.ca, false);
    const server = profile !== "client";
    assert.deepEqual(leaf.keyUsage, [server ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2"]);
    assert.equal(Boolean(leaf.checkIP("127.0.0.1")), server);
    assert.equal(Boolean(leaf.checkIP("127.0.0.2")), profile === "oidc");
    assert.equal(Boolean(leaf.checkHost("vault.qa.example.test")), profile === "oidc");
    assert.equal(leaf.checkHost("unrelated.example.test"), undefined);
  }
});

test("OpenSSL loopback fixtures work without a machine configuration", async t => {
  const previous = process.env.OPENSSL_CONF;
  t.after(() => {
    if (previous === undefined) delete process.env.OPENSSL_CONF;
    else process.env.OPENSSL_CONF = previous;
  });
  process.env.OPENSSL_CONF = fileURLToPath(new URL("./absent-openssl.cnf", import.meta.url));
  const { cert } = await createFixtureTls("status");
  const leaf = new X509Certificate(cert);
  assert.equal(leaf.ca, false);
  assert.equal(leaf.checkIP("127.0.0.1"), "127.0.0.1");
  assert.equal(leaf.checkHost("unrelated.example.test"), undefined);
});

test("the vault reaches the interactive passkey provider at its localhost origin", async t => {
  const tls = await createFixtureTls("oidc");
  const issuer = await startOidcIssuer(tls, "https://127.0.0.1/auth/callback",
    await createIdentityFixture(), undefined, providerPasskeyInteraction([]));
  t.after(issuer.close);
  assert.equal(new URL(issuer.issuer).hostname, "localhost");
  const fetchProvider = trustedLoopbackFetch(tls.cert, [issuer.issuer]);
  // A missing authorization query must reach the issuer and get its normal response.
  const response = await fetchProvider(issuer.authorizationEndpoint);
  assert.equal(response.status, 400);
  assert.deepEqual(await response.json(), { error: "invalid_request" });
});
