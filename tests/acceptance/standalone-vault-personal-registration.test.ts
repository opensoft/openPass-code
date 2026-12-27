import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { createVaultServer } from "../../src/human-vault/server.ts";
import type { VaultServerOptions } from "../../src/human-vault/server.ts";
import { primaryOidc } from "../../src/human-vault/sign-in-config.ts";
import { createVaultBackup, releaseVaultRestore, restoreVaultBackup } from "../../src/human-vault/vault-backup.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

test("Personal registration requires explicit primary OIDC intent and persists an isolated account", async t => {
  const [port, tls, identity] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const directory = await mkdtemp(join(tmpdir(), "openpass-personal-registration-"));
  const origin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, origin + "/auth/callback", identity);
  const trusted = trustedLoopbackFetch(tls.cert, [origin, issuer.issuer]);
  const key = identity.operatorJwks.keys[0]!;
  const oidc = primaryOidc({ issuer: issuer.issuer, clientId: issuer.clientId,
    authorizationEndpoint: issuer.authorizationEndpoint, tokenEndpoint: issuer.tokenEndpoint,
    jwks: { keys: [{ kty: key.kty, crv: key.crv, x: key.x, y: key.y, kid: key.kid }] } });
  const dbPath = join(directory, "vault.sqlite");
  const options: VaultServerOptions = { origin, tls, dbPath, accounts: [], personalRegistration: true,
    oidc, jwks: oidc.jwks, oidcFetch: trusted };
  let server: ReturnType<typeof createVaultServer> | undefined;
  t.after(async () => {
    if (server?.listening) await closeHttpsServer(server);
    await issuer.close();
    await rm(directory, { recursive: true, force: true });
  });
  async function start(setting = true, path = dbPath, accounts: VaultServerOptions["accounts"] = []) {
    server = createVaultServer({ ...options, dbPath: path, accounts, personalRegistration: setting });
    server.listen(port, "127.0.0.1");
    await once(server, "listening");
  }
  const request = (path: string, cookie?: string, method = "GET", body?: object, csrf?: string) =>
    trusted(new URL(path, origin), { method, redirect: "manual", signal: AbortSignal.timeout(7000),
      headers: { ...(cookie && { Cookie: cookie }), ...(method === "POST" && { Origin: origin }),
        ...(body && { "Content-Type": "application/json", Origin: origin, "X-CSRF-Token": csrf ?? "" }) },
      body: body && JSON.stringify(body) });
  function sessionCookie(response: Response) {
    return response.headers.getSetCookie().find(line => line.startsWith("__Host-openpass-vault="))?.split(";", 1)[0];
  }
  async function signIn(path: "/auth/login" | "/auth/register", expected: number) {
    if (path === "/auth/register") {
      const confirmation = await request(path);
      assert.equal(confirmation.status, 200);
      assert.match(await confirmation.text(), /Continue to sign-in/);
    }
    const authorization = await request(path === "/auth/register" ? "/auth/register/start" : path,
      undefined, path === "/auth/register" ? "POST" : "GET");
    assert.equal(authorization.status, 303);
    const pending = authorization.headers.getSetCookie()
      .find(line => line.startsWith("__Host-openpass-oidc="))?.split(";", 1)[0];
    assert.ok(pending);
    const callback = await request(authorization.headers.get("Location")!);
    assert.equal(callback.status, 302);
    const result = await request(callback.headers.get("Location")!, pending);
    assert.equal(result.status, expected);
    return sessionCookie(result);
  }
  function registrations(path = dbPath) {
    const db = new DatabaseSync(path);
    try {
      return {
        accounts: db.prepare("SELECT subject, tenant, family FROM vault_registered_personal_accounts ORDER BY subject")
          .all().map(row => ({ ...row })),
        audit: db.prepare("SELECT subject, action FROM vault_personal_registration_audit ORDER BY subject")
          .all().map(row => ({ ...row })),
      };
    } finally { db.close(); }
  }

  await start();
  assert.match(await (await request("/")).text(), /id="register-link" href="\/auth\/register">/);
  assert.equal((await trusted(new URL("/auth/register/start", origin), { method: "POST", redirect: "manual",
    headers: { Origin: "https://untrusted.example.test" } })).status, 403);
  issuer.setClaims({ sub: "new-person", email: "employee@example.test" });
  assert.equal(await signIn("/auth/login", 401), undefined);
  assert.equal(registrations().accounts.length, 0);
  for (const invalid of [{ aud: "wrong-client" }, { nonce: "wrong-nonce" }, { iss: "https://wrong.example.test" }]) {
    issuer.setClaims({ sub: "new-person", ...invalid });
    assert.equal(await signIn("/auth/register", 401), undefined);
  }
  assert.equal(registrations().accounts.length, 0);

  issuer.setClaims({ sub: "new-person", email: "employee@example.test" });
  const first = await signIn("/auth/register", 303);
  assert.ok(first);
  const view = await (await request("/v1/session", first)).json() as {
    account: { subject: string; tenant: string }; csrf: string; familyAvailable?: boolean;
    organizationAdmin?: boolean;
  };
  assert.equal(view.account.subject, "new-person");
  assert.match(view.account.tenant, /^personal-[0-9a-f-]{36}$/);
  assert.equal(view.familyAvailable, true);
  assert.equal(view.organizationAdmin, undefined);
  assert.equal(await (await request("/v1/vault", first)).json(), null);
  assert.deepEqual(await (await request("/v1/vault-directory", first)).json(),
    { family: view.account.tenant, businesses: [], shared: [] });
  assert.deepEqual(registrations().accounts, [{ subject: "new-person", tenant: view.account.tenant,
    family: view.account.tenant }]);
  assert.deepEqual(registrations().audit, [{ subject: "new-person", action: "create" }]);

  const vaultId = randomUUID();
  const encoded = (size: number) => Buffer.alloc(size).toString("base64url");
  const created = await request("/v1/vault", first, "PUT", { id: vaultId, salt: encoded(16),
    wrapped: { iv: encoded(12), data: encoded(48) } }, view.csrf);
  assert.equal(created.status, 201);
  assert.equal((await (await request("/v1/vault", first)).json() as { id: string }).id, vaultId);
  assert.ok(await signIn("/auth/register", 303));
  assert.equal(registrations().accounts.length, 1);
  assert.equal(registrations().audit.length, 1);

  issuer.setClaims({ sub: "another-person", email: "employee@example.test" });
  const [second, concurrent] = await Promise.all([signIn("/auth/register", 303), signIn("/auth/register", 303)]);
  assert.ok(second && concurrent);
  const other = await (await request("/v1/session", second)).json() as { account: { tenant: string } };
  const repeated = await (await request("/v1/session", concurrent)).json() as { account: { tenant: string } };
  assert.equal(repeated.account.tenant, other.account.tenant);
  assert.notEqual(other.account.tenant, view.account.tenant);
  assert.equal(await (await request("/v1/vault", second)).json(), null);
  assert.equal(registrations().accounts.length, 2);
  assert.equal(registrations().audit.length, 2);

  await closeHttpsServer(server!);
  await start(false);
  assert.match(await (await request("/")).text(), /id="register-link" href="\/auth\/register" hidden/);
  assert.equal((await request("/auth/register")).status, 403);
  issuer.setClaims({ sub: "new-person" });
  const resumed = await signIn("/auth/login", 303);
  assert.ok(resumed);
  assert.equal((await (await request("/v1/session", resumed)).json() as { account: { tenant: string } }).account.tenant,
    view.account.tenant);
  assert.equal((await (await request("/v1/vault", resumed)).json() as { id: string }).id, vaultId);
  issuer.setClaims({ sub: "unregistered-person" });
  assert.equal(await signIn("/auth/login", 401), undefined);
  assert.equal(registrations().accounts.length, 2);

  const archive = join(directory, "personal.opb");
  const restored = join(directory, "restored.sqlite");
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072 });
  const { sha256 } = await createVaultBackup(dbPath, archive, publicKey);
  await restoreVaultBackup(archive, restored, privateKey, sha256);
  assert.deepEqual(registrations(restored).accounts, registrations().accounts);
  await releaseVaultRestore(restored, sha256);
  await closeHttpsServer(server!);
  await start(false, restored);
  issuer.setClaims({ sub: "new-person" });
  const recovered = await signIn("/auth/login", 303);
  assert.ok(recovered);
  assert.equal((await (await request("/v1/session", recovered)).json() as { account: { tenant: string } })
    .account.tenant, view.account.tenant);
  const restoredDb = new DatabaseSync(restored, { readOnly: true });
  try {
    assert.equal(restoredDb.prepare("SELECT id FROM vaults WHERE tenant = ?").get(view.account.tenant)?.id, vaultId);
  } finally { restoredDb.close(); }

  await closeHttpsServer(server!);
  const configuredPath = join(directory, "configured.sqlite");
  await start(true, configuredPath, [{ subject: "reserved", tenant: "protected" }]);
  issuer.setClaims({ sub: "reserved" });
  assert.equal(await signIn("/auth/register", 401), undefined);
  assert.equal(registrations(configuredPath).accounts.length, 0);
  const configured = await signIn("/auth/login", 303);
  assert.ok(configured);
  assert.equal((await (await request("/v1/session", configured)).json() as { account: { tenant: string } })
    .account.tenant, "protected");
});
