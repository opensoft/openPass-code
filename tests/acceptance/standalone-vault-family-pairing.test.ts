import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { directoryConnectors } from "../../src/human-vault/directory-config.ts";
import type { VaultAccount } from "../../src/human-vault/recovery-scope.ts";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

test("self-service family pairing is scoped, expiring, single-use and independent of vault access", async t => {
  let offset = 0;
  const clock = () => Date.now() + offset;
  const [port, tls, personalKeys, workKeys] = await Promise.all([
    reservePort(), createOidcTls(), createIdentityFixture(clock), createIdentityFixture(clock),
  ]);
  const origin = "https://127.0.0.1:" + port;
  const primary = await startOidcIssuer(tls, origin + "/auth/callback", personalKeys);
  const work = await startOidcIssuer(tls, origin + "/auth/callback/work", workKeys);
  const temp = await mkdtemp(join(tmpdir(), "openpass-family-pairing-"));
  const dbPath = join(temp, "vault.sqlite");
  const tokenFile = join(temp, "directory-token");
  let vault: ReturnType<typeof createVaultServer> | undefined;
  t.after(async () => {
    try {
      if (vault?.listening) await closeHttpsServer(vault);
      await Promise.all([primary.close(), work.close()]);
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });
  const token = randomBytes(32).toString("base64url");
  await writeFile(tokenFile, token, { mode: 0o600 });
  const https = trustedLoopbackFetch(tls.cert, [origin, primary.issuer, work.issuer]);
  const employee: VaultAccount = {
    subject: "employee", tenant: "company", organization: { id: "company", role: "member" },
    directory: { connector: "work", externalId: "employee-directory" },
    signIn: { allowPrimary: false, bindings: [{ issuer: work.issuer, subject: "work-subject" }] },
  };
  const organizer: VaultAccount = {
    subject: "organizer", tenant: "household", family: { id: "house", bootstrapOrganizer: true },
  };
  const secondEmployee: VaultAccount = {
    ...employee, subject: "second-employee", directory: { connector: "work", externalId: "second-directory" },
    signIn: { allowPrimary: false, bindings: [{ issuer: work.issuer, subject: "second-work-subject" }] },
  };
  vault = createVaultServer({
    origin, tls, dbPath, clock, oidc: primary, jwks: personalKeys.operatorJwks, oidcFetch: https,
    providers: [{ ...work, id: "work", label: "Work SSO", algorithm: "ES256", jwks: workKeys.operatorJwks }],
    directories: directoryConnectors([{ id: "work", tenant: "company", organization: "company", groups: [], tokenFile }]),
    accounts: [employee, secondEmployee, organizer, { subject: "relative", tenant: "household", family: { id: "house" } },
      { subject: "administrator", tenant: "company", organization: { id: "company", role: "administrator" } }],
  });
  vault.listen(port, "127.0.0.1");
  await once(vault, "listening");
  const request = (path: string, headers?: Record<string, string>, method = "GET", body?: object) =>
    https(new URL(path, origin), { redirect: "manual", headers, method, body: body && JSON.stringify(body),
      signal: AbortSignal.timeout(5000) });
  async function signIn(sub: string, provider: typeof primary, expected = 303) {
    provider.setClaims({ sub });
    const start = await request("/auth/login/" + (provider === work ? "work" : "primary"));
    assert.equal(start.status, 303);
    const auth = await request(start.headers.get("Location")!);
    const response = await request(auth.headers.get("Location")!, { Cookie: start.headers.getSetCookie()[0]!.split(";")[0]! });
    assert.equal(response.status, expected);
    const Cookie = response.headers.getSetCookie().find(value => value.startsWith("__Host-openpass-vault="))?.split(";")[0];
    if (expected !== 303) {
      assert.equal(Cookie, undefined);
      return;
    }
    assert.ok(Cookie);
    const { csrf } = await (await request("/v1/session", { Cookie })).json() as { csrf: string };
    return async <T = unknown>(path: string, status: number, method = "GET", body?: object, csrfToken = csrf): Promise<T> => {
      const response = await request(path, { Cookie, Origin: origin, "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        method, body);
      assert.equal(response.status, status, sub + " " + method + " " + path);
      return await response.json() as T;
    };
  }
  const reconcile = async (revision: number, active: boolean, externalId = "employee-directory") => {
    const response = await request("/v1/directory/work/user",
      { Authorization: "Bearer " + token, "Content-Type": "application/json" }, "PUT",
      { externalId, revision, active, groups: [] });
    assert.equal(response.status, 200);
    await response.json();
  };

  const endpoint = "/v1/family-benefit";
  let personal = (await signIn(organizer.subject, primary))!;
  const relative = (await signIn("relative", primary))!;
  const admin = (await signIn("administrator", primary))!;
  await reconcile(1, true);
  await signIn(employee.subject, primary, 401);
  let worker = (await signIn("work-subject", work))!;
  assert.deepEqual(await worker(endpoint, 200), { side: "work", phase: "unpaired" });
  assert.deepEqual(await personal(endpoint, 200), { side: "personal", phase: "unpaired" });
  await relative(endpoint, 403);
  await admin(endpoint, 403);
  await worker(endpoint + "/pair", 403, "POST", {}, "wrong-csrf");
  const first = await worker<{ code: string; expiresAt: number }>(endpoint + "/pair", 201, "POST", {});
  assert.match(first.code, /^[A-Za-z0-9_-]{43}$/);
  const second = await worker<{ code: string; expiresAt: number }>(endpoint + "/pair", 201, "POST", {});
  assert.notEqual(first.code, second.code);
  await personal(endpoint + "/pair/redeem", 403, "POST", { code: first.code });
  await relative(endpoint + "/pair/redeem", 403, "POST", { code: second.code });
  await admin(endpoint + "/pair/redeem", 403, "POST", { code: second.code });
  await worker(endpoint + "/pair/redeem", 403, "POST", { code: second.code });
  offset = 11 * 60_000;
  personal = (await signIn(organizer.subject, primary))!;
  worker = (await signIn("work-subject", work))!;
  await personal(endpoint + "/pair/redeem", 403, "POST", { code: second.code });
  const current = await worker<{ code: string }>(endpoint + "/pair", 201, "POST", {});
  {
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const rows = db.prepare("SELECT * FROM vault_family_pair_requests").all();
      assert.equal(rows.length, 1);
      assert.ok(!JSON.stringify(rows).includes(current.code));
    } finally { db.close(); }
  }
  await personal(endpoint + "/pair/redeem", 201, "POST", { code: current.code });
  await personal(endpoint + "/pair/redeem", 403, "POST", { code: current.code });
  await reconcile(1, true, "second-directory");
  const secondWorker = (await signIn("second-work-subject", work))!;
  const other = await secondWorker<{ code: string }>(endpoint + "/pair", 201, "POST", {});
  await personal(endpoint + "/pair/redeem", 403, "POST", { code: other.code });
  await reconcile(2, false, "second-directory");
  assert.deepEqual(await personal(endpoint, 200), { side: "personal", phase: "available", pairing: "self-service" });
  await worker(endpoint + "/pair", 403, "POST", {});
  await worker(endpoint + "/offer", 201, "POST", {});
  const pending = await personal<{ id: string; expiresAt: number }>(endpoint, 200);
  assert.ok(pending.id);
  assert.ok(pending.expiresAt > clock());
  await personal(endpoint + "/accept", 200, "POST", { id: pending.id });
  assert.deepEqual(await worker(endpoint, 200), { side: "work", phase: "active", id: pending.id, pairing: "self-service" });

  const personalVault = randomUUID();
  const item = randomUUID();
  const enc = (bytes: number) => Buffer.alloc(bytes).toString("base64url");
  const sealed = { iv: enc(12), data: enc(32) };
  const itemPath = "/v1/vault/" + personalVault + "/items/" + item;
  await personal("/v1/vault", 201, "PUT", { id: personalVault, salt: enc(16), wrapped: { iv: enc(12), data: enc(48) } });
  await personal(itemPath, 201, "PUT", { expectedVersion: 0, envelope: { summary: sealed, secret: sealed } });
  const saved = await personal(itemPath, 200);
  await worker(itemPath, 403);
  await personal(endpoint + "/pair/unlink", 200, "POST", {});
  {
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      assert.equal(db.prepare("SELECT phase FROM vault_family_benefits WHERE id = ?").get(pending.id)!.phase, "ended");
    } finally { db.close(); }
  }
  assert.deepEqual(await worker(endpoint, 200), { side: "work", phase: "unpaired" });
  assert.deepEqual(await personal(endpoint, 200), { side: "personal", phase: "unpaired" });
  await worker(endpoint + "/offer", 403, "POST", {});
  assert.deepEqual(await personal(itemPath, 200), saved);
  const fresh = await worker<{ code: string }>(endpoint + "/pair", 201, "POST", {});
  await reconcile(2, false);
  await personal(endpoint + "/pair/redeem", 403, "POST", { code: fresh.code });
  await reconcile(3, true);
  await personal(endpoint + "/pair/redeem", 403, "POST", { code: fresh.code });
  worker = (await signIn("work-subject", work))!;
  const again = await worker<{ code: string }>(endpoint + "/pair", 201, "POST", {});
  await personal(endpoint + "/pair/redeem", 201, "POST", { code: again.code });
  assert.deepEqual(await worker(endpoint, 200), { side: "work", phase: "ended", pairing: "self-service" });
  await worker(endpoint + "/pair/unlink", 200, "POST", {});
  assert.deepEqual(await personal(endpoint, 200), { side: "personal", phase: "unpaired" });

  const audit = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const entries = audit.prepare("SELECT action FROM vault_family_pair_audit ORDER BY rowid").all();
    assert.deepEqual(entries.map(row => row.action), ["issue", "issue", "issue", "redeem", "issue", "unpair", "issue",
      "issue", "redeem", "unpair"]);
    assert.ok(audit.prepare("SELECT 1 FROM vault_family_benefit_audit WHERE action = 'unpair'").get());
    assert.ok(!JSON.stringify(entries).includes(current.code));
    assert.equal(audit.prepare("SELECT COUNT(*) AS n FROM vault_family_pairs").get()!.n, 0);
  } finally { audit.close(); }
});
