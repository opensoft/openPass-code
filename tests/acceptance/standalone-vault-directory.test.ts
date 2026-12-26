import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test, type TestContext } from "node:test";
import { directoryConnectors } from "../../src/human-vault/directory-config.ts";
import { openHumanVault } from "../../src/human-vault/store.ts";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

async function directoryFixture(t: TestContext) {
  const [port, tls, identity] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const origin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, origin + "/auth/callback", identity);
  const temp = await mkdtemp(join(tmpdir(), "openpass-directory-"));
  const dbPath = join(temp, "vault.sqlite");
  let vault: ReturnType<typeof createVaultServer> | undefined;
  t.after(async () => {
    try {
      if (vault?.listening) await closeHttpsServer(vault);
      await issuer.close();
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });
  const token = randomBytes(32).toString("base64url");
  const otherToken = randomBytes(32).toString("base64url");
  const tokenFile = join(temp, "local-directory-token");
  const otherTokenFile = join(temp, "other-directory-token");
  await Promise.all([writeFile(tokenFile, token + "\n", { mode: 0o600 }), writeFile(otherTokenFile, otherToken, { mode: 0o600 })]);
  const group = "qa-readers";
  const groupTwo = "qa-editors";
  const tenant = "tenant-a";
  const organization = "testing";
  const subject = "member";
  const externalId = "directory-object-a";
  const directories = directoryConnectors([
    { id: "work", tenant, organization, groups: [group, groupTwo], tokenFile },
    { id: "other", tenant: "tenant-b", organization, groups: [group], tokenFile: otherTokenFile },
  ]);
  const https = trustedLoopbackFetch(tls.cert, [origin, issuer.issuer]);
  vault = createVaultServer({
    origin, tls, dbPath, directories, oidc: issuer, jwks: identity.operatorJwks, oidcFetch: https,
    trustedAndroidCertificate: Array(32).fill("BC").join(":"),
    accounts: [
      { subject: "admin", tenant, organization: { id: organization, role: "administrator" } },
      { subject, tenant, organization: { id: organization, role: "member" }, directory: { connector: "work", externalId } },
      { subject: "foreign", tenant: "tenant-b", organization: { id: organization, role: "member" },
        directory: { connector: "other", externalId: "foreign-object" } },
    ],
  });
  vault.listen(port, "127.0.0.1");
  await once(vault, "listening");

  const request = (path: string, headers?: Record<string, string>, method = "GET", body?: object) =>
    https(new URL(path, origin), { redirect: "manual", headers, method, body: body && JSON.stringify(body),
      signal: AbortSignal.timeout(5000) });
  async function beginLogin(sub: string, path = "/auth/login") {
    const begin = await request(path);
    assert.equal(begin.status, 303);
    const provider = await request(begin.headers.get("Location")!);
    const Cookie = begin.headers.getSetCookie()[0]!.split(";", 1)[0]!;
    return () => {
      issuer.setClaims({ sub });
      return request(provider.headers.get("Location")!, { Cookie });
    };
  }
  async function pendingReturn(sub: string) {
    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    const finish = await beginLogin(sub, "/auth/android/start/" + challenge);
    const response = await finish();
    assert.equal(response.status, 303);
    assert.equal(sessionCookie(response), undefined);
    const target = new URL(response.headers.get("Location")!, origin);
    assert.equal(target.pathname, "/auth/android/finish");
    const code = target.hash.slice(1);
    assert.match(code, /^[a-zA-Z0-9_-]{43}$/);
    return () => request("/auth/android/redeem", { origin, "Content-Type": "application/json" }, "POST", { code, verifier });
  }
  async function signIn(sub: string, expected: number) {
    const finish = await beginLogin(sub);
    const response = await finish();
    assert.equal(response.status, expected);
    const Cookie = sessionCookie(response);
    if (expected !== 303) {
      assert.equal(Cookie, undefined);
      return;
    }
    assert.ok(Cookie);
    const { csrf } = await (await request("/v1/session", { Cookie })).json() as { csrf: string };
    return { call: async <T = unknown>(path: string, status: number, method = "GET", body?: object,
      headers?: Record<string, string>) => {
      const response = await request(path, {
        Cookie, "X-CSRF-Token": csrf, "Content-Type": "application/json", Origin: origin, ...headers,
      }, method, body);
      assert.equal(response.status, status, sub + " " + method + " " + path);
      return await response.json() as T;
    } };
  }
  const path = "/v1/directory/work/user";
  const update = (revision: number, active: boolean, groups: string[], id = externalId) =>
    ({ externalId: id, revision, active, groups });
  async function reconcile(body: ReturnType<typeof update>, status: number, key?: string, route = path) {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (key) headers.Authorization = "Bearer " + key;
    const result = await request(route, headers, "PUT", body);
    assert.equal(result.status, status);
    const text = await result.text();
    assert.ok(!text.includes(token) && !text.includes(otherToken));
    return JSON.parse(text);
  }
  async function sync(body: ReturnType<typeof update>, status = 200) {
    return reconcile(body, status, token);
  }
  return { signIn, beginLogin, pendingReturn, sync, reconcile, update, token, otherToken, path,
    subject, group, groupTwo, issuer, dbPath, tenant, organization, externalId, request };
}

test("standalone directory reconciliation activates scoped users and revokes access on suspension", async t => {
  const { signIn, sync, reconcile, update, token, otherToken, path, subject, group, groupTwo, dbPath } = await directoryFixture(t);
  const admin = (await signIn("admin", 303))!;
  const org = "/v1/organization";
  for (const name of [group, groupTwo, "unmanaged"]) await admin.call(org + "/group", 201, "POST", { group: name });
  await signIn(subject, 401);
  await reconcile(update(1, true, [group]), 401);
  await reconcile(update(1, true, [group]), 401, otherToken);
  await reconcile(update(1, true, [group], "foreign-object"), 401, token, "/v1/directory/other/user");
  await reconcile(update(1, true, [group], "foreign-object"), 403, token);
  await admin.call(path, 401, "PUT", update(1, true, [group]));
  await sync(update(1, true, ["unmanaged"]), 403);
  const initial = update(1, true, [group, groupTwo]);
  const responses = await Promise.all([sync(initial), sync(update(1, true, [groupTwo, group]))]);
  const normalized = { ...initial, groups: [groupTwo, group] };
  assert.deepEqual(responses, [normalized, normalized]);
  await sync(update(1, true, [group]), 409);
  await sync(update(2, true, [group, "unmanaged"]), 403);
  const { groups } = await admin.call<{ groups: { id: string; members: string[] }[] }>(org, 200);
  assert.deepEqual(groups, [{ id: groupTwo, members: [subject] }, { id: group, members: [subject] },
    { id: "unmanaged", members: [] }]);
  await admin.call(org + "/membership", 403, "PUT", { group, subject, active: false });
  await admin.call(org + "/membership", 200, "PUT", { group: "unmanaged", subject, active: true });

  const member = (await signIn(subject, 303))!;
  const id = randomUUID();
  const enc = (bytes: number) => Buffer.alloc(bytes).toString("base64url");
  const key = { salt: enc(16), wrapped: { iv: enc(12), data: enc(48) } };
  await member.call("/v1/vault", 201, "PUT", { id, ...key });
  const otherRoute = "/v1/directory/other/user";
  const foreignActivation = update(1, true, [], "foreign-object");
  assert.deepEqual(await reconcile(foreignActivation, 200, otherToken, otherRoute), foreignActivation);
  const foreign = (await signIn("foreign", 303))!;
  const foreignVault = randomUUID();
  await foreign.call("/v1/vault", 201, "PUT", { id: foreignVault, ...key });
  await foreign.call("/v1/vault/" + id + "/items", 403);
  await member.call("/v1/vault/" + foreignVault + "/items", 403);
  const adminVault = randomUUID();
  await admin.call("/v1/vault", 201, "PUT", { id: adminVault, ...key });
  const sealed = { iv: enc(12), data: enc(32) };
  async function share(owner: typeof member, vaultId: string, recipient: string) {
    const item = randomUUID();
    await owner.call("/v1/vault/" + vaultId + "/items/" + item, 201, "PUT",
      { expectedVersion: 0, envelope: { summary: sealed, secret: sealed } });
    const id = randomUUID();
    await owner.call("/v1/item-links/owned/" + item, 201, "POST",
      { id, expectedVersion: 1, recipient, durationSeconds: 300, sealed });
    return "/v1/item-links/" + id;
  }
  const toMember = await share(admin, adminVault, subject);
  const fromMember = await share(member, id, "admin");
  await member.call(toMember, 200);
  await admin.call(fromMember, 200);
  const deviceHeaders = { "x-openpass-vault": id };
  const { proof } = await member.call<{ proof: string }>("/v1/offline-devices", 201, "POST", {}, deviceHeaders);
  const proofHeaders = { ...deviceHeaders, "x-openpass-device": proof };
  await member.call("/v1/offline-devices/current", 200, "GET", undefined, proofHeaders);
  const shared = "/v1/shared-vaults/" + randomUUID();
  await admin.call(shared, 201, "PUT", key);
  await admin.call(shared + "/members", 200, "PUT", { subject, role: "editor" });
  await admin.call(org + "/policy", 200, "PUT", { vault: shared.split("/").at(-1), group, limit: "viewer" });
  await member.call(shared + "/items", 200);
  const memberOwned = "/v1/shared-vaults/" + randomUUID();
  await member.call(memberOwned, 201, "PUT", key);
  await member.call(memberOwned + "/members", 200, "PUT", { subject: "admin", role: "editor" });
  const rotationRequired = async () => (await admin.call<{ rotationRequired: boolean }>(shared, 200)).rotationRequired;
  assert.equal(await rotationRequired(), false);
  await sync(update(2, true, [groupTwo]));
  await member.call(shared, 403);
  assert.equal(await rotationRequired(), true);
  await member.call("/v1/session", 200);
  await sync(update(3, false, [groupTwo]), 400);
  const suspended = update(3, false, []);
  assert.deepEqual(await sync(suspended), suspended);
  assert.deepEqual(await sync(suspended), suspended);
  assert.equal((await admin.call<{ rotationRequired: boolean }>(memberOwned, 200)).rotationRequired, true);
  const sharedWrite = { expectedVersion: 0, envelope: { summary: sealed, secret: sealed } };
  await admin.call(memberOwned + "/items/" + randomUUID(), 409, "PUT", sharedWrite);
  await sync(update(2, true, [group]), 409);
  await member.call("/v1/session", 401);
  await member.call("/v1/vault", 401);
  await member.call("/v1/vault-directory", 401);
  await member.call("/v1/offline-devices/current", 401, "GET", undefined, proofHeaders);
  await signIn(subject, 401);
  assert.equal((await foreign.call<{ id: string }>("/v1/vault", 200)).id, foreignVault);
  const freshForeign = (await signIn("foreign", 303))!;
  assert.equal((await freshForeign.call<{ id: string }>("/v1/vault", 200)).id, foreignVault);
  await freshForeign.call(shared, 403);
  await sync(update(4, true, [group]));
  await member.call("/v1/session", 401);
  const reactivated = (await signIn(subject, 303))!;
  assert.equal((await reactivated.call<{ id: string }>("/v1/vault", 200)).id, id);
  await reactivated.call("/v1/offline-devices/current", 403, "GET", undefined, proofHeaders);
  await reactivated.call(shared, 403);
  await reactivated.call(toMember, 403);
  await admin.call(fromMember, 403);
  const rows = await admin.call<{ groups: { id: string; members: string[] }[] }>(org, 200);
  assert.deepEqual(rows.groups, [{ id: groupTwo, members: [] }, { id: group, members: [subject] },
    { id: "unmanaged", members: [] }]);

  const audit = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const events = audit.prepare("SELECT connector, revision, active FROM vault_directory_audit ORDER BY connector, revision").all();
    assert.deepEqual(events.map(Object.values), [
      ["other", 1, 1], ["work", 1, 1], ["work", 2, 1], ["work", 3, 0], ["work", 4, 1],
    ]);
  } finally {
    audit.close();
  }
});

function sessionCookie(response: Response) {
  return response.headers.getSetCookie().find(value => value.startsWith("__Host-openpass-vault="))?.split(";", 1)[0];
}

function expectDenied(response: Response) {
  assert.equal(response.status, 401);
  assert.equal(response.headers.get("Location"), null);
  assert.equal(sessionCookie(response), undefined);
}

test("directory activation requires fresh browser and Android sign-in without invalidating unrelated requests", async t => {
  const { signIn, beginLogin, pendingReturn, subject, sync, update, group, reconcile, otherToken, request } =
    await directoryFixture(t);
  const admin = (await signIn("admin", 303))!;
  await admin.call("/v1/organization/group", 201, "POST", { group });

  const beforeProvisioning = await beginLogin(subject);
  await sync(update(1, true, [group]));
  expectDenied(await beforeProvisioning());

  const duringMembershipChange = await pendingReturn(subject);
  await sync(update(2, true, []));
  await sync(update(2, true, []));
  await sync(update(1, false, []), 409);
  const accepted = await duringMembershipChange();
  assert.equal(accepted.status, 200);
  const activeCookie = sessionCookie(accepted);
  assert.ok(activeCookie);
  expectDenied(await duringMembershipChange());

  await reconcile(update(1, true, [], "foreign-object"), 200, otherToken, "/v1/directory/other/user");
  const otherTenant = await pendingReturn("foreign");
  const priorBrowser = await beginLogin(subject);
  const priorPhone = await pendingReturn(subject);
  await sync(update(3, false, []));
  const whileSuspended = await beginLogin(subject);
  const appWhileSuspended = await beginLogin(subject, "/auth/android/start/" + randomBytes(32).toString("base64url"));
  expectDenied(await appWhileSuspended());
  await sync(update(4, true, [group]));
  expectDenied(await whileSuspended());
  expectDenied(await priorBrowser());
  expectDenied(await priorPhone());
  expectDenied(await priorPhone());
  assert.equal((await request("/v1/session", { Cookie: activeCookie })).status, 401);

  for (const redeem of [otherTenant, await pendingReturn(subject)]) {
    const result = await redeem();
    assert.equal(result.status, 200);
    const Cookie = sessionCookie(result);
    assert.ok(Cookie);
    assert.equal((await request("/v1/session", { Cookie })).status, 200);
  }
});

test("a directory change on another connection during token exchange requires a fresh sign-in", async t => {
  const { beginLogin, signIn, subject, sync, update, issuer, dbPath, tenant, organization, externalId } =
    await directoryFixture(t);
  await sync(update(1, true, []));
  const other = openHumanVault(dbPath);
  const target = {
    account: { issuer: issuer.issuer, tenant, subject }, binding: { connector: "work", externalId },
    scope: { id: "work", tenant, organization, groups: [] },
  };
  try {
    const first = other.directory.epoch(target);
    assert.ok(first);
    const pending = await beginLogin(subject);
    issuer.setTransform(async assertion => {
      other.directory.reconcile(target, update(2, false, []), randomUUID());
      other.directory.reconcile(target, update(3, true, []), randomUUID());
      return assertion;
    });
    expectDenied(await pending());
    const current = other.directory.epoch(target);
    assert.ok(current);
    assert.notEqual(first, current);
    issuer.setTransform();
    await signIn(subject, 303);
  } finally {
    other.close();
  }
});
