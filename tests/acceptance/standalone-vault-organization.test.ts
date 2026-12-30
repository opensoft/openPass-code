import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { organizationScope } from "../../src/human-vault/organizations.ts";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

test("additional business memberships require distinct bounded IDs and confer no extra roles", () => {
  const primary = { id: "one", role: "member" };
  for (const memberOf of [["one"], ["two", "two"], ["Other"], [null], [{ id: "two", role: "administrator" }],
    "two", Array.from({ length: 17 }, (_, i) => "id" + i)]) {
    assert.throws(() => organizationScope({ ...primary, memberOf }), TypeError);
  }
});

test("organization restrictions cap direct grants and apply to existing sessions within the configured scope", async t => {
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const origin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, origin + "/auth/callback", identities);
  const directory = await mkdtemp(join(tmpdir(), "openpass-organization-"));
  const dbPath = join(directory, "vault.sqlite");
  const https = trustedLoopbackFetch(tls.cert, [origin, issuer.issuer]);
  const permission = (subject: string, role: "administrator" | "member", id = "acme", tenant = "tenant-a") =>
    ({ subject, tenant, organization: { id, role } });
  const server = createVaultServer({
    tls, origin, dbPath, oidc: issuer, jwks: identities.operatorJwks, oidcFetch: https,
    accounts: [permission("owner", "administrator"), permission("admin", "administrator"), permission("member", "member"),
      { subject: "multi", tenant: "tenant-a", organization: { id: "other", role: "member", memberOf: ["acme"] } },
      permission("viewer", "member"), permission("other-org", "administrator", "other"),
      permission("other-tenant", "administrator", "acme", "tenant-b"),
      { subject: "unconfigured", tenant: "tenant-a" }, { subject: "guest", tenant: "tenant-a", sharedGuest: true }],
  });
  t.after(async () => {
    try {
      if (server.listening) await closeHttpsServer(server);
      await issuer.close();
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
  server.listen(port, "127.0.0.1");
  await once(server, "listening");

  const transport = (path: string, headers?: Record<string, string>, method = "GET", body?: object) =>
    https(new URL(path, origin), { headers, method, redirect: "manual",
      body: body && JSON.stringify(body), signal: AbortSignal.timeout(5000) });

  async function signIn(subject: string) {
    issuer.setClaims({ sub: subject });
    const begin = await transport("/auth/login");
    assert.equal(begin.status, 303);
    const redirect = await transport(begin.headers.get("Location")!);
    const finish = await transport(redirect.headers.get("Location")!, { Cookie: begin.headers.getSetCookie()[0]!.split(";", 1)[0]! });
    assert.equal(finish.status, 303);
    const Cookie = finish.headers.getSetCookie().find(value => value.startsWith("__Host-openpass-vault="))!.split(";", 1)[0]!;
    const { csrf, organizationAdmin } = await (await transport("/v1/session", { Cookie })).json() as
      { csrf: string; organizationAdmin?: boolean };
    return { organizationAdmin, request: async <T = unknown>(path: string, status: number, method = "GET", body?: object, withCsrf = true) => {
      const headers: Record<string, string> = { Cookie, Origin: origin, "Content-Type": "application/json" };
      if (withCsrf) headers["X-CSRF-Token"] = csrf;
      const result = await transport(path, headers, method, body);
      assert.equal(result.status, status, `${subject} ${method} ${path}`);
      return await result.json() as T;
    } };
  }

  const owner = await signIn("owner");
  const admin = await signIn("admin");
  const member = await signIn("member");
  const viewer = await signIn("viewer");
  const multi = await signIn("multi");
  const foreignOrg = await signIn("other-org");
  const foreignTenant = await signIn("other-tenant");
  const unconfigured = await signIn("unconfigured");
  const guest = await signIn("guest");
  assert.equal(owner.organizationAdmin, true);
  assert.equal(member.organizationAdmin, undefined);
  const organization = "/v1/organization";
  const picker = "/v1/vault-directory";
  await guest.request(picker, 403);
  await multi.request(organization, 403);
  assert.deepEqual(await multi.request(picker, 200), {
    family: null, businesses: [{ id: "other", vaults: [] }, { id: "acme", vaults: [] }], shared: [],
  });
  const shared = "/v1/shared-vaults";
  const id = randomUUID();
  const legacy = randomUUID();
  const vault = shared + "/" + id;
  const item = vault + "/items/" + randomUUID();
  const group = "qa-readers";
  const payload = (subject: string, active = true) => ({ group, subject, active });
  const policy = { vault: id, group, limit: "viewer" };
  const encoded = (size: number, byte = 0) => Buffer.alloc(size, byte).toString("base64url");
  const wrap = { salt: encoded(16), wrapped: { iv: encoded(12), data: encoded(48) } };
  let rotationEpoch = 0;
  const replacement = (expectedKeyGeneration: number, items: object[]) => ({
    expectedKeyGeneration, expectedRotationEpoch: rotationEpoch, items, salt: encoded(16, expectedKeyGeneration),
    wrapped: { iv: encoded(12, expectedKeyGeneration), data: encoded(48, expectedKeyGeneration) },
  });
  const rotationPath = vault + "/rotation";
  const open = () => owner.request<{ rotationRequired: boolean; keyGeneration: number; rotationEpoch: number }>(vault, 200);

  await owner.request(vault, 201, "PUT", wrap);
  await owner.request(shared + "/" + legacy, 201, "PUT", wrap);
  await owner.request(vault + "/members", 200, "PUT", { subject: "member", role: "editor" });
  await owner.request(vault + "/members", 200, "PUT", { subject: "viewer", role: "viewer" });
  await owner.request(vault + "/members", 200, "PUT", { subject: "other-org", role: "editor" });
  await owner.request(vault + "/members", 200, "PUT", { subject: "guest", role: "guest" });
  await owner.request(shared + "/" + legacy + "/members", 200, "PUT", { subject: "member", role: "editor" });

  for (const actor of [member, unconfigured, guest]) {
    await actor.request(organization, 403);
    await actor.request(organization + "/group", 403, "POST", { group });
  }
  await owner.request(organization + "/group", 403, "POST", { group }, false);
  await owner.request(organization + "/group", 201, "POST", { group });
  await owner.request(organization + "/group", 409, "POST", { group });
  for (const actor of [foreignOrg, foreignTenant]) {
    await actor.request(organization + "/group", 201, "POST", { group });
    await actor.request(organization + "/policy", 403, "PUT", policy);
    assert.deepEqual((await actor.request<{ vaults: unknown[] }>(organization, 200)).vaults, []);
  }
  for (const subject of ["other-org", "other-tenant", "guest", "unconfigured"]) {
    await admin.request(organization + "/membership", 403, "PUT", payload(subject));
  }
  await admin.request(organization + "/policy", 403, "PUT", policy);
  await owner.request(organization + "/policy", 200, "PUT", policy);
  await owner.request(vault + "/members", 403, "PUT", { subject: "other-org", role: "editor" });
  for (const actor of [member, foreignOrg, guest]) await actor.request(vault, 403);
  assert.equal((await open()).rotationRequired, true);
  const firstEpoch = (await open()).rotationEpoch;
  assert.ok(firstEpoch > 0);
  rotationEpoch = firstEpoch;
  await owner.request(vault + "/members", 200, "PUT", { subject: "guest", role: null });
  rotationEpoch = (await open()).rotationEpoch;
  assert.ok(rotationEpoch > firstEpoch);
  const { expectedRotationEpoch: omitted, ...withoutEpoch } = replacement(1, []);
  assert.ok(omitted > 0);
  await owner.request(rotationPath, 400, "PUT", withoutEpoch);
  await owner.request(rotationPath, 409, "PUT", { ...replacement(1, []), expectedRotationEpoch: firstEpoch });
  assert.equal((await open()).keyGeneration, 1);
  await owner.request(rotationPath, 200, "PUT", replacement(1, []));

  await admin.request(organization + "/membership", 200, "PUT", payload("admin"));
  const emptyCompany = { id: "acme", vaults: [] };
  assert.deepEqual(await admin.request(picker, 200), { family: null, businesses: [emptyCompany], shared: [] });
  await admin.request(organization + "/membership", 200, "PUT", payload("multi"));
  await multi.request(vault, 403);
  await owner.request(vault + "/members", 200, "PUT", { subject: "multi", role: "editor" });
  const managed = { id: "acme", vaults: [{ id, role: "viewer", group }] };
  assert.deepEqual(await multi.request(picker, 200), {
    family: null, businesses: [{ id: "other", vaults: [] }, managed], shared: [],
  });
  assert.equal((await multi.request<{ role: string }>(vault, 200)).role, "viewer");
  await admin.request(vault, 403);
  await admin.request(vault + "/items", 403);
  for (const subject of ["member", "viewer"]) {
    await admin.request(organization + "/membership", 200, "PUT", payload(subject));
  }
  assert.equal((await member.request<{ role: string }>(vault, 200)).role, "viewer");
  assert.ok((await member.request<{ id: string; role: string }[]>(shared, 200)).some((row) => row.id === id && row.role === "viewer"));
  const personalShares = [{ id: legacy, role: "editor" }];
  assert.deepEqual(await member.request(picker, 200), { family: null, businesses: [managed], shared: personalShares });
  const sealed = { iv: encoded(12), data: encoded(32) };
  const write = { expectedVersion: 0, keyGeneration: 2, envelope: { summary: sealed, secret: sealed } };
  await member.request(item, 403, "PUT", write);
  await admin.request(organization + "/policy", 200, "PUT", { ...policy, limit: "editor" });
  assert.equal((await member.request<{ role: string }>(vault, 200)).role, "editor");
  assert.equal((await viewer.request<{ role: string }>(vault, 200)).role, "viewer");
  await member.request(item, 201, "PUT", write);
  const secondItem = vault + "/items/" + randomUUID();
  await member.request(secondItem, 201, "PUT", write);
  await admin.request(organization + "/membership", 200, "PUT", payload("member", false));
  assert.deepEqual(await member.request(picker, 200), { family: null, businesses: [emptyCompany], shared: personalShares });
  await member.request(vault, 403);
  await member.request(vault + "/items", 403);
  await member.request(item, 403, "PUT", { ...write, expectedVersion: 1 });
  assert.deepEqual(await member.request(shared, 200), [{ id: legacy, role: "editor" }]);
  assert.equal((await owner.request<{ role: string }>(vault, 200)).role, "owner");
  assert.equal((await open()).rotationRequired, true);
  const previousEpoch = rotationEpoch;
  rotationEpoch = (await open()).rotationEpoch;
  assert.ok(rotationEpoch > previousEpoch);
  await owner.request(item, 409, "PUT", { ...write, expectedVersion: 1 });
  await viewer.request(rotationPath, 403, "PUT", replacement(2, []));
  await owner.request(rotationPath, 409, "PUT", replacement(2, []));
  const previousItems = await owner.request<{ id: string; version: number; envelope: typeof write.envelope }[]>(
    vault + "/items", 200);
  const ciphertext = { iv: encoded(12, 9), data: encoded(32, 9) };
  const updates = previousItems.map(row => ({ ...row, envelope: { summary: ciphertext, secret: ciphertext } }));
  await owner.request(rotationPath, 409, "PUT", replacement(2, [updates[0]!, { ...updates[1]!, version: 2 }]));
  assert.deepEqual(await owner.request(vault + "/items", 200), previousItems);
  assert.equal((await open()).rotationRequired, true);
  assert.deepEqual(await owner.request(rotationPath, 200, "PUT", replacement(2, updates)), { keyGeneration: 3 });
  assert.equal((await open()).rotationRequired, false);
  assert.deepEqual(await owner.request(vault + "/items", 200), updates);
  await member.request(vault, 403);
  await owner.request(item, 409, "PUT", { ...write, expectedVersion: 1 });
  await owner.request(item, 409, "PUT", { expectedVersion: 1, envelope: write.envelope });
  await owner.request(item, 201, "PUT", { ...write, expectedVersion: 1, keyGeneration: 3 });
  const incident = randomUUID();
  const incidentPath = vault + "/incidents/" + incident;
  const archived = { iv: encoded(12, 5), data: encoded(32, 5) };
  const currentCase = { iv: encoded(12, 6), data: encoded(32, 6) };
  const incidentWrite = { item: item.split("/").at(-1), expectedItemVersion: 2,
    keyGeneration: 3, expectedVersion: 0, sealed: archived };
  await owner.request(incidentPath, 409, "PUT", { ...incidentWrite, expectedItemVersion: 1 });
  await owner.request(incidentPath, 409, "PUT", { ...incidentWrite, keyGeneration: 2 });
  assert.deepEqual(await owner.request(incidentPath, 200, "PUT", incidentWrite), { version: 1 });
  await owner.request(incidentPath, 409, "PUT", incidentWrite);
  assert.deepEqual(await owner.request(incidentPath, 200, "PUT", {
    ...incidentWrite, expectedVersion: 1, sealed: currentCase,
  }), { version: 2 });
  const cases = [{ id: incident, item: incidentWrite.item, version: 2, sealed: currentCase }];
  assert.deepEqual(await viewer.request(vault + "/incidents", 200), cases);
  assert.deepEqual(await owner.request(incidentPath + "/revisions/0", 200),
    { revisions: [{ version: 1, sealed: archived }], hasMore: false });
  await member.request(vault + "/incidents", 403);
  await owner.request(incidentPath, 409, "PUT", { ...incidentWrite, expectedVersion: 2,
    item: secondItem.split("/").at(-1), sealed: currentCase });

  const audit = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const events = audit.prepare(`
      SELECT actor, action, target, organization, group_id, access_limit FROM vault_organization_audit
      WHERE vault = ? OR (action = 'remove_member' AND target = 'member') ORDER BY rowid
    `).all(id);
    assert.deepEqual(events.map(Object.values), [
      ["owner", "set_vault_policy", null, "acme", group, "viewer"],
      ["admin", "set_vault_policy", null, "acme", group, "editor"],
      ["admin", "remove_member", "member", "acme", group, null],
    ]);
  } finally {
    audit.close();
  }
  const emptyGroup = "qa-empty";
  await admin.request(organization + "/group", 201, "POST", { group: emptyGroup });
  await admin.request(organization + "/policy", 200, "PUT", { ...policy, group: emptyGroup });
  await viewer.request(vault, 403);
  await viewer.request(vault + "/incidents", 403);
  assert.equal((await open()).rotationRequired, true);
  await owner.request(incidentPath, 409, "PUT", { ...incidentWrite, expectedVersion: 2, sealed: currentCase });
  const heldState = await open();
  const stagedEpoch = heldState.rotationEpoch;
  const stagedGeneration = heldState.keyGeneration;
  rotationEpoch = stagedEpoch;
  const originalItems = await owner.request<{ id: string; version: number; envelope: typeof write.envelope }[]>(
    vault + "/items", 200);
  await owner.request(rotationPath, 409, "PUT", replacement(stagedGeneration,
    originalItems.map(row => ({ ...row, envelope: { summary: ciphertext, secret: ciphertext } }))));
  const start = { expectedKeyGeneration: stagedGeneration, expectedRotationEpoch: stagedEpoch,
    salt: encoded(16, 20), wrapped: { iv: encoded(12, 20), data: encoded(48, 20) } };
  await owner.request(rotationPath + "/start", 409, "POST", { ...start, expectedKeyGeneration: stagedGeneration - 1 });
  await owner.request(rotationPath + "/start", 200, "POST", start);
  await viewer.request(rotationPath, 403);
  const stagedStatus = await owner.request<{
    stage: { key: object; stageKeyDigest: string }; rotationRequired: boolean
  }>(rotationPath, 200);
  assert.equal(stagedStatus.rotationRequired, true);
  assert.deepEqual(stagedStatus.stage.key, { salt: start.salt, wrapped: start.wrapped });
  const stageKeyDigest = stagedStatus.stage.stageKeyDigest;
  const page = (rows: object[], expectedRotationEpoch = stagedEpoch) =>
    ({ expectedKeyGeneration: stagedGeneration, expectedRotationEpoch, stageKeyDigest, rows });
  const finish = (expectedRotationEpoch = stagedEpoch) =>
    ({ expectedKeyGeneration: stagedGeneration, expectedRotationEpoch, stageKeyDigest });
  const itemRows = originalItems.map(row => ({ kind: "item", id: row.id, version: row.version,
    sealed: { summary: { iv: encoded(12, 21), data: encoded(32, 21) },
      secret: { iv: encoded(12, 21), data: encoded(32, 21) } } }));
  const caseRow = { kind: "case", id: incident, version: 2,
    sealed: { iv: encoded(12, 22), data: encoded(32, 22) } };
  const archiveRow = { kind: "revision", id: incident, version: 1,
    sealed: { iv: encoded(12, 23), data: encoded(32, 23) } };
  await owner.request(rotationPath + "/page", 200, "PUT", page([itemRows[0]!]));
  await owner.request(rotationPath + "/page", 200, "PUT", page([itemRows[0]!]));
  await owner.request(rotationPath + "/page", 409, "PUT", page([itemRows[0]!, itemRows[0]!]));
  const conflicting = { summary: { iv: encoded(12, 24), data: encoded(32, 24) },
    secret: { iv: encoded(12, 24), data: encoded(32, 24) } };
  await owner.request(rotationPath + "/page", 409, "PUT", page([{ ...itemRows[0]!, sealed: conflicting }]));
  await owner.request(rotationPath + "/finish", 409, "POST", finish());
  assert.equal((await open()).rotationRequired, true);
  assert.deepEqual(await owner.request(vault + "/items", 200), originalItems);
  await owner.request(vault + "/members", 200, "PUT", { subject: "multi", role: null });
  const newerEpoch = (await open()).rotationEpoch;
  assert.ok(newerEpoch > stagedEpoch);
  await owner.request(rotationPath + "/finish", 409, "POST", finish());
  await owner.request(rotationPath + "/start", 409, "POST", start);
  await owner.request(rotationPath + "/start", 200, "POST", { ...start, expectedRotationEpoch: newerEpoch });
  assert.deepEqual((await owner.request<{ stage: object }>(rotationPath, 200)).stage,
    { key: { salt: start.salt, wrapped: start.wrapped }, stageKeyDigest });
  await owner.request(rotationPath + "/page", 200, "PUT", page(itemRows, newerEpoch));
  await owner.request(rotationPath + "/finish", 409, "POST", finish(newerEpoch));
  await owner.request(rotationPath + "/page", 200, "PUT", page([caseRow, archiveRow], newerEpoch));
  const changedActive = new DatabaseSync(dbPath);
  try {
    changedActive.prepare("UPDATE shared_vault_items SET envelope = ? WHERE vault = ? AND id = ?")
      .run(JSON.stringify({ summary: { iv: encoded(12, 30), data: encoded(32, 30) },
        secret: { iv: encoded(12, 30), data: encoded(32, 30) } }), id, originalItems[0]!.id);
  } finally {
    changedActive.close();
  }
  await owner.request(rotationPath + "/finish", 409, "POST", finish(newerEpoch));
  const restoreActive = new DatabaseSync(dbPath);
  try {
    restoreActive.prepare("UPDATE shared_vault_items SET envelope = ? WHERE vault = ? AND id = ?")
      .run(JSON.stringify(originalItems[0]!.envelope), id, originalItems[0]!.id);
  } finally {
    restoreActive.close();
  }
  assert.equal((await open()).rotationRequired, true);
  assert.deepEqual(await owner.request(rotationPath + "/finish", 200, "POST", finish(newerEpoch)),
    { keyGeneration: stagedGeneration + 1 });
  assert.equal((await open()).rotationRequired, false);
  assert.deepEqual(await owner.request(vault + "/items", 200),
    itemRows.map(row => ({ id: row.id, version: row.version, envelope: row.sealed })));
  const rotated = new DatabaseSync(dbPath, { readOnly: true });
  try {
    assert.equal(rotated.prepare("SELECT sealed FROM shared_incident_history WHERE vault = ? AND id = ?")
      .get(id, incident)?.sealed, JSON.stringify(caseRow.sealed));
    assert.equal(rotated.prepare("SELECT sealed FROM shared_incident_revisions WHERE vault = ? AND id = ?")
      .get(id, incident)?.sealed, JSON.stringify(archiveRow.sealed));
    assert.equal(rotated.prepare("SELECT COUNT(*) AS total FROM shared_rotation_rows WHERE vault = ?")
      .get(id)?.total, 0);
  } finally {
    rotated.close();
  }
});
