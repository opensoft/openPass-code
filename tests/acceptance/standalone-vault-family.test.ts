import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test, type TestContext } from "node:test";
import { familyScope } from "../../src/human-vault/families.ts";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

async function familyFixture(t: TestContext, sharedGroups?: string[]) {
  const [port, tls, identities, directory] = await Promise.all([
    reservePort(), createOidcTls(), createIdentityFixture(), mkdtemp(join(tmpdir(), "openpass-family-")),
  ]);
  const origin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, origin + "/auth/callback", identities);
  const https = trustedLoopbackFetch(tls.cert, [origin, issuer.issuer]);
  const dbPath = join(directory, "vault.sqlite");
  const family = { id: "test-family", sharedGroups };
  const organizer = identities.ids.operatorSubject;
  const eligible = (subject: string) => ({ subject, tenant: "one", family });
  let now = Date.now();
  let server: ReturnType<typeof createVaultServer> | undefined;
  t.after(async () => {
    try {
      if (server?.listening) await closeHttpsServer(server);
      await issuer.close();
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
  server = createVaultServer({
    tls, origin, dbPath, oidc: issuer, jwks: identities.operatorJwks, oidcFetch: https, clock: () => now,
    accounts: [
      { ...eligible(organizer), family: { ...family, bootstrapOrganizer: true } },
      eligible("member"), eligible("candidate"), eligible("other"),
      { ...eligible("other-group"), family: { ...family, sharedGroups: ["finance"] } },
      { ...eligible("other-family"), family: { ...family, id: "other-family", bootstrapOrganizer: true } },
      { ...eligible("other-tenant"), tenant: "two", family: { ...family, bootstrapOrganizer: true } },
      { subject: "unconfigured", tenant: "one" },
    ],
  });
  server.listen(port, "127.0.0.1");
  await once(server, "listening");
  function request(path: string, cookie?: string, payload?: object, csrf?: string, method = payload ? "POST" : "GET") {
    const headers = new Headers();
    if (cookie) headers.set("Cookie", cookie);
    if (payload) {
      headers.set("Origin", origin);
      headers.set("Content-Type", "application/json");
    }
    if (csrf) headers.set("X-CSRF-Token", csrf);
    return https(new URL(path, origin), {
      method, headers, body: payload && JSON.stringify(payload), redirect: "manual", signal: AbortSignal.timeout(5000),
    });
  }

  async function signIn(subject: string) {
    const iat = Math.floor(now / 1000);
    issuer.setClaims({ sub: subject, iat, exp: iat + 600 });
    const begin = await request("/auth/login");
    assert.equal(begin.status, 303);
    const redirect = await request(begin.headers.get("Location")!);
    const finish = await request(redirect.headers.get("Location")!, begin.headers.getSetCookie()[0]!.split(";", 1)[0]);
    assert.equal(finish.status, 303);
    const cookie = finish.headers.getSetCookie().find(line => line.startsWith("__Host-openpass-vault="))!.split(";", 1)[0];
    const session = await (await request("/v1/session", cookie)).json() as { csrf: string; familyAvailable?: boolean };
    return {
      available: session.familyAvailable,
      read: (path: string) => request(path, cookie),
      mutate: (action: string, payload: object) => request("/v1/family/" + action, cookie, payload, session.csrf),
      post: (path: string, payload: object) => request(path, cookie, payload, session.csrf),
      put: (path: string, payload: object) => request(path, cookie, payload, session.csrf, "PUT"),
      createVault: (payload: object) => request("/v1/vault", cookie, payload, session.csrf, "PUT"),
      withoutCsrf: (payload: object) => request("/v1/family/invite", cookie, payload),
    };
  }

  async function expectStatus(response: Promise<Response>, status: number) {
    const res = await response;
    assert.equal(res.status, status);
    return res.json();
  }

  return { request, dbPath, organizer, family, signIn, expectStatus, expire: () => { now += 48 * 60 * 60 * 1000; } };
}

test("standalone family membership binds invitations and current authority to configured identities", async t => {
  const { request, dbPath, organizer, family, signIn, expectStatus, expire } = await familyFixture(t);
  const view = "/v1/family";
  assert.equal((await request("/family/")).status, 200);
  await expectStatus(request(view), 401);
  const picker = "/v1/vault-directory";
  const standalone = { family: null, businesses: [], shared: [] };
  await expectStatus(request(picker), 401);
  let admin = await signIn(organizer);
  let member = await signIn("member");
  const other = await signIn("other");
  const wrongFamily = await signIn("other-family");
  const wrongTenant = await signIn("other-tenant");
  const unconfigured = await signIn("unconfigured");
  assert.equal(admin.available, true);
  assert.equal(unconfigured.available, undefined);
  await expectStatus(unconfigured.read(view), 403);
  await expectStatus(admin.withoutCsrf({ subject: "member" }), 403);
  for (const subject of [organizer, "unconfigured", "other-family", "other-tenant"]) {
    await expectStatus(admin.mutate("invite", { subject }), 403);
  }
  await expectStatus(member.mutate("invite", { subject: "other" }), 403);
  const { id: invitedId } = await expectStatus(admin.mutate("invite", { subject: "member" }), 201) as { id: string };
  const invitation = { id: invitedId };
  await expectStatus(admin.mutate("invite", { subject: "member" }), 409);
  await expectStatus(admin.mutate("promote", invitation), 409);
  for (const account of [admin, other, wrongFamily, wrongTenant]) {
    await expectStatus(account.mutate("accept", invitation), 403);
  }
  await expectStatus(wrongFamily.mutate("remove", invitation), 403);
  await expectStatus(wrongTenant.mutate("remove", invitation), 403);
  const pending = await expectStatus(member.read(view), 200) as { invitation: { id: string }; members: object[] };
  assert.equal(pending.invitation.id, invitation.id);
  assert.deepEqual(pending.members, []);
  assert.deepEqual(await expectStatus(member.read(picker), 200), standalone);
  const household = { ...standalone, family: family.id };
  assert.deepEqual(await expectStatus(admin.read(picker), 200), household);
  await expectStatus(member.mutate("accept", invitation), 200);
  assert.deepEqual(await expectStatus(member.read(picker), 200), household);
  await expectStatus(member.mutate("accept", invitation), 409);
  await expectStatus(admin.mutate("promote", invitation), 200);
  const candidate = await expectStatus(member.mutate("invite", { subject: "candidate" }), 201) as { id: string };
  await expectStatus(admin.mutate("demote", invitation), 200);
  await expectStatus(member.mutate("remove", { id: candidate.id }), 403);
  await expectStatus(admin.mutate("promote", invitation), 200);

  const vault = randomUUID();
  const encoded = (size: number) => Buffer.alloc(size).toString("base64url");
  await expectStatus(member.createVault({
    id: vault, salt: encoded(16), wrapped: { iv: encoded(12), data: encoded(48) },
  }), 201);
  await expectStatus(admin.read("/v1/vault/" + vault + "/items"), 403);
  await expectStatus(admin.mutate("remove", invitation), 200);
  await expectStatus(member.mutate("invite", { subject: "other" }), 403);
  const removed = await expectStatus(member.read(view), 200) as { role: unknown; members: object[] };
  assert.equal(removed.role, null);
  assert.deepEqual(await expectStatus(member.read(picker), 200), standalone);
  assert.deepEqual(removed.members, []);
  const personal = await expectStatus(member.read("/v1/vault"), 200) as { id: string };
  assert.equal(personal.id, vault);
  const reinvited = await expectStatus(admin.mutate("invite", { subject: "member" }), 201) as { id: string };
  assert.notEqual(reinvited.id, invitation.id);
  await expectStatus(admin.mutate("remove", invitation), 403);
  await expectStatus(admin.mutate("remove", { id: candidate.id }), 200);
  const cancelled = await signIn("candidate");
  await expectStatus(cancelled.mutate("accept", { id: candidate.id }), 403);

  expire();
  admin = await signIn(organizer);
  member = await signIn("member");
  await expectStatus(member.mutate("accept", { id: reinvited.id }), 409);
  const fresh = await expectStatus(admin.mutate("invite", { subject: "member" }), 201) as { id: string };
  assert.notEqual(fresh.id, reinvited.id);
  await expectStatus(member.mutate("accept", { id: reinvited.id }), 403);
  await expectStatus(member.mutate("accept", { id: fresh.id }), 200);

  const audit = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const events = audit.prepare("SELECT actor, target, action FROM vault_family_audit WHERE entry_id = ? ORDER BY rowid")
      .all(invitation.id).map(row => [row.actor, row.target, row.action]);
    assert.deepEqual(events, ["invite", "accept", "promote", "demote", "promote", "remove"].map(action =>
      [action === "accept" ? "member" : organizer, "member", action]));
  } finally {
    audit.close();
  }
});

test("household eligibility is an explicit bounded set with stable names", () => {
  const id = "family";
  const scope = familyScope({ id, sharedGroups: ["utilities", "shared-2"] });
  assert.deepEqual(familyScope(scope), scope);
  assert.equal(familyScope({ id })?.sharedGroups, undefined);
  for (const sharedGroups of [null, false, {}, "a", [], ["a", "a"], [""], [null], ["x\n"], ["a/b"],
    ["a".repeat(65)], Array.from({ length: 33 }, (_, i) => String(i))]) {
    assert.throws(() => familyScope({ id, sharedGroups }), TypeError);
  }
});

test("Family-owned items need explicit grants and survive the creator leaving without restoring old access", async t => {
  const { dbPath, organizer, family, signIn, expectStatus } = await familyFixture(t, ["utilities"]);
  const admin = await signIn(organizer);
  const creator = await signIn("member");
  const remaining = await signIn("candidate");
  const viewer = await signIn("other");
  const invite = async (subject: string) => {
    const { id } = await expectStatus(admin.mutate("invite", { subject }), 201) as { id: string };
    return { id };
  };
  const join = async (subject: string, client: typeof admin) => {
    const invitation = await invite(subject);
    await expectStatus(client.mutate("accept", invitation), 200);
    return invitation;
  };
  const destination = { family: family.id, group: "utilities" };
  const id = randomUUID();
  const item = randomUUID();
  const path = "/v1/household-vaults/" + id;
  const independent = "/v1/shared-vaults/" + id;
  const encoded = (size: number, n: number) => Buffer.alloc(size, n).toString("base64url");
  const sealed = (n: number) => ({ iv: encoded(12, n), data: encoded(48, n) });
  const key = (n: number) => ({ salt: encoded(16, n), wrapped: sealed(n) });
  const envelope = (n: number) => ({ summary: sealed(n), secret: sealed(n + 1) });
  const payload = { ...destination, ...key(1) };
  const membership = await invite("member");
  await expectStatus(creator.put(path, payload), 403);
  await expectStatus(creator.mutate("accept", membership), 200);
  await expectStatus(creator.put(path, { ...payload, group: "finance" }), 403);
  await expectStatus(creator.put(path, { ...payload, family: "other-family" }), 403);
  await expectStatus(creator.put(path, key(1)), 400);
  await expectStatus(creator.put(path, payload), 201);
  await expectStatus(creator.put(independent, key(1)), 409);
  await expectStatus(creator.read(independent), 403);
  await expectStatus(creator.put(independent, payload), 400);
  const member = (subject: string, role: string | null) => creator.put(path + "/members", { subject, role });
  await expectStatus(member("candidate", "editor"), 403);
  await join("candidate", remaining);
  await join("other", viewer);
  await join("other-group", await signIn("other-group"));
  for (const subject of ["other-group", "other-family", "other-tenant", "unconfigured"]) {
    await expectStatus(member(subject, "viewer"), 403);
  }
  async function recipients(account: typeof creator) {
    const open = await expectStatus(account.read(path), 200) as { audience: { version: string; count: number } };
    return open.audience;
  }
  const initial = await recipients(creator);
  assert.equal(initial.count, 1);
  const first = { expectedVersion: 0, envelope: envelope(2), audienceVersion: initial.version };
  const write = path + "/items/" + item;
  await expectStatus(creator.put(write, { expectedVersion: 0, envelope: first.envelope }), 400);
  assert.deepEqual(await expectStatus(creator.put(write, first), 201), { version: 1 });
  for (const account of [admin, remaining, viewer, await signIn("other-family"), await signIn("other-tenant")]) {
    await expectStatus(account.read(path), 403);
    await expectStatus(account.read(path + "/items"), 403);
    await expectStatus(account.read(path + "/members"), 403);
    await expectStatus(account.put(write, first), 403);
  }
  const directory = "/v1/vault-directory";
  const empty = { family: family.id, businesses: [], shared: [], household: { groups: ["utilities"], vaults: [] } };
  assert.deepEqual(await expectStatus(admin.read(directory), 200), empty);
  await expectStatus(member("candidate", "guest"), 400);
  await expectStatus(member("candidate", "manager"), 200);
  await expectStatus(member("other", "viewer"), 200);
  const changed = await recipients(creator);
  assert.equal(changed.count, 3);
  assert.notEqual(changed.version, initial.version);
  assert.equal(await recipients(viewer), undefined);
  await expectStatus(creator.put(write, { ...first, expectedVersion: 1 }), 409);
  await expectStatus(member("other", "editor"), 200);
  assert.equal((await recipients(viewer)).count, 3);
  await expectStatus(creator.put(write, { ...first, expectedVersion: 1, audienceVersion: changed.version }), 409);
  await expectStatus(member("other", "viewer"), 200);
  assert.deepEqual(await expectStatus(viewer.read(directory), 200), {
    ...empty, household: { groups: ["utilities"], vaults: [{ ...destination, id, role: "viewer" }] },
  });
  const rows = [{ id: item, version: 1, envelope: first.envelope }];
  assert.deepEqual(await expectStatus(viewer.read(path + "/items"), 200), rows);
  await expectStatus(viewer.put(write, { ...first, expectedVersion: 1 }), 403);
  await expectStatus(viewer.put(path + "/members", { subject: organizer, role: "manager" }), 403);
  await expectStatus(admin.mutate("remove", membership), 200);
  await expectStatus(creator.read(path), 403);
  await expectStatus(creator.read(path + "/items"), 403);
  await expectStatus(member(organizer, "manager"), 403);
  await join("member", creator);
  await expectStatus(creator.read(path), 403);
  assert.deepEqual(await expectStatus(creator.read(directory), 200), empty);
  assert.deepEqual(await expectStatus(remaining.read(path + "/items"), 200), rows);
  const second = { expectedVersion: 1, envelope: envelope(7), audienceVersion: (await recipients(remaining)).version };
  await expectStatus(remaining.put(write, second), 409);
  await expectStatus(remaining.put(path + "/members", { subject: "member", role: "editor" }), 409);
  const held = await expectStatus(remaining.read(path), 200) as { rotationEpoch: number };
  assert.ok(held.rotationEpoch > 0);
  const replacement = { expectedKeyGeneration: 1, expectedRotationEpoch: held.rotationEpoch,
    ...key(4), items: [{ ...rows[0], envelope: envelope(5) }] };
  await expectStatus(viewer.put(path + "/rotation", replacement), 403);
  await expectStatus(remaining.put(path + "/rotation", { ...replacement, items: [] }), 409);
  assert.deepEqual(await expectStatus(remaining.put(path + "/rotation", replacement), 200), { keyGeneration: 2 });
  await expectStatus(remaining.put(write, second), 409);
  assert.deepEqual(await expectStatus(remaining.put(write, { ...second, keyGeneration: 2 }), 201), { version: 2 });
  await expectStatus(remaining.put(write, { ...second, keyGeneration: 2 }), 409);
  const incident = randomUUID();
  const incidentPath = path + "/incidents/" + incident;
  const prior = sealed(11);
  const current = sealed(12);
  const incidentWrite = { item, expectedItemVersion: 2, keyGeneration: 2,
    audienceVersion: (await recipients(remaining)).version, expectedVersion: 0, sealed: prior };
  await expectStatus(remaining.put(incidentPath, { ...incidentWrite, expectedItemVersion: 1 }), 409);
  assert.deepEqual(await expectStatus(remaining.put(incidentPath, incidentWrite), 200), { version: 1 });
  await expectStatus(viewer.put(incidentPath, incidentWrite), 403);
  assert.deepEqual(await expectStatus(remaining.put(incidentPath, {
    ...incidentWrite, expectedVersion: 1, sealed: current,
  }), 200), { version: 2 });
  assert.deepEqual(await expectStatus(viewer.read(path + "/incidents"), 200),
    [{ id: incident, item, version: 2, sealed: current }]);
  assert.deepEqual(await expectStatus(viewer.read(incidentPath + "/revisions/0"), 200),
    { revisions: [{ version: 1, sealed: prior }], hasMore: false });
  await expectStatus(creator.read(path), 403);
  await expectStatus(admin.read(path), 403);
  assert.deepEqual(await expectStatus(viewer.read(path + "/items"), 200), [{ id: item, version: 2, envelope: second.envelope }]);
  await expectStatus(remaining.put(path + "/members", { subject: "other", role: null }), 200);
  const removed = await expectStatus(remaining.read(path), 200) as { rotationEpoch: number };
  assert.ok(removed.rotationEpoch > held.rotationEpoch);
  await expectStatus(viewer.read(path), 403);
  await expectStatus(viewer.read(path + "/incidents"), 403);
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const row = db.prepare(`SELECT v.family, v.group_id, i.creator, i.version, v.held
      FROM household_items i JOIN household_vaults v ON v.id = i.vault WHERE i.id = ?`).get(item);
    assert.deepEqual({ ...row }, { family: family.id, group_id: "utilities", creator: "member", version: 2, held: 1 });
    assert.equal(db.prepare("SELECT 1 FROM shared_vaults").get(), undefined);
    const trail = db.prepare("SELECT action, status FROM shared_vault_audit WHERE vault = ?").all(id);
    assert.equal(trail.filter(row => row.action === "write_household_item" && row.status === 201).length, 2);
    assert.ok(trail.some(row => row.action === "open_household_vault" && row.status === 403));
  } finally {
    db.close();
  }
  await expectStatus(remaining.put(incidentPath, { ...incidentWrite, expectedVersion: 2, sealed: current }), 409);
  const generation = 2;
  const epoch = removed.rotationEpoch;
  const rotationPath = path + "/rotation";
  await expectStatus(remaining.put(rotationPath, { expectedKeyGeneration: generation,
    expectedRotationEpoch: epoch, ...key(8), items: [{ id: item, version: 2, envelope: envelope(9) }] }), 409);
  const stage = await expectStatus(remaining.post(rotationPath + "/start", {
    expectedKeyGeneration: generation, expectedRotationEpoch: epoch, ...key(8),
  }), 200) as { stageKeyDigest: string };
  const scoped = { expectedKeyGeneration: generation, expectedRotationEpoch: epoch,
    stageKeyDigest: stage.stageKeyDigest };
  await expectStatus(remaining.put(rotationPath + "/page", { ...scoped, rows: [
    { kind: "item", id: item, version: 2, sealed: envelope(9) },
    { kind: "case", id: incident, version: 2, sealed: sealed(13) },
  ] }), 200);
  await expectStatus(remaining.post(rotationPath + "/finish", scoped), 409);
  await expectStatus(remaining.put(rotationPath + "/page", { ...scoped, rows: [
    { kind: "revision", id: incident, version: 1, sealed: sealed(14) },
  ] }), 200);
  assert.deepEqual(await expectStatus(remaining.post(rotationPath + "/finish", scoped), 200),
    { keyGeneration: 3 });
  const finished = await expectStatus(remaining.read(path), 200) as
    { rotationRequired: boolean; rotationEpoch: number };
  assert.equal(finished.rotationRequired, false);
  assert.equal(finished.rotationEpoch, epoch);
  assert.deepEqual(await expectStatus(remaining.read(path + "/items"), 200),
    [{ id: item, version: 2, envelope: envelope(9) }]);
  await expectStatus(viewer.read(path), 403);
});
