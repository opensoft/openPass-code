import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

test("standalone family membership binds invitations and current authority to configured identities", async t => {
  const [port, tls, identities, directory] = await Promise.all([
    reservePort(), createOidcTls(), createIdentityFixture(), mkdtemp(join(tmpdir(), "openpass-family-")),
  ]);
  const origin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, origin + "/auth/callback", identities);
  const https = trustedLoopbackFetch(tls.cert, [origin, issuer.issuer]);
  const dbPath = join(directory, "vault.sqlite");
  const family = { id: "test-family" };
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
      { ...eligible("other-family"), family: { id: "other-family", bootstrapOrganizer: true } },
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
      createVault: (payload: object) => request("/v1/vault", cookie, payload, session.csrf, "PUT"),
      withoutCsrf: (payload: object) => request("/v1/family/invite", cookie, payload),
    };
  }

  async function expectStatus(response: Promise<Response>, status: number) {
    const res = await response;
    assert.equal(res.status, status);
    return res.json();
  }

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

  now += 48 * 60 * 60 * 1000;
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
