import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { collectEvents, EventCollectorError } from "../../src/human-vault/event-collector.ts";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

type RedactedEvent = { id: string; at: string; category: string; action: string; outcome: string };
type EventPage = { events: RedactedEvent[]; nextCursor: string | null; hasMore: boolean };

test("organization reports and retryable event pages expose only scoped redacted activity", async t => {
  let now = Date.now();
  const [port, tls, identity] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture(() => now)]);
  const origin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, origin + "/auth/callback", identity);
  const https = trustedLoopbackFetch(tls.cert, [origin, issuer.issuer]);
  let vault: ReturnType<typeof createVaultServer> | undefined;
  t.after(async () => {
    try {
      if (vault?.listening) await closeHttpsServer(vault);
    } finally {
      await issuer.close();
    }
  });
  const token = () => randomBytes(32).toString("base64url");
  const directoryToken = token();
  const feedToken = token();
  const secondToken = token();
  const foreignToken = token();
  const organization = "test-org";
  const otherOrg = "other-org";
  const tenant = "test-tenant";
  const otherTenant = "foreign-tenant";
  const adminSubject = "test-admin@example.invalid";
  const memberSubject = "test-user@example.invalid";
  const outsiderSubject = "test-outsider@example.invalid";
  const directorySubject = "directory-user@example.invalid";
  const externalId = "sensitive-directory-reference";
  const user = (subject: string, role: "administrator" | "member", tenantScope = tenant, org = organization) =>
    ({ subject, tenant: tenantScope, organization: { id: org, role } });
  const options = {
    origin, tls, dbPath: ":memory:", oidc: issuer, jwks: identity.operatorJwks, oidcFetch: https, clock: () => now,
    accounts: [user(adminSubject, "administrator"), user(memberSubject, "member"), user(outsiderSubject, "member"),
      user("other-admin", "administrator", tenant, otherOrg), user("foreign-admin", "administrator", otherTenant),
      { ...user(directorySubject, "member"), directory: { connector: "work", externalId } }],
    directories: [{ id: "work", tenant, organization, token: directoryToken, groups: [] }],
    eventSubscribers: [{ id: "main", tenant, organization, token: feedToken },
      { id: "sibling", tenant, organization: otherOrg, token: secondToken },
      { id: "foreign", tenant: otherTenant, organization, token: foreignToken }],
  };
  assert.throws(() => createVaultServer({ ...options,
    eventSubscribers: [{ ...options.eventSubscribers[0]!, token: directoryToken }] }), /Invalid event subscriber/);
  vault = createVaultServer(options);
  vault.listen(port, "127.0.0.1");
  await once(vault, "listening");

  const http = (path: string, headers?: Record<string, string>, method = "GET", body?: object) =>
    https(new URL(path, origin), { redirect: "manual", headers, method, body: body && JSON.stringify(body),
      signal: AbortSignal.timeout(5000) });
  async function login(subject: string) {
    issuer.setClaims({ sub: subject });
    const begin = await http("/auth/login");
    assert.equal(begin.status, 303);
    const provider = await http(begin.headers.get("Location")!);
    const finish = await http(provider.headers.get("Location")!, { Cookie: begin.headers.getSetCookie()[0]!.split(";", 1)[0]! });
    assert.equal(finish.status, 303);
    const Cookie = finish.headers.getSetCookie().find(value => value.startsWith("__Host-openpass-vault="))!.split(";", 1)[0]!;
    const { csrf } = await (await http("/v1/session", { Cookie })).json() as { csrf: string };
    return async <T = unknown>(path: string, status: number, method = "GET", body?: object) => {
      const result = await http(path, { Cookie, "X-CSRF-Token": csrf, "Content-Type": "application/json", Origin: origin }, method, body);
      assert.equal(result.status, status, subject + " " + method + " " + path);
      return await result.json() as T;
    };
  }

  const admin = await login(adminSubject);
  const member = await login(memberSubject);
  const outsider = await login(outsiderSubject);
  const sibling = await login("other-admin");
  const foreign = await login("foreign-admin");
  const organizationPath = "/v1/organization";
  const reportPath = organizationPath + "/reports";
  const feed = "/v1/events/main";
  const group = "private-group-label";
  const sharedId = randomUUID();
  const shared = "/v1/shared-vaults/" + sharedId;
  const itemId = randomUUID();
  const wrap = { salt: randomBytes(16).toString("base64url"),
    wrapped: { iv: randomBytes(12).toString("base64url"), data: randomBytes(48).toString("base64url") } };
  const sealed = { iv: randomBytes(12).toString("base64url"), data: randomBytes(32).toString("base64url") };
  assert.equal((await http("/organization/reports/")).status, 200);
  assert.equal((await http(reportPath)).status, 401);
  await member(reportPath, 403);
  await admin(feed, 401);
  assert.equal((await http(feed, { Authorization: "Bearer " + directoryToken })).status, 401);
  assert.equal((await http("/v1/directory/work/user", {
    Authorization: "Bearer " + feedToken, "Content-Type": "application/json",
  }, "PUT", { externalId, revision: 1, active: true, groups: [] })).status, 401);

  await admin(organizationPath + "/group", 201, "POST", { group });
  await sibling(organizationPath + "/group", 201, "POST", { group });
  await foreign(organizationPath + "/group", 201, "POST", { group });
  await admin(shared, 201, "PUT", wrap);
  await admin(shared + "/members", 200, "PUT", { subject: memberSubject, role: "editor" });
  await member(shared + "/items", 200);
  const privateVault = randomUUID();
  await member("/v1/vault", 201, "PUT", { id: privateVault, ...wrap });
  await member("/v1/vault/" + privateVault + "/items/" + itemId, 201, "PUT",
    { expectedVersion: 0, envelope: { summary: sealed, secret: sealed } });
  await admin(organizationPath + "/membership", 200, "PUT", { group, subject: memberSubject, active: true });
  await admin(organizationPath + "/policy", 200, "PUT", { vault: sharedId, group, limit: "editor" });
  await member(shared, 200);
  await admin(shared + "/members", 200);
  await member(shared + "/items/" + itemId, 201, "PUT", { expectedVersion: 0, envelope: { summary: sealed, secret: sealed } });
  await member(shared + "/items", 200);
  await outsider(shared + "/items", 403);
  await foreign(shared + "/items", 403);

  async function reconcile(revision: number, active: boolean) {
    const result = await http("/v1/directory/work/user",
      { Authorization: "Bearer " + directoryToken, "Content-Type": "application/json" },
      "PUT", { externalId, revision, active, groups: [] });
    assert.equal(result.status, 200);
  }
  await reconcile(1, true);
  await reconcile(1, true);
  await reconcile(2, false);
  const report = await admin(reportPath, 200);
  assert.deepEqual(report, {
    organization, since: new Date(now - 7 * 24 * 60 * 60 * 1000).toISOString(), through: new Date(now).toISOString(),
    managedVaults: 1, sharedReads: 1, sharedWrites: 1, deniedSharedAccess: 1, directorySuspensions: 1,
  });
  for (const call of [sibling, foreign]) {
    const own = await call<{ sharedReads: number; deniedSharedAccess: number; directorySuspensions: number }>(reportPath, 200);
    assert.deepEqual([own.sharedReads, own.deniedSharedAccess, own.directorySuspensions], [0, 0, 0]);
  }

  async function getEvents(path: string, credential: string, status = 200) {
    const result = await http(path, { Authorization: "Bearer " + credential });
    assert.equal(result.status, status);
    assert.equal(result.headers.get("Cache-Control"), "no-store");
    return await result.json() as EventPage;
  }
  const first = await getEvents(feed + "?limit=2", feedToken);
  assert.equal(first.events.length, 2);
  assert.equal(first.hasMore, true);
  const secondPath = feed + "?after=" + first.nextCursor + "&limit=2";
  const second = await getEvents(secondPath, feedToken);
  // An importer can replay the same page if its write or checkpoint fails.
  assert.deepEqual(await getEvents(secondPath, feedToken), second);
  const all = await getEvents(feed, feedToken);
  assert.deepEqual(all.events.slice(0, 4), [...first.events, ...second.events]);
  assert.deepEqual(all.events.map(({ action, outcome }) => [action, outcome]), [
    ["create_group", "succeeded"], ["add_member", "succeeded"], ["set_vault_policy", "succeeded"],
    ["open_shared_vault", "succeeded"], ["list_shared_members", "succeeded"], ["write_shared_item", "succeeded"], ["list_shared_items", "succeeded"], ["list_shared_items", "denied"],
    ["reconcile_user", "succeeded"], ["suspend_user", "succeeded"],
  ]);
  assert.equal(new Set(all.events.map(({ id }) => id)).size, all.events.length);
  const empty = await getEvents(feed + "?after=" + all.nextCursor, feedToken);
  assert.deepEqual(empty, { events: [], nextCursor: all.nextCursor, hasMore: false });
  for (const [name, credential] of [["sibling", secondToken], ["foreign", foreignToken]] as const) {
    const endpoint = "/v1/events/" + name;
    assert.equal((await getEvents(endpoint, credential)).events.length, 1);
    await getEvents(endpoint + "?after=" + all.nextCursor, credential, 409);
    await getEvents(feed, credential, 401);
  }
  await getEvents(feed + "?limit=101", feedToken, 400);
  await getEvents(feed + "?limit=1&limit=2", feedToken, 400);
  await getEvents(feed + "?after=" + "0".repeat(32), feedToken, 409);
  assert.equal((await http(feed, { Authorization: "Bearer " + feedToken }, "PUT")).status, 400);

  const exported = JSON.stringify({ all, report });
  for (const item of [adminSubject, memberSubject, outsiderSubject, directorySubject, externalId, sharedId, privateVault,
    itemId, group, wrap.wrapped.data, sealed.data, directoryToken, feedToken, issuer.issuer]) assert.ok(!exported.includes(item));
  for (const event of all.events) assert.deepEqual(Object.keys(event).sort((a, b) => a.localeCompare(b)),
    ["action", "at", "category", "id", "outcome"]);

  await t.test("the collector resumes from a durable checkpoint after network and write failures", async child => {
    const directory = await mkdtemp(join(tmpdir(), "openpass-event-collector-"));
    let reader: DatabaseSync | undefined;
    child.after(async () => {
      try { reader?.close(); } finally { await rm(directory, { recursive: true, force: true }); }
    });
    const database = join(directory, "events.sqlite");
    const args = { endpoint: origin + feed, token: feedToken, database, pageSize: 2, fetch: https };
    let requests = 0;
    await assert.rejects(collectEvents({
      ...args, fetch: (target, options) => ++requests === 2 ? Promise.reject(new Error("Interrupted fixture")) : https(target, options),
    }), /Retry from the saved checkpoint/);

    const sink = new DatabaseSync(database);
    reader = sink;
    const saved = () => ({
      ids: sink.prepare("SELECT id FROM collected_events ORDER BY sequence").all().map(row => row.id),
      cursor: sink.prepare("SELECT cursor FROM event_checkpoint").get()!.cursor,
    });
    const firstCommit = { ids: first.events.map(event => event.id), cursor: first.nextCursor };
    assert.deepEqual(saved(), firstCommit);

    sink.exec(`
      CREATE TRIGGER refuse_collector_write BEFORE INSERT ON collected_events
      WHEN NEW.action = 'open_shared_vault' BEGIN SELECT RAISE(ABORT, 'fixture durable write refused'); END;
    `);
    await assert.rejects(collectEvents(args), /fixture durable write refused/);
    assert.deepEqual(saved(), firstCommit);
    sink.exec("DROP TRIGGER refuse_collector_write");

    assert.deepEqual(await collectEvents(args), { inserted: all.events.length - first.events.length, pages: 4, caughtUp: true });
    assert.deepEqual(saved(), { ids: all.events.map(event => event.id), cursor: all.nextCursor });
    assert.deepEqual(await collectEvents(args), { inserted: 0, pages: 1, caughtUp: true });
    const complete = saved();

    await assert.rejects(collectEvents({ ...args, endpoint: origin + "/v1/events/sibling" }), /different event feed/);
    await assert.rejects(collectEvents({
      ...args, fetch: (target, options) => {
        const url = new URL(String(target));
        url.searchParams.set("after", "0".repeat(32));
        return https(url, options);
      },
    }), /no longer recognizes the saved checkpoint/);
    await assert.rejects(collectEvents({
      ...args, fetch: async () => {
        const id = "7".repeat(32);
        return Response.json({ events: [{ ...all.events[0], id, action: feedToken }], nextCursor: id, hasMore: false });
      },
    }), EventCollectorError);
    assert.deepEqual(saved(), complete);
    const bytes = await readFile(database);
    for (const value of [feedToken, directoryToken, adminSubject, sharedId, sealed.data]) assert.ok(!bytes.includes(value));

    const tokenFile = join(directory, "subscriber-token");
    const certificate = join(directory, "fixture-ca.pem");
    await Promise.all([writeFile(tokenFile, feedToken, { mode: 0o600 }), writeFile(certificate, tls.cert)]);
    const cli = fileURLToPath(new URL("../../src/human-vault/event-collector-cli.ts", import.meta.url));
    const cliDatabase = join(directory, "cli.sqlite");
    const { stdout, stderr } = await promisify(execFile)(process.execPath, [cli, args.endpoint, cliDatabase, tokenFile], {
      env: { ...process.env, NODE_EXTRA_CA_CERTS: certificate }, timeout: 10_000,
    });
    assert.deepEqual(JSON.parse(stdout), { inserted: all.events.length, pages: 1, caughtUp: true });
    assert.ok(!stdout.includes(feedToken) && !stderr.includes(feedToken));
  });

  now += 8 * 24 * 60 * 60 * 1000;
  const renewed = await login(adminSubject);
  const old = await renewed<{ sharedReads: number; directorySuspensions: number; managedVaults: number }>(reportPath, 200);
  assert.deepEqual([old.sharedReads, old.directorySuspensions, old.managedVaults], [0, 0, 1]);
});
