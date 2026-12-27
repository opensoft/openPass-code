import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { chmod, mkdtemp, open, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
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
  let now = Date.now() - 2 * 86_400_000;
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

    await child.test("the collector refuses extra fields and conflicting replays without committing a partial page", async () => {
      const [firstEvent, lastEvent] = second.events;
      const earlier = first.events[0]!;
      const replay = { ...earlier, action: "remove_member" };
      await assert.rejects(collectEvents({ ...args, fetch: async () =>
        Response.json({ ...second, events: [firstEvent, { ...lastEvent, actor: adminSubject }] }) }), /redacted contract/);
      assert.deepEqual(saved(), firstCommit);
      await assert.rejects(collectEvents({ ...args, fetch: async () =>
        Response.json({ ...second, events: [firstEvent, replay], nextCursor: earlier.id }) }), /different content/);
      assert.deepEqual(saved(), firstCommit);
    });

    await child.test("a slower collector cannot rewind a checkpoint after another worker catches up", async () => {
      let winner: Awaited<ReturnType<typeof collectEvents>> | undefined;
      const slow = collectEvents({
        ...args,
        fetch: async (target, options) => {
          const delayed = await https(target, options);
          winner = await collectEvents(args);
          return delayed;
        },
      });
      await assert.rejects(slow, /Another collector advanced the checkpoint/);
      assert.deepEqual(winner, { inserted: all.events.length - first.events.length, pages: 4, caughtUp: true });
      assert.deepEqual(saved(), { ids: all.events.map(event => event.id), cursor: all.nextCursor });
    });
    assert.deepEqual(await collectEvents(args), { inserted: 0, pages: 1, caughtUp: true });
    const complete = saved();

    await child.test("a replay ending at an older cursor cannot publish a report or rewind the feed", async () => {
      await assert.rejects(collectEvents({
        ...args, reportDay: "yesterday", fetch: async () => Response.json({ ...first, hasMore: false }),
      }), /previously collected cursor/);
      assert.deepEqual(saved(), complete);
    });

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

    await child.test("the Linux scheduler publishes one private file per day and preserves it on failure",
      { skip: process.platform !== "linux" }, async () => {
        const script = fileURLToPath(new URL("../../scripts/export-daily-report.sh", import.meta.url));
        const database = join(directory, "daily events.sqlite");
        const day = new Date(now).toISOString().slice(0, 10);
        const destination = database + "." + day + ".json";
        const run = (...dates: string[]) => promisify(execFile)("/bin/sh", [script, args.endpoint, database, tokenFile, ...dates],
          { cwd: directory, env: { ...process.env, NODE_EXTRA_CA_CERTS: certificate }, timeout: 10_000 });
        const noOutput = { stdout: "", stderr: "" };
        assert.deepEqual(await run(day), noOutput);
        const first = await stat(destination);
        assert.equal(first.mode & 0o777, 0o600);
        assert.deepEqual(JSON.parse(await readFile(destination, "utf8")), {
          day, sharedReads: 1, sharedWrites: 1, deniedSharedAccess: 1, directorySuspensions: 1,
        });
        assert.deepEqual(await run(day), noOutput);
        assert.equal((await stat(destination)).ino, first.ino);

        assert.deepEqual(await run(), noOutput);
        const other = (await readdir(directory)).filter(name => name.endsWith(".json") && !name.endsWith(day + ".json"));
        assert.equal(other.length, 1);
        assert.equal(JSON.parse(await readFile(join(directory, other[0]!), "utf8")).sharedReads, 0);
        await chmod(destination, 0o640);
        await assert.rejects(run(day), { code: 1, stdout: "", stderr: /reconcile/ });
        await chmod(destination, 0o600);
        await writeFile(destination, "previous report");
        await assert.rejects(run(day), { code: 1, stdout: "", stderr: /reconcile/ });
        await assert.rejects(run("2025-02-29"), { code: 1, stdout: "", stderr: /completed UTC day/ });
        assert.equal(await readFile(destination, "utf8"), "previous report");
        assert.deepEqual((await readdir(directory)).filter(name => name.includes(".report.")), []);
      });

    await child.test("a failed output write must fail the scheduled command", { skip: process.platform !== "linux" }, async () => {
      const full = await open("/dev/full", "r+");
      try {
        const processHandle = spawn(process.execPath, [cli, args.endpoint, cliDatabase, tokenFile, "--report-day", "yesterday"], {
          env: { ...process.env, NODE_EXTRA_CA_CERTS: certificate }, stdio: ["ignore", full.fd, "pipe"], timeout: 10_000,
        });
        let error = "";
        processHandle.stderr!.on("data", chunk => { error += chunk; });
        const [code] = await once(processHandle, "close");
        assert.equal(code, 1);
        assert.match(error, /write the report/);
      } finally {
        await full.close();
      }
    });

    await child.test("the scheduled CLI prints only scoped daily totals and rechecks the feed on every run", async () => {
      const day = new Date(now).toISOString().slice(0, 10);
      const run = (...args: string[]) => promisify(execFile)(process.execPath,
        [cli, origin + feed, cliDatabase, tokenFile, ...args],
        { env: { ...process.env, NODE_EXTRA_CA_CERTS: certificate, TZ: "Pacific/Honolulu" }, timeout: 10_000 });
      const dayArgs = ["--report-day", day];
      const first = await run(...dayArgs);
      assert.deepEqual(JSON.parse(first.stdout), {
        day, sharedReads: 1, sharedWrites: 1, deniedSharedAccess: 1, directorySuspensions: 1,
      });
      assert.equal((await run(...dayArgs)).stdout, first.stdout);
      const yesterday = () => new Date(Date.now() - 86_400_000).toISOString().slice(0, 10);
      const before = yesterday();
      const empty = JSON.parse((await run("--report-day", "yesterday")).stdout);
      assert.ok([before, yesterday()].includes(empty.day));
      assert.deepEqual(empty, {
        day: empty.day, sharedReads: 0, sharedWrites: 0, deniedSharedAccess: 0, directorySuspensions: 0,
      });
      await assert.rejects(run("--report-day"), { code: 1, stdout: "" });
      await writeFile(tokenFile, foreignToken, { mode: 0o600 });
      await assert.rejects(run(...dayArgs), { code: 1, stdout: "", stderr: /refused/ });
    });
  });

  now += 8 * 24 * 60 * 60 * 1000;
  const renewed = await login(adminSubject);
  const old = await renewed<{ sharedReads: number; directorySuspensions: number; managedVaults: number }>(reportPath, 200);
  assert.deepEqual([old.sharedReads, old.directorySuspensions, old.managedVaults], [0, 0, 1]);
});

test("daily reports use UTC boundaries and resume a backlog before returning counts", async t => {
  const folder = await mkdtemp(join(tmpdir(), "openpass-daily-report-"));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const endpoint = "https://reports.example.test/v1/events/test";
  const token = randomBytes(32).toString("base64url");
  const database = join(folder, "events.sqlite");
  const reportDay = "2024-02-29";
  const times = ["2024-02-28T23:59:59.999Z", "2024-02-29T00:00:00.000Z", "2024-02-29T23:59:59.999Z",
    "2024-03-01T00:00:00.000Z"];
  const events = Array.from({ length: 21 }, (_, i) => ({
    id: randomBytes(16).toString("hex"), at: times[i] ?? "2024-02-29T12:00:00.000Z",
    category: "shared_vault", action: "list_shared_items", outcome: "succeeded",
  }));
  let reads = 0;
  const feed: typeof fetch = async target => {
    reads++;
    const after = new URL(String(target)).searchParams.get("after");
    const start = after ? events.findIndex(event => event.id === after) + 1 : 0;
    const page = events.slice(start, start + 1);
    return Response.json({ events: page, nextCursor: page[0]?.id ?? after, hasMore: start + 1 < events.length });
  };
  const options = { endpoint, token, database, fetch: feed, reportDay, pageSize: 1 };
  const today = new Date().toISOString().slice(0, 10);
  for (const invalid of [today, "9999-12-31", "2025-02-29", "2024-2-09", ""]) {
    await assert.rejects(collectEvents({ ...options, reportDay: invalid }), /completed UTC day/);
  }
  assert.equal(reads, 0);
  await assert.rejects(collectEvents(options), /more pages/);
  assert.equal(reads, 20);
  const counts = { day: reportDay, sharedReads: 19, sharedWrites: 0, deniedSharedAccess: 0, directorySuspensions: 0 };
  assert.deepEqual(await collectEvents(options), { inserted: 1, pages: 1, caughtUp: true, report: counts });
  assert.deepEqual(await collectEvents(options), { inserted: 0, pages: 1, caughtUp: true, report: counts });
  assert.equal(reads, 22);
  await assert.rejects(collectEvents({ ...options, endpoint: endpoint + "-other" }), /different event feed/);
  assert.equal(reads, 22);

  await t.test("an empty reply cannot publish after another collector advances the checkpoint", async () => {
    const updated = { ...counts, sharedReads: counts.sharedReads + 1 };
    let winner: Awaited<ReturnType<typeof collectEvents>> | undefined;
    const slow = collectEvents({
      ...options,
      fetch: async target => {
        // Hold the empty final page until a second worker records a late event for this day.
        const delayed = await feed(target);
        events.push({ ...events.at(-1)!, id: randomBytes(16).toString("hex") });
        winner = await collectEvents(options);
        return delayed;
      },
    });
    await assert.rejects(slow, /Another collector advanced the checkpoint/);
    assert.deepEqual(winner, { inserted: 1, pages: 1, caughtUp: true, report: updated });
    assert.deepEqual(await collectEvents(options), { inserted: 0, pages: 1, caughtUp: true, report: updated });
  });
});
