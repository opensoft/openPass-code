import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { configuredPartnerIntegrations } from "../../src/human-vault/partner-integrations.ts";
import type { PartnerIntegration } from "../../src/human-vault/partner-integrations.ts";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

type Integration = { id: string; status: string; operations: string[]; version: string; revision: string | null };
type Users = { users: { id: string; active: boolean }[] };
type Events = { events: { id: string; action: string; at: string; category: string; outcome: string }[]; nextCursor: string; hasMore: boolean };
const token = () => randomBytes(32).toString("base64url");
const manage = "/v1/organization/partners";

test("standalone partners require current scoped approval for redacted user and event reads", async t => {
  const [port, tls, identity] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const origin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, origin + "/auth/callback", identity);
  const https = trustedLoopbackFetch(tls.cert, [origin, issuer.issuer]);
  const temp = await mkdtemp(join(tmpdir(), "openpass-partner-"));
  const dbPath = join(temp, "test.sqlite");
  let vault: ReturnType<typeof createVaultServer> | undefined;
  t.after(async () => {
    try {
      if (vault?.listening) await closeHttpsServer(vault);
      await issuer.close();
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });

  const tenant = "first-tenant";
  const organization = "test-org";
  const directoryToken = token();
  const bearer = token();
  const eventsToken = token();
  const worker = "directory-subject@example.invalid";
  const foreignWorker = "foreign-directory@example.invalid";
  const account = (subject: string, role: "administrator" | "member", scope = tenant, org = organization) =>
    ({ subject, tenant: scope, organization: { id: org, role } });
  const options = {
    origin, tls, dbPath, oidc: issuer, jwks: identity.operatorJwks, oidcFetch: https,
    accounts: [account("admin", "administrator"), account("member", "member"),
      account("foreign-admin", "administrator", "second-tenant"), account("other-admin", "administrator", tenant, "other-org"),
      { ...account(worker, "member"), directory: { connector: "local", externalId: "private-directory-id" } },
      { ...account(foreignWorker, "member", "second-tenant"), directory: { connector: "foreign", externalId: "private-foreign-id" } }],
    directories: [{ id: "local", tenant, organization, groups: [], token: directoryToken },
      { id: "foreign", tenant: "second-tenant", organization, groups: [], token: token() }],
  };
  const tokenFile = join(temp, "partner-token");
  await writeFile(tokenFile, bearer + "\n", { mode: 0o600 });
  const configured = configuredPartnerIntegrations([{ id: "security-tool", tenant, organization, tokenFile, operations: ["users", "events"] }]);
  const eventsOnly = { id: "audit-feed", tenant, organization, operations: ["events"] as const, token: eventsToken };
  assert.throws(() => createVaultServer({ ...options, partnerIntegrations: [{ ...eventsOnly, token: directoryToken }] }), /Invalid partner integration/);
  assert.throws(() => createVaultServer({ ...options, partnerIntegrations: [{ ...eventsOnly, operations: ["events", "events"] }] }), /Invalid partner operations/);
  assert.throws(() => createVaultServer({ ...options, partnerIntegrations: [{ ...eventsOnly, tenant: "unknown-tenant" }] }), /Invalid partner integration/);
  const start = async (integrations: PartnerIntegration[]) => {
    vault = createVaultServer({ ...options, partnerIntegrations: integrations });
    vault.listen(port, "127.0.0.1");
    await once(vault, "listening");
  };
  await start([...configured, eventsOnly]);

  const http = (path: string, headers?: Record<string, string>, method = "GET", body?: object) =>
    https(new URL(path, origin), { redirect: "manual", headers, method, body: body && JSON.stringify(body),
      signal: AbortSignal.timeout(5000) });
  async function login(subject: string) {
    issuer.setClaims({ sub: subject });
    const begin = await http("/auth/login");
    const provider = await http(begin.headers.get("Location")!);
    const finish = await http(provider.headers.get("Location")!, { Cookie: begin.headers.getSetCookie()[0]!.split(";", 1)[0]! });
    assert.equal(finish.status, 303);
    const Cookie = finish.headers.getSetCookie().find(value => value.startsWith("__Host-openpass-vault="))!.split(";", 1)[0]!;
    const { csrf } = await (await http("/v1/session", { Cookie })).json() as { csrf: string };
    return (path: string, method = "GET", body?: object, proof = csrf) =>
      http(path, { Cookie, "X-CSRF-Token": proof, "Content-Type": "application/json", Origin: origin }, method, body);
  }
  async function assertResponse<T = unknown>(pending: Promise<Response>, status: number): Promise<T> {
    const result = await pending;
    assert.equal(result.status, status);
    assert.equal(result.headers.get("Cache-Control"), "no-store");
    return await result.json() as T;
  }
  const machine = (route: string, credential = bearer, method = "GET") => http(route, { Authorization: "Bearer " + credential }, method);
  const security = "/v1/partners/security-tool/";
  const feed = "/v1/partners/audit-feed/";
  const admin = await login("admin");
  const member = await login("member");
  const foreign = await login("foreign-admin");
  const other = await login("other-admin");
  const decision = ({ id, revision, version }: Integration, action: string) => ({ id, revision, version, decision: action });

  await assertResponse(http(manage), 401);
  await assertResponse(member(manage), 403);
  assert.deepEqual(await assertResponse(foreign(manage), 200), []);
  assert.deepEqual(await assertResponse(other(manage), 200), []);
  const [pending, pendingFeed] = await assertResponse<Integration[]>(admin(manage), 200);
  assert.equal(pending!.status, "pending");
  assert.deepEqual(pending!.operations, ["events", "users"]);
  await assertResponse(machine(security + "users", directoryToken), 401);
  await assertResponse(machine(security + "users"), 403);
  await assertResponse(machine(security + "events"), 403);
  await assertResponse(admin(manage, "POST", decision(pending!, "approve"), "invalid"), 403);
  await assertResponse(member(manage, "POST", decision(pending!, "approve")), 403);
  await assertResponse(foreign(manage, "POST", decision(pending!, "approve")), 403);
  await assertResponse(other(manage, "POST", decision(pending!, "approve")), 403);

  const approved = await assertResponse<Integration>(admin(manage, "POST", decision(pending!, "approve")), 200);
  assert.equal(approved.status, "approved");
  await assertResponse(admin(manage, "POST", decision(pending!, "approve")), 409);
  await assertResponse(admin(manage, "POST", decision(pendingFeed!, "approve")), 200);
  await assertResponse(machine(feed + "users", eventsToken), 403);
  await assertResponse(machine(security + "users", eventsToken), 401);
  await assertResponse(machine(security + "users", bearer, "PUT"), 400);
  await assertResponse(machine("/v1/vault"), 401);

  const reconcile = (id: string, secret: string, externalId: string, revision: number, active: boolean) =>
    assertResponse(http("/v1/directory/" + id + "/user", { Authorization: "Bearer " + secret, "Content-Type": "application/json" },
      "PUT", { externalId, revision, active, groups: [] }), 200);
  await reconcile("local", directoryToken, "private-directory-id", 1, true);
  await reconcile("foreign", options.directories[1]!.token, "private-foreign-id", 1, true);
  const users = await assertResponse<Users>(machine(security + "users"), 200);
  assert.match(users.users[0]!.id, /^[a-f0-9]{64}$/);
  assert.deepEqual(users, { users: [{ id: users.users[0]!.id, active: true }] });
  const page = await assertResponse<Events>(machine(security + "events?limit=1"), 200);
  assert.equal(page.hasMore, false);
  assert.equal(page.events[0]!.action, "reconcile_user");
  assert.deepEqual(Object.keys(page.events[0]!).sort(), ["action", "at", "category", "id", "outcome"]);
  for (const privateValue of [worker, foreignWorker, "private-directory-id", "private-foreign-id", bearer, directoryToken]) {
    assert.equal(JSON.stringify({ users, page }).includes(privateValue), false);
  }
  await reconcile("local", directoryToken, "private-directory-id", 2, false);
  assert.deepEqual(await assertResponse(machine(security + "users"), 200), { users: [{ id: users.users[0]!.id, active: false }] });
  const tail = await assertResponse<Events>(machine(security + "events?after=" + page.nextCursor), 200);
  assert.deepEqual(tail.events.map(event => event.action), ["suspend_user"]);

  const revoked = await assertResponse<Integration>(admin(manage, "POST", decision(approved, "revoke")), 200);
  assert.equal(revoked.status, "revoked");
  await assertResponse(admin(manage, "POST", decision(approved, "revoke")), 409);
  await assertResponse(machine(security + "users"), 403);
  await assertResponse(machine(security + "events?after=" + page.nextCursor), 403);
  await assertResponse(machine(feed + "events", eventsToken), 200);

  await closeHttpsServer(vault!);
  await start([...configured, eventsOnly]);
  await assertResponse(machine(security + "users"), 403);
  await closeHttpsServer(vault!);
  const rotated = token();
  await start([{ ...configured[0]!, token: rotated }, eventsOnly]);
  const nextAdmin = await login("admin");
  await assertResponse(machine(security + "users"), 401);
  await assertResponse(machine(security + "users", rotated), 403);
  await assertResponse(nextAdmin(manage, "POST", decision(revoked, "approve")), 409);
  const [next] = await assertResponse<Integration[]>(nextAdmin(manage), 200);
  assert.equal(next!.status, "pending");
  await assertResponse(nextAdmin(manage, "POST", decision(next!, "approve")), 200);
  const newUsers = await assertResponse<Users>(machine(security + "users", rotated), 200);
  assert.notEqual(newUsers.users[0]!.id, users.users[0]!.id);

  // Narrowing a currently approved policy must retire it even if configuration is rolled back later.
  const broad = { ...configured[0]!, token: rotated };
  await closeHttpsServer(vault!);
  await start([{ ...broad, operations: ["events"] }, eventsOnly]);
  await assertResponse(machine(security + "events", rotated), 403);
  const narrowerAdmin = await login("admin");
  const [narrow] = await assertResponse<Integration[]>(narrowerAdmin(manage), 200);
  const narrower = await assertResponse<Integration>(narrowerAdmin(manage, "POST", decision(narrow!, "approve")), 200);
  await assertResponse(machine(security + "users", rotated), 403);
  await assertResponse(narrowerAdmin(manage, "POST", decision(narrower, "revoke")), 200);
  await closeHttpsServer(vault!);
  await start([broad, eventsOnly]);
  await assertResponse(machine(security + "users", rotated), 403);
  await assertResponse(machine(security + "events", rotated), 403);

  const audit = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const records = audit.prepare("SELECT partner, actor, action FROM vault_partner_audit ORDER BY rowid").all();
    assert.deepEqual(records.map(({ partner, actor, action }) => [partner, actor, action]), [
      ["security-tool", "admin", "approve"], ["audit-feed", "admin", "approve"],
      ["security-tool", null, "read_users"], ["security-tool", null, "read_events"],
      ["security-tool", null, "read_users"], ["security-tool", null, "read_events"],
      ["security-tool", "admin", "revoke"], ["audit-feed", null, "read_events"],
      ["security-tool", "admin", "approve"], ["security-tool", null, "read_users"],
      ["security-tool", null, "retire_policy"], ["security-tool", "admin", "approve"], ["security-tool", "admin", "revoke"],
    ]);
  } finally {
    audit.close();
  }
});
