import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { configuredBrowserHandoffs } from "../../src/human-vault/browser-handoff.ts";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

test("standalone browser handoff binds one agent, owner, site, action and current approval", async t => {
  let now = Date.now();
  const clock = () => now;
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture(clock)]);
  const origin = "https://127.0.0.1:" + port;
  const primary = await startOidcIssuer(tls, origin + "/auth/callback", identities);
  const directory = await mkdtemp(join(tmpdir(), "openpass-browser-handoff-"));
  const dbPath = join(directory, "vault.sqlite");
  let server: ReturnType<typeof createVaultServer> | undefined;
  t.after(async () => {
    try {
      if (server?.listening) await closeHttpsServer(server);
      await primary.close();
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  const site = "https://portal.example.test/sign-in";
  const action = "open-sign-in";
  const ownerSubject = "vault-owner";
  const agentToken = randomBytes(32).toString("base64url");
  const otherToken = randomBytes(32).toString("base64url");
  const tokenFile = join(directory, "agent-token");
  await writeFile(tokenFile, agentToken + "\n", { mode: 0o600 });
  const grant = { agent: "setup-agent", ownerSubject, site, expiresAt: new Date(now + 180_000).toISOString() };
  const parsed = configuredBrowserHandoffs([{ ...grant, tokenFile }]);
  const https = trustedLoopbackFetch(tls.cert, [origin, primary.issuer]);
  const options = {
    origin, tls, dbPath, clock, oidc: primary, jwks: identities.operatorJwks, oidcFetch: https,
    accounts: [{ subject: ownerSubject, tenant: "test" }, { subject: "other-owner", tenant: "test" }],
  };
  for (const invalid of ["http://portal.example.test/sign-in", site + "?x=secret", site + "#secret",
    "https://person:secret@portal.example.test/sign-in", "https://portal.example.test/other/../sign-in"]) {
    assert.throws(() => createVaultServer({ ...options, browserHandoffGrants: [{ ...grant, token: agentToken, site: invalid }] }));
  }
  assert.throws(() => createVaultServer({ ...options, browserHandoffGrants: [
    ...parsed, { ...grant, agent: "sibling", token: agentToken },
  ] }), /Invalid browser handoff grant/);
  server = createVaultServer({ ...options, browserHandoffGrants: [
    ...parsed, { ...grant, agent: "sibling", token: otherToken, ownerSubject: "other-owner" },
  ] });
  server.listen(port, "127.0.0.1");
  await once(server, "listening");

  const request = (path: string, headers?: Record<string, string>, method = "GET", body?: object) =>
    https(new URL(path, origin), { redirect: "manual", headers, method, body: body && JSON.stringify(body),
      signal: AbortSignal.timeout(5000) });
  async function signIn(sub: string) {
    primary.setClaims({ sub });
    const start = await request("/auth/login/primary");
    const auth = await request(start.headers.get("Location")!);
    const callback = await request(auth.headers.get("Location")!, { Cookie: start.headers.getSetCookie()[0]!.split(";")[0]! });
    assert.equal(callback.status, 303);
    const Cookie = callback.headers.getSetCookie().find(value => value.startsWith("__Host-openpass-vault="))?.split(";")[0];
    assert.ok(Cookie);
    const session = await (await request("/v1/session", { Cookie })).json() as { csrf: string; browserHandoffAvailable: boolean };
    assert.equal(session.browserHandoffAvailable, true);
    return {
      Cookie,
      view: () => request("/v1/browser-handoff", { Cookie }),
      decide: (body: object, csrf = session.csrf) => request("/v1/browser-handoff", {
        Cookie, Origin: origin, "Content-Type": "application/json", "X-CSRF-Token": csrf,
      }, "POST", body),
    };
  }
  const owner = await signIn(ownerSubject);
  const other = await signIn("other-owner");
  const agentPath = "/v1/browser-handoff/agents/setup-agent";
  const siblingPath = "/v1/browser-handoff/agents/sibling";
  const headers = (token: string) => ({ Authorization: "Bearer " + token, "Content-Type": "application/json" });
  const ask = (body = { site, action }, path = agentPath, token = agentToken) => request(path, headers(token), "POST", body);
  const expect = async (pending: Promise<Response>, status: number) => {
    const response = await pending;
    assert.equal(response.status, status);
    assert.equal(response.headers.get("cache-control"), "no-store");
    return response;
  };
  const poll = (id: string, path = agentPath, token = agentToken) => request(path + "/" + id, headers(token));
  const enqueue = async () => await (await expect(ask(), 201)).json() as { id: string; expiresAt: number; status: string };

  await expect(request(agentPath, { "Content-Type": "application/json" }, "POST", { site, action }), 401);
  await expect(ask({ site, action }, agentPath, otherToken), 401);
  await expect(request(agentPath, { ...headers(agentToken), Cookie: owner.Cookie }, "POST", { site, action }), 400);
  await expect(request(agentPath, { ...headers(agentToken), Origin: origin }, "POST", { site, action }), 400);
  await expect(ask({ site: "https://other.example.test/sign-in", action }), 403);
  await expect(ask({ site: site + "/other", action }), 403);
  await expect(ask({ site, action: "fill-password" }), 403);
  await expect(request("/v1/browser-handoff", headers(agentToken)), 401);

  const created = await enqueue();
  assert.deepEqual(created, { id: created.id, expiresAt: now + 120_000, status: "pending" });
  await expect(ask(), 409);
  assert.deepEqual(await (await expect(poll(created.id), 200)).json(), { status: "pending" });
  await expect(poll(created.id, siblingPath, otherToken), 403);
  assert.deepEqual(await (await expect(other.view(), 200)).json(), []);
  assert.deepEqual(await (await expect(owner.view(), 200)).json(), [{
    id: created.id, agent: grant.agent, site, action, expiresAt: now + 120_000,
  }]);
  const approval = { id: created.id, decision: "approved" };
  await expect(other.decide(approval), 403);
  await expect(owner.decide(approval, "missing"), 403);
  assert.deepEqual(await (await expect(poll(created.id), 200)).json(), { status: "pending" });
  assert.deepEqual(await (await expect(owner.decide(approval), 200)).json(), { site });
  assert.deepEqual(await (await expect(poll(created.id), 200)).json(), { status: "approved" });
  await expect(owner.decide(approval), 409);

  const timedOut = await (await expect(ask({ site, action }, siblingPath, otherToken), 201)).json() as { id: string };
  now += 120_000;
  await expect(other.decide({ id: timedOut.id, decision: "approved" }), 409);
  await expect(poll(timedOut.id, siblingPath, otherToken), 403);
  await expect(poll(created.id), 403);
  const declined = await enqueue();
  assert.equal(declined.expiresAt, Date.parse(grant.expiresAt));
  assert.deepEqual(await (await expect(owner.decide({ id: declined.id, decision: "declined" }), 200)).json(), {});
  assert.deepEqual(await (await expect(poll(declined.id), 200)).json(), { status: "declined" });
  const sibling = await (await expect(ask({ site, action }, siblingPath, otherToken), 201)).json() as { id: string };
  now += 60_000;
  await expect(other.decide({ id: sibling.id, decision: "approved" }), 403);
  await expect(poll(declined.id), 403);
  await expect(ask(), 403);

  const audit = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const events = audit.prepare("SELECT * FROM vault_browser_handoff_audit ORDER BY rowid").all();
    assert.deepEqual(events.map(({ id, owner, outcome }) => [id, owner, outcome]), [
      [created.id, ownerSubject, "pending"], [created.id, ownerSubject, "approved"],
      [timedOut.id, "other-owner", "pending"],
      [declined.id, ownerSubject, "pending"], [declined.id, ownerSubject, "declined"],
      [sibling.id, "other-owner", "pending"],
    ]);
    assert.equal(JSON.stringify(events).includes(agentToken), false);
  } finally {
    audit.close();
  }
});
