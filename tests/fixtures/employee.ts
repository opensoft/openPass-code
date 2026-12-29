import assert from "node:assert/strict";
import { once } from "node:events";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TestContext } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "./identity.ts";
import { reservePort } from "./oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "./oidc-issuer.ts";

export async function keyFile(t: TestContext) {
  const dir = await mkdtemp(join(tmpdir(), "employee-key-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const id = createHash("sha256").update(publicKey.export({ format: "der", type: "spki" })).digest("base64url");
  const path = join(dir, "key.pem");
  await writeFile(path, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  return { id, path };
}

async function serviceIdentity(t: TestContext, ports: number[]) {
  const [tls, identities] = await Promise.all([createOidcTls(), createIdentityFixture()]);
  const callbacks = ports.map(port => "https://127.0.0.1:" + port + "/auth/callback");
  const issuer = await startOidcIssuer(tls, callbacks, identities);
  t.after(() => issuer.close());
  return { tls, identities, issuer };
}

export async function employeeFixture(t: TestContext, assured = true, fixedPort?: number,
  includeFamily = false) {
  const port = fixedPort ?? await reservePort();
  return startStore(t, port, await serviceIdentity(t, [port]), assured, "super", includeFamily);
}

// Share the provider and account bindings only. Each service owns its data and recovery keys.
export async function employeeStores(t: TestContext) {
  const ports = await Promise.all([reservePort(), reservePort()]);
  const identity = await serviceIdentity(t, ports);
  return Promise.all(ports.map(port => startStore(t, port, identity, true, null)));
}

async function startStore(t: TestContext, port: number, identity: Awaited<ReturnType<typeof serviceIdentity>>,
  assured: boolean, initialAdmin: string | null, includeFamily = false) {
  const { tls, identities, issuer } = identity;
  const [key, otherKey] = await Promise.all([keyFile(t), keyFile(t)]);
  const origin = "https://127.0.0.1:" + port;
  const https = trustedLoopbackFetch(tls.cert, [origin, issuer.issuer]);
  const directory = await mkdtemp(join(tmpdir(), "openpass-company-"));
  const dbPath = join(directory, "fixture.sqlite");
  const tenant = "company-test";
  const acr = "urn:openpass:test:strong";
  let now = Date.now();
  const claims = (sub: string, age = 0) => {
    const iat = Math.floor(now / 1000);
    issuer.setClaims({ sub, iat, exp: iat + 600, acr, auth_time: iat - age });
  };
  const accounts = ["alice", "bob", "chris", "admin", "super", "outside", "provisioned"].map(subject => ({
    subject, tenant, ...(subject === "provisioned" && { directory: { connector: "people", externalId: "person" } }),
    ...(includeFamily && ["alice", "bob"].includes(subject) && { family: {
      id: "incident-family", sharedGroups: ["incident-history"],
      ...(subject === "alice" && { bootstrapOrganizer: true }),
    } }),
    organization: { id: subject === "outside" ? "other" : "studio",
      role: subject === "admin" ? "administrator" as const : "member" as const,
      ...(subject === "alice" && { memberOf: ["other"] }) },
  }));
  const token = randomBytes(32).toString("base64url");
  const create = (superAdmin: string | null, removed?: string) => createVaultServer({
    directories: [{ id: "people", tenant, organization: "studio", groups: [], token }],
    origin, dbPath, tls, accounts: accounts.filter(account => account.subject !== removed), oidc: { ...issuer, requiredAcrValues: assured ? [acr] : undefined },
    jwks: identities.operatorJwks, clock: () => now, oidcFetch: https,
    companyVaults: superAdmin === null ? undefined : [
      { id: "studio", tenant, keys: [key], superAdmins: [superAdmin] },
      { id: "other", tenant, keys: [otherKey], superAdmins: ["outside"] },
    ],
  });
  let server = create(initialAdmin);
  async function restart(superAdmin: string | null, removed?: string) {
    await closeHttpsServer(server);
    server = create(superAdmin, removed);
    server.listen(port, "127.0.0.1");
    await once(server, "listening");
  }
  const db = new DatabaseSync(dbPath);
  t.after(async () => {
    db.close();
    await closeHttpsServer(server);
    await rm(directory, { recursive: true, force: true });
  });
  server.listen(port, "127.0.0.1");
  await once(server, "listening");
  async function signIn(subject: string, company = "studio", age = 0) {
    claims(subject, age);
    const get = (path: string, headers?: Record<string, string>) =>
      https(new URL(path, origin), { headers, redirect: "manual" });
    const begin = await get("/auth/login");
    const redirect = await get(begin.headers.get("Location")!);
    const finish = await get(redirect.headers.get("Location")!, { Cookie: begin.headers.getSetCookie()[0]!.split(";")[0]! });
    assert.equal(finish.status, 303);
    const Cookie = finish.headers.getSetCookie().find(c => c.startsWith("__Host-openpass-vault="))!.split(";")[0]!;
    const { csrf } = await (await get("/v1/session", { Cookie })).json() as { csrf: string };
    const headers = { Cookie, Origin: origin, "Content-Type": "application/json", "X-CSRF-Token": csrf };
    const request = async (path: string, status = 200, method = "GET", payload?: object) => {
      const result = await https(new URL(path, origin), {
        headers, method, redirect: "manual", body: payload && JSON.stringify(payload),
      });
      assert.equal(result.status, status, subject + " " + path);
      return await result.json() as Record<string, any>;
    };
    let handle: string | undefined;
    async function act(action: string, details: object = {}, status = 200) {
      const result = await request("/v1/employee/" + action, status, "POST", { company, details, handle });
      if (action === "unlock" && status === 200) handle = result.handle;
      return result;
    }
    return { request, act };
  }
  async function provision(active: boolean, revision: number) {
    const result = await https(new URL("/v1/directory/people/user", origin), {
      method: "PUT", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
      body: JSON.stringify({ externalId: "person", active, revision, groups: [] }),
    });
    assert.equal(result.status, 200);
    await result.json();
  }
  return { key, db, signIn, origin, claims, restart, provision, advance: (ms: number) => { now += ms; } };
}
