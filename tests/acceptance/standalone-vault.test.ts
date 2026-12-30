import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import type { webcrypto } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { backup, DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { maxAttachmentCiphertext } from "../../src/human-vault/store.ts";
import type { Envelope, ItemEnvelope, Revision, VaultKey } from "../../src/human-vault/store.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";
import { deriveFixtureWrappingKey, fixtureKeyParameters, openFixtureKey } from "../fixtures/vault-key.ts";

type LoginSummary = { title: string; username: string; website: string };
type Login = LoginSummary & { password: string };
type ItemSummary = { title: string; type: string; tags?: string[]; favorite?: boolean } & Record<string, unknown>;
type Collection = { name: string; query: string; tag: string; mode: string };
type SealedCollections = { version: number; sealed: Envelope };
type ItemSecret = Record<string, string>;

type VaultItem = { summary: ItemSummary; secret: ItemSecret };
type Registration = { x: string; y: string; signer: Envelope };
type Rotation = { expectedGeneration: number; salt: string; wrapped: Envelope; signature: string };
type VaultClient = {
  get(path: string, extraHeaders?: Record<string, string>): Promise<Response>;
  write(path: string, method: string, value?: object, requestOrigin?: string,
    extraHeaders?: Record<string, string>): Promise<Response>;
};

const cryptoModule = new URL("../../src/human-vault/web/crypto.mjs", import.meta.url);
const { recordBreachAudit } = await import(new URL(
  "../../src/human-vault/web/breach-monitoring.mjs", import.meta.url).href);
const { createKey, unlockKey, sealLogin, openSummary, openPassword,
  sealItem, openItemSummary, openItemSecret, attachmentFileLimit, sealAttachment, openAttachment,
  sealCollections, openCollections, enrollVaultRotation, prepareVaultRotation,
  sealIncidentRecord, openIncidentRecord,
  sealBreachMonitoring, openBreachMonitoring,
  prepareRecoveryKit, prepareRecoveryKitRetirement, prepareVaultRecovery } =
  await import(cryptoModule.href) as {

  attachmentFileLimit: number;
  enrollVaultRotation: (key: webcrypto.CryptoKey, vault: string) => Promise<Registration>;
  prepareVaultRotation: (vault: string, key: VaultKey, current: string, next: string) => Promise<Rotation>;
  prepareRecoveryKit: (vault: string, key: VaultKey, passphrase: string) => Promise<{ code: string; request: object }>;
  prepareRecoveryKitRetirement: (vault: string, stored: VaultKey, key: webcrypto.CryptoKey) => Promise<object>;
  prepareVaultRecovery: (vault: string, key: VaultKey, code: string, next: string, approval?: string) => Promise<
    Omit<Rotation, "signature"> & { vault: string; kitSignature: string; vaultSignature: string; approval?: string }>;
  sealCollections: (key: webcrypto.CryptoKey, vault: string, version: number, saved: Collection[]) => Promise<Envelope>;
  openCollections: (key: webcrypto.CryptoKey, vault: string, stored: SealedCollections) => Promise<Collection[]>;
  sealIncidentRecord: (key: webcrypto.CryptoKey, vault: string, id: string, version: number,
    record: object) => Promise<Envelope>;
  openIncidentRecord: (key: webcrypto.CryptoKey, vault: string, id: string, version: number,
    sealed: Envelope) => Promise<Record<string, unknown>>;
  sealBreachMonitoring: (key: webcrypto.CryptoKey, vault: string, version: number, policy: object) => Promise<Envelope>;
  openBreachMonitoring: (key: webcrypto.CryptoKey, vault: string, version: number,
    sealed: Envelope) => Promise<Record<string, unknown>>;
  sealAttachment: (key: webcrypto.CryptoKey, vault: string, item: string, version: number,
    file: { name: string; data: Uint8Array }) => Promise<Envelope>;
  openAttachment: (key: webcrypto.CryptoKey, vault: string, item: string, version: number,
    sealed: Envelope) => Promise<{ name: string; data: Uint8Array }>;
  createKey: (vault: string, passphrase: string) => Promise<VaultKey & { key: webcrypto.CryptoKey }>;
  unlockKey: (vault: string, wrapped: VaultKey, passphrase: string) => Promise<webcrypto.CryptoKey>;
  sealLogin: (key: webcrypto.CryptoKey, vault: string, item: string, version: number, login: Login) => Promise<ItemEnvelope>;
  openSummary: (key: webcrypto.CryptoKey, vault: string, item: string, revision: Revision) => Promise<LoginSummary>;
  openPassword: (key: webcrypto.CryptoKey, vault: string, item: string, revision: Revision) => Promise<string>;
  sealItem: (key: webcrypto.CryptoKey, vault: string, item: string, version: number,
    record: VaultItem) => Promise<ItemEnvelope>;
  openItemSummary: (key: webcrypto.CryptoKey, vault: string, item: string, revision: Revision) => Promise<ItemSummary>;
  openItemSecret: (key: webcrypto.CryptoKey, vault: string, item: string, revision: Revision,
    type: string) => Promise<ItemSecret>;
};

test("standalone personal vault works over HTTPS with no wallet and protects versioned item data", async t => {

  const temporaryRoot = resolve(tmpdir());
  const directory = await mkdtemp(join(temporaryRoot, "openpass-human-"));
  assert.equal(dirname(resolve(directory)), temporaryRoot);
  let closeIssuer: (() => Promise<void>) | undefined;
  let closeVault: (() => Promise<void>) | undefined;
  t.after(async () => {
    try {
      await closeVault?.();
    } finally {
      try {
        await closeIssuer?.();
      } finally {
        await rm(directory, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 });
      }
    }
  });
  const path = join(directory, "vault.sqlite");
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const origin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, origin + "/auth/callback", identities);
  closeIssuer = issuer.close;
  const owner = identities.ids.operatorSubject;
  const server = createVaultServer({
    dbPath: path, tls, origin, oidc: issuer, jwks: identities.operatorJwks,
    oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
    accounts: [{ subject: owner, tenant: "tenant-a" }, { subject: "another-owner", tenant: "tenant-a" },
      { subject: "foreign-owner", tenant: "tenant-b" }, { subject: "recovery-owner", tenant: "tenant-b" },
      { subject: "family-owner", tenant: "tenant-a", recoveryScope: { kind: "household", id: "home", role: "member" } },
      { subject: "family-organizer", tenant: "tenant-a", recoveryScope: { kind: "household", id: "home", role: "approver" } },
      { subject: "other-household", tenant: "tenant-a", recoveryScope: { kind: "household", id: "other", role: "approver" } },
      { subject: "other-tenant", tenant: "tenant-b", recoveryScope: { kind: "household", id: "home", role: "approver" } },
      { subject: "org-owner", tenant: "tenant-a", recoveryScope: { kind: "organization", id: "home", role: "member" } },
      { subject: "org-admin", tenant: "tenant-a", recoveryScope: { kind: "organization", id: "home", role: "approver" } },
      { subject: "traveler", tenant: "tenant-a", managedTravel: { organization: "team", role: "member" } },
      { subject: "travel-admin", tenant: "tenant-a", managedTravel: { organization: "team", role: "administrator" } },
      { subject: "other-travel-admin", tenant: "tenant-a", managedTravel: { organization: "other", role: "administrator" } },
      { subject: "foreign-travel-admin", tenant: "tenant-b", managedTravel: { organization: "team", role: "administrator" } }],
  });
  server.listen(port, "127.0.0.1");
  await once(server, "listening");
  // Close the writer before removing its WAL and database files.
  closeVault = () => closeHttpsServer(server);
  const https = trustedLoopbackFetch(tls.cert, [origin, issuer.issuer]);
  function send(target: string | URL, options: RequestInit = {}) {
    return https(new URL(target, origin), { redirect: "manual", signal: AbortSignal.timeout(5000), ...options });
  }

  async function authenticate(sub: string) {
    issuer.setClaims({ sub });
    const begin = await send("/auth/login");
    assert.equal(begin.status, 303);
    const transaction = begin.headers.getSetCookie()[0]!.split(";", 1)[0]!;
    const provider = await send(begin.headers.get("Location")!);
    const finish = await send(provider.headers.get("Location")!, { headers: { Cookie: transaction } });
    assert.equal((await send(provider.headers.get("Location")!, { headers: { Cookie: transaction } })).status, 401);
    return finish;
  }

  async function signIn(sub: string) {
    const finish = await authenticate(sub);
    assert.equal(finish.status, 303);
    assert.equal(finish.headers.get("Location"), "/auth/complete");
    const cookie = finish.headers.getSetCookie().find(value => value.startsWith("__Host-openpass-vault="))!;
    assert.match(cookie, /Secure; HttpOnly; SameSite=Strict/);
    const credentials = cookie.split(";", 1)[0]!;
    const session = await send("/v1/session", { headers: { Cookie: credentials } });
    assert.equal(session.status, 200);
    const { csrf } = await session.json() as { csrf: string };
    return {
      get: (target: string, extraHeaders?: Record<string, string>) =>
        send(target, { headers: { Cookie: credentials, ...extraHeaders } }),
      write: (target: string, method: string, value?: object, requestOrigin = origin, extraHeaders?: Record<string, string>) =>
        send(target, { method, headers: {
          Cookie: credentials, "x-csrf-token": csrf, Origin: requestOrigin,
          ...(value && { "Content-Type": "application/json" }), ...extraHeaders,
        }, body: value ? JSON.stringify(value) : undefined }),
    };
  }

  assert.equal((await send("/v1/vault")).status, 401);
  assert.equal((await authenticate("unenrolled-owner")).status, 401);
  const page = await send("/");
  assert.equal(page.headers.get("Cache-Control"), "no-store");
  assert.match(page.headers.get("Content-Security-Policy")!, /frame-ancestors 'none'/);
  assert.match(await page.text(), /src="\/assets\/vault.mjs"/);
  const vaultScript = await (await send("/assets/vault.mjs")).text();
  for (const [, asset] of vaultScript.matchAll(/from "\.\/([^"/]+\.mjs)"/g)) {
    assert.equal((await send("/assets/" + asset)).status, 200,
      "The standalone service must serve the vault's direct import " + asset);
  }
  for (const entry of ["employee-page.mjs", "employee-hibp-audit.mjs"]) {
    const response = await send("/assets/" + entry);
    assert.equal(response.status, 200, "The standalone service must serve " + entry);
    const script = await response.text();
    for (const [, asset] of script.matchAll(/from "\.\/([^"/]+\.mjs)"/g)) {
      assert.equal((await send("/assets/" + asset)).status, 200,
        "The standalone service must serve " + entry + " import " + asset);
    }
  }
  assert.equal((await send("/assets/crypto.mjs")).status, 200);
  assert.equal((await send("/assets/incident-response.mjs")).status, 200);
  assert.equal((await send("/assets/breach-monitoring.mjs")).status, 200);
  assert.equal((await send("/assets/breach-monitoring-client.mjs")).status, 200);
  assert.equal((await send("/assets/breach-monitoring-cycle.mjs")).status, 200);
  assert.equal((await send("/assets/incident-history-client.mjs")).status, 200);
  assert.equal((await send("/assets/incident-notifications.mjs")).status, 200);
  assert.equal((await send("/assets/incident-review-route.mjs")).status, 200);
  assert.equal((await send("/assets/hibp-catalog.mjs")).status, 200);
  assert.equal((await send("/assets/hibp-audit.mjs")).status, 200);
  assert.equal((await send("/assets/hibp-audit-client.mjs")).status, 200);
  assert.match(page.headers.get("Content-Security-Policy")!, /connect-src 'self' https:\/\/haveibeenpwned\.com/);
  assert.match(await (await send("/offline-worker.js")).text(), /"\/assets\/incident-response\.mjs"/);
  assert.match(await (await send("/offline-worker.js")).text(), /"\/assets\/breach-monitoring\.mjs"/);
  assert.equal((await send("/incident-worker.js")).status, 200);
  assert.equal((await send("/assets/item-types.mjs")).status, 200);
  assert.equal((await send("/assets/totp.mjs")).status, 200);

  const signedIn = await signIn(owner);
  assert.equal(await (await signedIn.get("/v1/vault")).json(), null);
  const vault = randomUUID();
  const item = randomUUID();
  const passphrase = "test-unlock-" + randomUUID();
  const { key, ...wrapped } = await createKey(vault, passphrase);
  const { title, username, website, password } = {
    title: "title-" + randomUUID(), username: "user-" + randomUUID(),
    website: "https://site-" + randomUUID() + ".invalid", password: "password-" + randomUUID(),
  };
  const login = { title, username, website, password };
  assert.equal(key.extractable, false);
  assert.equal((await signedIn.write("/v1/vault", "PUT", { id: vault, ...wrapped }, "https://wrong.invalid")).status, 403);
  assert.equal((await signedIn.write("/v1/vault", "PUT", { id: vault, ...wrapped })).status, 201);
  const { key: savedKey } = await (await signedIn.get("/v1/vault")).json() as { key: VaultKey };
  await assert.rejects(unlockKey(vault, savedKey, "wrong passphrase"));
  await assert.rejects(unlockKey(randomUUID(), savedKey, passphrase));

  const reopened = await unlockKey(vault, savedKey, passphrase);
  await assert.rejects(crypto.subtle.exportKey("raw", key));
  await assert.rejects(crypto.subtle.exportKey("raw", reopened));
  const itemPath = "/v1/vault/" + vault + "/items/" + item;
  const first = await sealLogin(key, vault, item, 1, login);
  assert.equal((await signedIn.write(itemPath, "PUT", {
    expectedVersion: 0, envelope: { ...first, plaintext: password },
  })).status, 400);
  assert.equal((await signedIn.write(itemPath, "PUT", { expectedVersion: 0, envelope: first })).status, 201);
  const brokerRequest = { request_id: randomUUID(), item_id: item, grant_id: "test-grant", operation: identities.ids.operation };
  const brokerProof = await identities.signExercise({ itemId: item, requestId: brokerRequest.request_id,
    grantId: brokerRequest.grant_id, destination: "https://synthetic-upstream.invalid/v1/status" });
  const brokerHeaders = { Authorization: "Bearer " + await identities.signWorkload(),
    "X-OpenPass-Wallet-Proof": brokerProof };
  assert.equal((await send(itemPath, { headers: brokerHeaders })).status, 401);
  assert.equal((await send("/v1/agent/uses", {
    method: "POST", headers: { ...brokerHeaders, "Content-Type": "application/json" }, body: JSON.stringify(brokerRequest),
  })).status, 401);
  assert.equal((await signedIn.write("/v1/agent/uses", "POST", brokerRequest, origin, brokerHeaders)).status, 400);
  const stillReadable = await (await signedIn.get(itemPath)).json() as Revision[];
  assert.equal(await openPassword(reopened, vault, item, stillReadable[0]!), password);
  const secondLogin = { ...login, password: "replacement-" + randomUUID() };
  const second = await sealItem(key, vault, item, 2, {
    summary: { type: "login", title, username, website }, secret: { password: secondLogin.password },
  });
  const writers = await Promise.all([
    signedIn.write(itemPath, "PUT", { expectedVersion: 1, envelope: second }),
    signedIn.write(itemPath, "PUT", { expectedVersion: 1, envelope: second }),
  ]);
  assert.deepEqual(writers.map(response => response.status).sort(), [201, 409]);
  assert.equal((await signedIn.write(itemPath, "PUT", { expectedVersion: 2, envelope: null })).status, 201);
  const history = await (await signedIn.get(itemPath)).json() as Revision[];
  assert.deepEqual(history.map(row => row.version), [3, 2, 1]);
  assert.equal(history[0]!.envelope, null);
  assert.equal(await openPassword(reopened, vault, item, history[1]!), secondLogin.password);
  await assert.rejects(openPassword(reopened, vault, item, { version: 1, envelope: second }));
  await assert.rejects(openSummary(reopened, vault, randomUUID(), history[2]!));
  await assert.rejects(openSummary(reopened, vault, item, { version: 1,
    envelope: { summary: first.secret, secret: first.summary } }));
  const prior = { ...await openSummary(reopened, vault, item, history[2]!),
    password: await openPassword(reopened, vault, item, history[2]!) };
  assert.deepEqual(prior, login);
  assert.deepEqual(await openItemSummary(reopened, vault, item, history[2]!),
    { type: "login", title, username, website });
  assert.deepEqual(await openItemSecret(reopened, vault, item, history[2]!, "login"), { password });
  const fourth = await sealLogin(reopened, vault, item, 4, prior);
  assert.equal((await signedIn.write(itemPath, "PUT", { expectedVersion: 3, envelope: fourth })).status, 201);
  const restored = await (await signedIn.get("/v1/vault/" + vault + "/items")).json() as Array<Revision & { id: string }>;
  assert.equal(restored.length, 1);
  assert.equal(restored[0]!.id, item);
  assert.equal(restored[0]!.version, 4);
  assert.equal(await openPassword(reopened, vault, item, restored[0]!), password);

  await t.test("export reads are owner-only and the final check returns just the snapshot marker", async () => {
    const path = "/v1/vault/" + vault + "/migration/";
    const foreign = await signIn("foreign-owner");
    for (const view of ["export", "marker"]) {
      assert.equal((await send(path + view)).status, 401);
      assert.equal((await foreign.get(path + view)).status, 403);
      assert.equal((await signedIn.write(path + view, "POST", {})).status, 400);
    }
    const response = await signedIn.get(path + "export");
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("Cache-Control"), "no-store");
    const snapshot = await response.json() as { marker: string };
    assert.match(snapshot.marker, /^[A-Za-z0-9_-]{43}$/);
    assert.deepEqual(snapshot, { marker: snapshot.marker, rows: restored });
    const check = await signedIn.get(path + "marker");
    assert.equal(check.status, 200);
    assert.equal(check.headers.get("Cache-Control"), "no-store");
    assert.deepEqual(await check.json(), { marker: snapshot.marker });
  });

  await t.test("offline browser enrollment is scoped and a removed proof cannot refresh or sync", async () => {
    const devices = "/v1/offline-devices";
    const current = devices + "/current";
    const remove = devices + "/remove";
    const scope = { "x-openpass-vault": vault };
    const foreign = await signIn("foreign-owner");
    assert.equal((await send(devices)).status, 401);
    assert.equal((await signedIn.get(devices)).status, 400);
    assert.equal((await signedIn.write(devices, "POST", {}, "https://wrong.invalid", scope)).status, 403);
    assert.equal((await foreign.write(devices, "POST", {}, origin, scope)).status, 403);
    assert.deepEqual(await (await signedIn.get(devices, scope)).json(), []);
    async function enroll() {
      const response = await signedIn.write(devices, "POST", {}, origin, scope);
      assert.equal(response.status, 201);
      return await response.json() as { id: string; proof: string; enrolledAt: number };
    }
    const [retire, keep] = await Promise.all([enroll(), enroll()]);
    assert.notEqual(retire.id, keep.id);
    assert.notEqual(retire.proof, keep.proof);
    const headers = { ...scope, "x-openpass-device": retire.proof };
    const syncHeaders = { "x-openpass-device": retire.proof, "x-openpass-write": "offline" };
    const replay = { expectedVersion: 0, envelope: first };
    const registry = await (await signedIn.get(devices, scope)).json() as Array<{ id: string; enrolledAt: number }>;
    assert.deepEqual(registry.find(device => device.id === retire.id), { id: retire.id, enrolledAt: retire.enrolledAt });
    assert.equal((await foreign.get(devices, scope)).status, 403);
    assert.equal((await foreign.get(current, headers)).status, 403);
    assert.equal((await signedIn.get(current, { ...scope, "x-openpass-device": retire.id })).status, 403);
    assert.equal((await signedIn.write(itemPath, "PUT", replay, origin, { "x-openpass-write": "offline" })).status, 403);
    assert.deepEqual(await (await signedIn.get(current, headers)).json(), { id: retire.id });
    assert.deepEqual(await (await signedIn.write(itemPath, "PUT", replay, origin, syncHeaders)).json(), { version: 1 });
    const target = { device: retire.id };
    assert.equal((await foreign.write(remove, "POST", target, origin, scope)).status, 403);
    assert.equal((await signedIn.write(remove, "POST", target, "https://wrong.invalid", scope)).status, 403);
    assert.equal((await signedIn.write(remove, "POST", target, origin, scope)).status, 200);
    assert.equal((await signedIn.write(remove, "POST", target, origin, scope)).status, 200);
    assert.equal((await signedIn.get(current, headers)).status, 403);
    assert.equal((await signedIn.write(itemPath, "PUT", replay, origin, syncHeaders)).status, 403);
    assert.deepEqual(await (await signedIn.get(current, { ...scope, "x-openpass-device": keep.proof })).json(), { id: keep.id });
    assert.equal((await signedIn.get(itemPath)).status, 200, "regular online access still uses the owner session");
    assert.equal((await readFile(path + "-wal")).includes(Buffer.from(keep.proof)), false);
  });

  const typedItems: VaultItem[] = [
    {
      summary: { type: "secure-note", title: "note-title-" + randomUUID() },
      secret: { note: "Multiline private note " + randomUUID() + "\n" + "漢".repeat(3900) },
    },
    {
      summary: { type: "identity", title: "profile-" + randomUUID() },
      secret: { firstName: "Test " + randomUUID(), lastName: "Example", birthDate: "2000-02-29",
        email: "profile-" + randomUUID() + "@example.invalid", phone: "" },
    },
    {
      summary: { type: "software-license", title: "software-title-" + randomUUID() },
      secret: { licenseKey: "license-" + randomUUID(), productVersion: "01.02.0",
        registeredEmail: "", downloadPage: "https://example.invalid/" + randomUUID() },
    },
    {
      summary: { type: "shipping-address", title: "address-" + randomUUID() },
      secret: { recipient: "Shipping Recipient " + randomUUID(), organization: "", line1: "Address " + randomUUID(),
        line2: "Suite 120", city: "Example City", region: "Example Region",
        postalCode: "00123", country: "US", phone: "+1 555 0100" },
    },
    {
      summary: { type: "payment-card", title: "card-" + randomUUID() },
      secret: { cardholder: "Synthetic Cardholder " + randomUUID(),
        number: "0000 0000 0000 0000", expiryMonth: "03", expiryYear: "2035" },
    },
    {
      summary: { type: "one-time-code", title: "one-time-code-" + randomUUID() },
      secret: { setupKey: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", algorithm: "SHA-1", digits: "6", period: "30" },
    },
    {
      summary: { type: "recovery-codes", title: "recovery-" + randomUUID() },
      secret: { codes: "backup-" + randomUUID() + "\nbackup-" + randomUUID() },
    },
  ];
  const privateValues = [passphrase, title, username, website, password, secondLogin.password];
  for (const record of typedItems) {
    const id = randomUUID();
    const path = "/v1/vault/" + vault + "/items/" + id;
    const version1 = await sealItem(reopened, vault, id, 1, record);
    assert.equal((await signedIn.write(path, "PUT", { expectedVersion: 0, envelope: version1 })).status, 201);

    const edited = { ...record, summary: { ...record.summary, title: record.summary.title + " edited" } };
    const version2 = await sealItem(reopened, vault, id, 2, edited);
    assert.equal((await signedIn.write(path, "PUT", { expectedVersion: 1, envelope: version2 })).status, 201);
    assert.equal((await signedIn.write(path, "PUT", { expectedVersion: 2, envelope: null })).status, 201);

    const rows = await (await signedIn.get(path)).json() as Revision[];
    assert.deepEqual(rows.map(row => row.version), [3, 2, 1]);
    assert.equal(rows[0]!.envelope, null);
    assert.deepEqual(await openItemSummary(reopened, vault, id, rows[1]!), edited.summary);
    const summary = await openItemSummary(reopened, vault, id, rows[2]!);
    assert.deepEqual(summary, record.summary);
    const secret = await openItemSecret(reopened, vault, id, rows[2]!, summary.type);
    assert.deepEqual(secret, record.secret);

    await assert.rejects(openItemSummary(reopened, randomUUID(), id, rows[2]!));
    await assert.rejects(openItemSecret(reopened, vault, id, rows[2]!, "login"));
    await assert.rejects(openItemSecret(reopened, vault, id, { ...rows[2]!, version: 2 }, summary.type));

    const version4 = await sealItem(reopened, vault, id, 4, { summary, secret });
    assert.equal((await signedIn.write(path, "PUT", { expectedVersion: 3, envelope: version4 })).status, 201);
    const listed = await (await signedIn.get("/v1/vault/" + vault + "/items")).json() as Array<Revision & { id: string }>;
    const current = listed.find(row => row.id === id)!;
    assert.equal(current.version, 4);
    assert.deepEqual(await openItemSummary(reopened, vault, id, current), record.summary);
    assert.deepEqual(await openItemSecret(reopened, vault, id, current, summary.type), record.secret);
    const markers = Object.values(secret).flatMap(value => value.split(/\r?\n/)).filter(line => line.length >= 8);
    privateValues.push(summary.type, summary.title, edited.summary.title, ...markers);
  }
  await assert.rejects(sealItem(reopened, vault, randomUUID(), 1, {
    summary: { title: "Unsupported", type: "passkey" }, secret: {},
  }), /Unknown item type/);
  await assert.rejects(sealItem(reopened, vault, randomUUID(), 1, {
    summary: { title: "Unsupported", type: "secure-note" }, secret: { note: "Test", passkey: "extra field" },
  }), /Invalid item fields/);

  await assert.rejects(sealItem(reopened, vault, randomUUID(), 1, {
    summary: { title: "Invalid month", type: "payment-card" },
    secret: { cardholder: "", number: "0000 0000 0000 0000", expiryMonth: "13", expiryYear: "2035" },
  }), /Invalid item field/);

  await assert.rejects(sealItem(reopened, vault, randomUUID(), 1, {
    summary: { title: "Invalid TOTP setup", type: "one-time-code" },
    secret: { setupKey: "bad0", algorithm: "SHA-1", digits: "6", period: "30" },
  }), /Invalid one-time code setup/);
  await assert.rejects(sealItem(reopened, vault, randomUUID(), 1, {
    summary: { title: "Empty recovery list", type: "recovery-codes" },
    secret: { codes: "   " },
  }), /Invalid item field/);

  const documentId = randomUUID();
  const documentPath = "/v1/vault/" + vault + "/items/" + documentId;
  const filePath = (revision: number) => documentPath + "/attachment/" + revision;
  const filename = "private-" + randomUUID() + ".bin";
  const fileMarker = "file-bytes-" + randomUUID();
  const fileData = new Uint8Array(attachmentFileLimit);
  fileData.set(Buffer.from(fileMarker));
  fileData[fileData.length - 1] = 255;
  const document = { summary: { type: "document", title: "file-title-" + randomUUID() },
    secret: { notes: "file-notes-" + randomUUID() } };
  privateValues.push(filename, fileMarker, document.summary.type, document.summary.title, document.secret.notes);
  const encrypted = await sealAttachment(reopened, vault, documentId, 1, { name: filename, data: fileData });
  const documentEnvelope = await sealItem(reopened, vault, documentId, 1, document);
  await assert.rejects(sealAttachment(reopened, vault, documentId, 1, {
    name: filename, data: new Uint8Array(attachmentFileLimit + 1),
  }), /up to 1 MiB/);
  await assert.rejects(sealAttachment(reopened, vault, documentId, 1, {
    name: "../hidden.bin", data: fileData,
  }), /valid filename/);
  const oversized = { ...encrypted, data: Buffer.alloc(maxAttachmentCiphertext + 1).toString("base64url") };
  assert.equal((await signedIn.write(documentPath, "PUT", {
    expectedVersion: 0, envelope: { ...documentEnvelope, attachment: oversized },
  })).status, 400);
  const smallFile = await sealAttachment(reopened, vault, documentId, 1, { name: filename, data: fileData.subarray(0, 64) });
  assert.equal((await signedIn.write(documentPath, "PUT", {
    expectedVersion: 0, envelope: { ...documentEnvelope, attachment: smallFile },
  }, "https://wrong.invalid")).status, 403);
  assert.equal((await signedIn.write(documentPath, "PUT", {
    expectedVersion: 0, envelope: { ...documentEnvelope, attachment: encrypted },
  })).status, 201);
  assert.equal((await send(filePath(1))).status, 401);

  const download = await signedIn.get(filePath(1));
  assert.equal(download.status, 200);
  assert.equal(download.headers.get("cache-control"), "no-store");
  const sealedFile = await download.json() as Envelope;
  const file = await openAttachment(reopened, vault, documentId, 1, sealedFile);
  assert.equal(file.name, filename);
  assert.deepEqual(file.data, fileData);
  const wrongKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  await assert.rejects(openAttachment(wrongKey, vault, documentId, 1, sealedFile));
  const changedBytes = Buffer.from(sealedFile.data, "base64url");
  changedBytes[0]! ^= 1;
  await assert.rejects(openAttachment(reopened, vault, documentId, 1,
    { ...sealedFile, data: changedBytes.toString("base64url") }));
  await assert.rejects(openAttachment(reopened, vault, documentId, 2, sealedFile));
  await assert.rejects(openAttachment(reopened, vault, randomUUID(), 1, sealedFile));
  await assert.rejects(openAttachment(reopened, randomUUID(), documentId, 1, sealedFile));

  const updatedFile = { ...file, data: file.data.slice(0, 64) };
  const updatedDocument = { ...document, summary: { ...document.summary, title: document.summary.title + " edited" } };
  privateValues.push(updatedDocument.summary.title);
  const secondFile = await sealAttachment(reopened, vault, documentId, 2, updatedFile);
  const secondDocument = await sealItem(reopened, vault, documentId, 2, updatedDocument);
  assert.equal((await signedIn.write(documentPath, "PUT", {
    expectedVersion: 1, envelope: { ...secondDocument, attachment: secondFile },
  })).status, 201);
  assert.equal((await signedIn.write(documentPath, "PUT", { expectedVersion: 2, envelope: null })).status, 201);
  assert.equal((await signedIn.get(filePath(3))).status, 403);
  assert.equal((await signedIn.get(filePath(1))).status, 200);
  const fourthFile = await sealAttachment(reopened, vault, documentId, 4, file);
  const fourthDocument = await sealItem(reopened, vault, documentId, 4, document);
  assert.equal((await signedIn.write(documentPath, "PUT", {
    expectedVersion: 3, envelope: { ...fourthDocument, attachment: fourthFile },
  })).status, 201);
  const fileHistory = await (await signedIn.get(documentPath)).json() as Revision[];
  assert.deepEqual(fileHistory.map(row => [row.version, row.hasAttachment ?? false]),
    [[4, true], [3, false], [2, true], [1, true]]);
  const latestWithFile = await (await signedIn.get("/v1/vault/" + vault + "/items")).json() as Array<Revision & { id: string }>;
  assert.deepEqual(latestWithFile.find(row => row.id === documentId),
    { id: documentId, version: 4, envelope: fourthDocument, hasAttachment: true });
  assert.equal(JSON.stringify(fileHistory).includes(encrypted.data), false);
  const restoredFile = await (await signedIn.get(filePath(4))).json() as Envelope;
  assert.deepEqual(await openAttachment(reopened, vault, documentId, 4, restoredFile), file);

  const tag = "private-tag-" + randomUUID().slice(0, 12);
  const name = "private-collection-" + randomUUID();
  const query = "private-search-" + randomUUID();
  const organized = { summary: { type: "login", title, username, website, tags: [tag], favorite: true },
    secret: { password } };
  const fifth = await sealItem(reopened, vault, item, 5, organized);
  assert.equal((await signedIn.write(itemPath, "PUT", { expectedVersion: 4, envelope: fifth })).status, 201);
  const organizationHistory = await (await signedIn.get(itemPath)).json() as Revision[];
  assert.deepEqual(await openItemSummary(reopened, vault, item, organizationHistory[0]!), organized.summary);
  assert.deepEqual(await openItemSummary(reopened, vault, item, organizationHistory[1]!),
    { type: "login", title, username, website });
  assert.equal(await openPassword(reopened, vault, item, organizationHistory[0]!), password);
  privateValues.push(tag, name, query);

  const collectionsPath = "/v1/vault/" + vault + "/collections";
  const saved = [{ name, query, tag, mode: "favorites" }];
  assert.equal((await send(collectionsPath)).status, 401);
  assert.equal(await (await signedIn.get(collectionsPath)).json(), null);
  const sealed = await sealCollections(reopened, vault, 1, saved);
  assert.equal((await signedIn.write(collectionsPath, "PUT", { expectedVersion: 0, sealed }, "https://wrong.invalid")).status, 403);
  assert.equal((await signedIn.write(collectionsPath, "PUT", { expectedVersion: 0, sealed: saved })).status, 400);
  const collectionWrites = await Promise.all([
    signedIn.write(collectionsPath, "PUT", { expectedVersion: 0, sealed }),
    signedIn.write(collectionsPath, "PUT", { expectedVersion: 0, sealed }),
  ]);
  assert.deepEqual(collectionWrites.map(response => response.status).sort(), [200, 409]);
  const collectionRead = await signedIn.get(collectionsPath);
  assert.equal(collectionRead.headers.get("Cache-Control"), "no-store");
  const stored = await collectionRead.json() as SealedCollections;
  assert.equal(stored.version, 1);
  assert.deepEqual(await openCollections(reopened, vault, stored), saved);
  await assert.rejects(openCollections(reopened, randomUUID(), stored));
  await assert.rejects(openCollections(reopened, vault, { ...stored, version: 2 }));
  const changedCollection = Buffer.from(stored.sealed.data, "base64url");
  changedCollection[0]! ^= 1;
  await assert.rejects(openCollections(reopened, vault, {
    ...stored, sealed: { ...stored.sealed, data: changedCollection.toString("base64url") },
  }));

  const { changeIncidentInbox, reconcileValidatedIncident } = await import(
    new URL("../../src/human-vault/web/incident-response.mjs", import.meta.url).href);
  const incidentId = randomUUID();
  const incidentListPath = "/v1/vault/" + vault + "/incidents";
  const incidentPath = incidentListPath + "/" + incidentId;
  const incidentRecord = reconcileValidatedIncident(null, vault, {
    source: "synthetic", notice: "case-1", revision: 1, reportedOn: "2026-12-01",
    host: "incident.example.test", state: "active", types: ["credentials"],
  }, [{ itemId: item, itemVersion: 5, origin: "https://incident.example.test", relationship: "affected" }]).record;
  const incidentSealed = await sealIncidentRecord(reopened, vault, incidentId, 1, incidentRecord);
  assert.equal((await send(incidentListPath)).status, 401);
  assert.deepEqual(await (await signedIn.get(incidentListPath)).json(), []);
  assert.equal((await signedIn.write(incidentPath, "PUT", { expectedVersion: 0, sealed: incidentSealed },
    "https://wrong.invalid")).status, 403);
  const incidentWrites = await Promise.all([
    signedIn.write(incidentPath, "PUT", { expectedVersion: 0, sealed: incidentSealed }),
    signedIn.write(incidentPath, "PUT", { expectedVersion: 0, sealed: incidentSealed }),
  ]);
  assert.deepEqual(incidentWrites.map(response => response.status).sort(), [200, 409]);
  const [savedIncident] = await (await signedIn.get(incidentListPath)).json() as
    { id: string; version: number; sealed: Envelope }[];
  assert.ok(savedIncident);
  assert.equal(savedIncident.id, incidentId);
  assert.equal(savedIncident.version, 1);
  assert.equal(JSON.stringify(savedIncident).includes("incident.example.test"), false);
  assert.deepEqual(await openIncidentRecord(reopened, vault, incidentId, 1, savedIncident.sealed), incidentRecord);
  await assert.rejects(openIncidentRecord(reopened, randomUUID(), incidentId, 1, savedIncident.sealed));
  const readIncident = changeIncidentInbox(incidentRecord, { kind: "read" });
  const incidentSealed2 = await sealIncidentRecord(reopened, vault, incidentId, 2, readIncident);
  assert.equal((await signedIn.write(incidentPath, "PUT",
    { expectedVersion: 0, sealed: incidentSealed2 })).status, 409);
  assert.equal((await signedIn.write(incidentPath, "PUT",
    { expectedVersion: 1, sealed: incidentSealed2 })).status, 200);
  const [updatedIncident] = await (await signedIn.get(incidentListPath)).json() as
    { id: string; version: number; sealed: Envelope }[];
  assert.ok(updatedIncident);
  assert.equal(updatedIncident.version, 2);
  assert.deepEqual(await openIncidentRecord(reopened, vault, incidentId, 2, updatedIncident.sealed), readIncident);
  await assert.rejects(openIncidentRecord(reopened, vault, incidentId, 1, updatedIncident.sealed));

  const monitoringPath = "/v1/vault/" + vault + "/breach-monitoring";
  const monitoringPolicy = { enabled: true, auditSchedule: "weekly", externalAlerts: false,
    lastAudit: null, lastCompleteAt: null };
  const monitoringSealed = await sealBreachMonitoring(reopened, vault, 1, monitoringPolicy);
  assert.equal((await send(monitoringPath)).status, 401);
  assert.equal(await (await signedIn.get(monitoringPath)).json(), null);
  assert.equal((await signedIn.write(monitoringPath, "PUT", { expectedVersion: 0, sealed: monitoringSealed },
    "https://wrong.invalid")).status, 403);
  const monitoringWrites = await Promise.all([
    signedIn.write(monitoringPath, "PUT", { expectedVersion: 0, sealed: monitoringSealed }),
    signedIn.write(monitoringPath, "PUT", { expectedVersion: 0, sealed: monitoringSealed }),
  ]);
  assert.deepEqual(monitoringWrites.map(response => response.status).sort(), [200, 409]);
  const savedMonitoring = await (await signedIn.get(monitoringPath)).json() as
    { version: number; sealed: Envelope };
  assert.equal(savedMonitoring.version, 1);
  assert.equal(JSON.stringify(savedMonitoring).includes("weekly"), false);
  assert.deepEqual(await openBreachMonitoring(reopened, vault, 1, savedMonitoring.sealed), monitoringPolicy);
  await assert.rejects(openBreachMonitoring(reopened, randomUUID(), 1, savedMonitoring.sealed));
  await assert.rejects(openBreachMonitoring(reopened, vault, 2, savedMonitoring.sealed));
  const auditAt = Date.parse("2026-12-29T12:00:00.000Z");
  const auditDomains = Array.from({ length: 100 }, (_, index) =>
    `d${String(index).padStart(3, "0")}${"a".repeat(56)}.${"b".repeat(60)}.${"c".repeat(60)}.${"d".repeat(60)}.test`);
  const firstCoverage = recordBreachAudit(monitoringPolicy, { covered: 100, skipped: 0,
    held: 0, coveredDomains: auditDomains, fetchedAt: "2026-12-29T11:00:00.000Z" }, auditAt);
  const retainedCoverage = recordBreachAudit(firstCoverage, { covered: 100, skipped: 1,
    held: 0, coveredDomains: auditDomains.map(domain => "e" + domain.slice(1)),
    fetchedAt: "2026-12-29T11:00:00.000Z" }, auditAt + 60_000);
  const largeSealed = await sealBreachMonitoring(reopened, vault, 2, retainedCoverage);
  const largeWrite = { expectedVersion: 1, sealed: largeSealed };
  assert.ok(Buffer.byteLength(JSON.stringify(largeWrite)) > 49_152,
    "the retained complete coverage must exercise the expanded request limit");
  assert.equal((await signedIn.write(monitoringPath, "PUT", largeWrite)).status, 200);
  const largeSaved = await (await signedIn.get(monitoringPath)).json() as
    { version: number; sealed: Envelope };
  assert.equal(largeSaved.version, 2);
  assert.deepEqual(await openBreachMonitoring(reopened, vault, 2, largeSaved.sealed), retainedCoverage);

  const archivePath = itemPath + "/archive";
  assert.equal((await send(archivePath, { method: "PUT" })).status, 401);
  assert.equal((await signedIn.write(archivePath, "PUT", { expectedVersion: 5, archived: true },
    "https://wrong.invalid")).status, 403);
  assert.equal((await signedIn.write(archivePath, "PUT", { expectedVersion: 4, archived: true })).status, 409);
  assert.equal((await signedIn.write(archivePath, "PUT", { expectedVersion: 5, archived: true })).status, 200);
  const archived = await (await signedIn.get("/v1/vault/" + vault + "/items")).json() as Array<Revision & { id: string; archived?: true }>;
  assert.deepEqual(archived.find(row => row.id === item), { id: item, version: 5, envelope: fifth, archived: true });
  assert.equal((await signedIn.write(archivePath, "PUT", { expectedVersion: 5, archived: false })).status, 200);
  const restoredArchive = await (await signedIn.get("/v1/vault/" + vault + "/items")).json() as typeof archived;
  assert.deepEqual(restoredArchive.find(row => row.id === item), { id: item, version: 5, envelope: fifth });

  for (const subject of ["another-owner", "foreign-owner"]) {
    const other = await signIn(subject);
    assert.equal(await (await other.get("/v1/vault")).json(), null);
    assert.equal((await other.get(itemPath)).status, 403);
    assert.equal((await other.get(filePath(1))).status, 403);
    assert.equal((await other.write(archivePath, "PUT", { expectedVersion: 5, archived: true })).status, 403);
    assert.equal((await other.get(collectionsPath)).status, 403);
    assert.equal((await other.write(collectionsPath, "PUT", { expectedVersion: 1, sealed })).status, 403);
    assert.equal((await other.get(incidentListPath)).status, 403);
    assert.equal((await other.write(incidentPath, "PUT",
      { expectedVersion: 2, sealed: incidentSealed2 })).status, 403);
    assert.equal((await other.get(monitoringPath)).status, 403);
    assert.equal((await other.write(monitoringPath, "PUT",
      { expectedVersion: 1, sealed: monitoringSealed })).status, 403);
    assert.equal((await other.get("/v1/vault/" + vault + "/items")).status, 403);
    assert.equal((await other.write(itemPath, "PUT", { expectedVersion: 4, envelope: first })).status, 403);
  }
  assert.ok(issuer.tokenAttempts.every(attempt => attempt.validPkce));
  assert.equal((await signedIn.write("/v1/sign-out", "POST")).status, 200);
  assert.equal((await signedIn.get("/v1/vault")).status, 401);

  const snapshotPath = join(directory, "storage-only-snapshot.sqlite");
  const storage = new DatabaseSync(path, { readOnly: true });
  try {
    const audit = storage.prepare("SELECT tenant, subject, action, status FROM vault_audit").all();
    assert.equal(audit.filter(row => row.action === "read_history" && row.status === 403).length, 2);
    assert.equal(audit.filter(row => row.action === "write_version" && row.status === 201).length, 4 * (2 + typedItems.length) + 1);
    assert.equal(audit.filter(row => row.action === "read_attachment" && row.status === 403).length, 3);
    const storedFiles = storage.prepare("SELECT data FROM attachments ORDER BY version").all();
    assert.equal(storedFiles.length, 3);
    for (const row of storedFiles) {
      const bytes = Buffer.from(row.data as Uint8Array);
      assert.equal(bytes.includes(filename), false);
      assert.equal(bytes.includes(fileMarker), false);
    }
    const storedCollections = storage.prepare("SELECT version, sealed FROM collections").all();
    assert.equal(storedCollections.length, 1);
    assert.equal(storedCollections[0]?.version, 1);
    const storedIncidents = storage.prepare("SELECT version, sealed FROM incident_history").all();
    assert.equal(storedIncidents.length, 1);
    assert.equal(storedIncidents[0]?.version, 2);
    assert.equal(JSON.stringify(storedIncidents).includes("incident.example.test"), false);
    const storedMonitoring = storage.prepare("SELECT version, sealed FROM breach_monitoring").all();
    assert.equal(storedMonitoring.length, 1);
    assert.equal(storedMonitoring[0]?.version, 2);
    assert.equal(JSON.stringify(storedMonitoring).includes("weekly"), false);
    const rows = storage.prepare("SELECT * FROM revisions").all();
    assert.equal(rows.length, 4 * (2 + typedItems.length) + 1);

    assert.equal(await backup(storage, snapshotPath) > 0, true);
  } finally {
    storage.close();
  }
  const snapshot = new DatabaseSync(snapshotPath, { readOnly: true });
  try {

    assert.equal(snapshot.prepare("PRAGMA quick_check").get()?.quick_check, "ok");
    assert.equal(snapshot.prepare("SELECT COUNT(*) AS count FROM revisions").get()?.count, 4 * (2 + typedItems.length) + 1);
    assert.equal(snapshot.prepare("SELECT COUNT(*) AS count FROM attachments").get()?.count, 3);
    assert.equal(snapshot.prepare("SELECT COUNT(*) AS count FROM collections").get()?.count, 1);
    assert.equal(snapshot.prepare("SELECT COUNT(*) AS count FROM incident_history").get()?.count, 1);
    assert.equal(snapshot.prepare("SELECT COUNT(*) AS count FROM breach_monitoring").get()?.count, 1);
    const wrap = snapshot.prepare("SELECT key FROM vaults WHERE id = ?").get(vault);
    assert.ok(wrap && typeof wrap.key === "string");
    const snapshotKey = JSON.parse(wrap.key) as VaultKey;
    assert.deepEqual(snapshotKey, wrapped);
    const summary = snapshot.prepare("SELECT envelope FROM revisions WHERE vault = ? AND item = ? AND version = 5")
      .get(vault, item);
    assert.ok(summary && typeof summary.envelope === "string");
    const fromSnapshot: Revision = { version: 5, envelope: JSON.parse(summary.envelope) as ItemEnvelope };
    const collection = snapshot.prepare("SELECT version, sealed FROM collections WHERE vault = ?").get(vault);
    assert.ok(collection && typeof collection.sealed === "string");
    const savedSnapshotCollections = { version: Number(collection.version), sealed: JSON.parse(collection.sealed) as Envelope };
    const attachment = snapshot.prepare("SELECT iv, data FROM attachments WHERE vault = ? AND item = ? AND version = 4")
      .get(vault, documentId);
    assert.ok(attachment && typeof attachment.iv === "string" && attachment.data instanceof Uint8Array);
    const fromSnapshotFile = { iv: attachment.iv, data: Buffer.from(attachment.data).toString("base64url") };

    // The snapshot contains encrypted data that the same client can reopen with its passphrase.
    const ownerKey = await unlockKey(vault, snapshotKey, passphrase);
    assert.deepEqual(await openItemSummary(ownerKey, vault, item, fromSnapshot), organized.summary);
    assert.deepEqual(await openItemSecret(ownerKey, vault, item, fromSnapshot, "login"), organized.secret);
    assert.deepEqual(await openCollections(ownerKey, vault, savedSnapshotCollections), saved);
    assert.deepEqual(await openAttachment(ownerKey, vault, documentId, 4, fromSnapshotFile), file);
    await assert.rejects(openItemSummary(wrongKey, vault, item, fromSnapshot));

    // Only the fixture knows the actual key. Check for leaked raw bytes as well as text encodings.
    const raw = await openFixtureKey(vault, snapshotKey, passphrase);
    try {
      const keyEncodings = [raw, raw.toString("hex"), raw.toString("base64"), raw.toString("base64url")];
      for (const [label, filePath] of [["database", path], ["write-ahead log", path + "-wal"], ["backup", snapshotPath]] as const) {
        const bytes = await readFile(filePath);
        assert.ok(privateValues.every(value => !bytes.includes(value)), "sensitive field leaked into " + label);
        assert.ok(keyEncodings.every(value => !bytes.includes(value)), "usable vault key leaked into " + label);
      }
    } finally {
      raw.fill(0);
    }
  } finally {
    snapshot.close();
  }
  await verifyRotationApi(await signIn("another-owner"), await signIn("foreign-owner"),
    await signIn(owner), vault);
  await t.test("emergency kit recovery requires the owner and current proofs and revokes peer access once", async () => {
    const initial = await signIn("recovery-owner");
    const replacement = await signIn("recovery-owner");
    const foreign = await signIn("another-owner");
    const codes = await verifyRecoveryApi(initial, replacement, foreign, send);
    const storage = new DatabaseSync(path, { readOnly: true });
    try {
      const outcomes = storage.prepare("SELECT subject, status FROM vault_audit WHERE action = 'recover_vault'").all();
      assert.equal(outcomes.filter(row => row.subject === "recovery-owner" && row.status === 200).length, 1);
      for (const state of [await readFile(path), await readFile(path + "-wal")]) {
        for (const code of codes) assert.equal(state.includes(code) || state.includes(Buffer.from(code.slice(4), "base64url")), false);
      }
    } finally {
      storage.close();
    }
  });
  await t.test("household and organization recovery requires a separate approver in the exact scope", async () => {
    const family = await signIn("family-owner");
    const familyOrganizer = await signIn("family-organizer");
    const otherHousehold = await signIn("other-household");
    const otherTenant = await signIn("other-tenant");
    const organization = await signIn("org-owner");
    const orgAdmin = await signIn("org-admin");
    const householdRequest = await verifyManagedRecovery("family-owner", family, familyOrganizer,
      [family, otherHousehold, otherTenant, orgAdmin]);
    const orgRequest = await verifyManagedRecovery("org-owner", organization, orgAdmin, [organization, familyOrganizer]);
    const db = new DatabaseSync(path, { readOnly: true });
    try {
      const audit = db.prepare(`
        SELECT actor, action, owner, scope_kind AS kind FROM vault_recovery_audit WHERE recovery_request = ? ORDER BY rowid
      `);
      for (const [request, owner, approver, kind] of [
        [householdRequest, "family-owner", "family-organizer", "household"],
        [orgRequest, "org-owner", "org-admin", "organization"],
      ] as const) {
        assert.deepEqual(audit.all(request).map(row => ({ ...row })), [
          { actor: owner, action: "requested", owner, kind },
          { actor: approver, action: "approved", owner, kind },
          { actor: owner, action: "material_released", owner, kind },
          { actor: owner, action: "completed", owner, kind },
        ]);
      }
    } finally {
      db.close();
    }
  });
  await t.test("travel withholds vault data, retires offline access and honors independent owner and admin policies", async () => {
    const traveler = await signIn("traveler");
    const admin = await signIn("travel-admin");
    const other = await signIn("other-travel-admin");
    const foreign = await signIn("foreign-travel-admin");
    await verifyTravelPolicy(traveler, admin, other, foreign);
    const db = new DatabaseSync(path, { readOnly: true });
    try {
      const actions = db.prepare("SELECT actor, target, organization, enabled FROM vault_travel_audit ORDER BY rowid").all();
      assert.deepEqual(actions.map(row => ({ ...row })), [
        { actor: "traveler", target: "traveler", organization: null, enabled: 1 },
        { actor: "travel-admin", target: "traveler", organization: "team", enabled: 1 },
        { actor: "traveler", target: "traveler", organization: null, enabled: 0 },
        { actor: "travel-admin", target: "traveler", organization: "team", enabled: 0 },
      ]);
    } finally {
      db.close();
    }
  });
});


async function verifyRotationApi(owner: VaultClient, foreign: VaultClient, legacy: VaultClient, legacyId: string) {
  const id = randomUUID();
  const passphrase = randomBytes(24).toString("base64url");
  const accountPassword = randomBytes(24).toString("base64url");
  const { key, ...wrap } = await createKey(id, passphrase);
  const rotation = await enrollVaultRotation(key, id);
  const vaultPath = "/v1/vault";
  const keyPath = vaultPath + "/" + id + "/key";
  assert.equal((await owner.write(vaultPath, "PUT", { id, ...wrap, rotation })).status, 201);
  const created = await (await owner.get(vaultPath)).json() as { id: string; key: VaultKey };
  assert.equal(created.key.rotation?.generation, 1);
  await assert.rejects(unlockKey(id, created.key, accountPassword));

  const nextPassphrases = [randomBytes(24).toString("base64url"), randomBytes(24).toString("base64url")];
  const [first, second] = await Promise.all(nextPassphrases.map(next =>
    prepareVaultRotation(id, created.key, passphrase, next)));
  assert.ok(first && second);
  assert.equal((await owner.write(keyPath, "PUT", {
    ...first, signature: randomBytes(64).toString("base64url"),
  })).status, 403);
  assert.equal((await owner.write(keyPath, "PUT", {
    ...first, salt: randomBytes(16).toString("base64url"),
  })).status, 403);
  assert.equal((await owner.write(keyPath, "PUT", first, "https://wrong.invalid")).status, 403);
  assert.equal((await foreign.write(keyPath, "PUT", first)).status, 403);
  assert.equal((await legacy.write(vaultPath + "/" + legacyId + "/key", "PUT", first)).status, 403);
  assert.deepEqual(await (await owner.get(vaultPath)).json(), created);

  const exportMarker = vaultPath + "/" + id + "/migration/marker";
  const before = await (await owner.get(exportMarker)).json() as { marker: string };
  const writes = await Promise.all([owner.write(keyPath, "PUT", first), owner.write(keyPath, "PUT", second)]);
  assert.deepEqual(writes.map(response => response.status).sort((a, b) => a - b), [200, 409]);
  const winner = writes.findIndex(response => response.status === 200);
  const current = await writes[winner]!.json() as { id: string; key: VaultKey };
  assert.equal(current.key.rotation?.generation, 2);
  const after = await (await owner.get(exportMarker)).json() as { marker: string };
  assert.match(after.marker, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(after.marker, before.marker);
  assert.notEqual(current.key.salt, created.key.salt);
  assert.notEqual(current.key.wrapped.iv, created.key.wrapped.iv);
  assert.deepEqual(current.key.rotation?.signer, created.key.rotation?.signer);
  assert.equal((await owner.write(keyPath, "PUT", first)).status, 409);
  assert.deepEqual(await (await owner.get(vaultPath)).json(), current);

  await assert.rejects(unlockKey(id, current.key, passphrase));
  await assert.rejects(prepareVaultRotation(id, current.key, accountPassword, passphrase));
  const reopened = await unlockKey(id, current.key, nextPassphrases[winner]!);
  const login = { title: "Rotation fixture", username: "", website: "", password: randomBytes(24).toString("base64url") };
  const item = randomUUID();
  const envelope = await sealLogin(key, id, item, 1, login);
  assert.ok(await openPassword(reopened, id, item, { version: 1, envelope }) === login.password);
}

async function verifyRecoveryApi(initial: VaultClient, replacement: VaultClient, foreign: VaultClient,
  send: (target: string, options?: RequestInit) => Promise<Response>) {
  const vault = randomUUID();
  const item = randomUUID();
  const vaultPath = "/v1/vault";
  const recoveryPath = "/v1/vault/recover";
  const kitPath = "/v1/vault/recovery-kit";
  const itemPath = vaultPath + "/" + vault + "/items/" + item;
  const scope = { "x-openpass-vault": vault };
  const current = randomBytes(24).toString("base64url");
  const changed = randomBytes(24).toString("base64url");
  const next = randomBytes(24).toString("base64url");
  const { key, ...wrap } = await createKey(vault, current);
  const rotation = await enrollVaultRotation(key, vault);
  assert.equal((await initial.write(vaultPath, "PUT", { id: vault, ...wrap, rotation })).status, 201);
  const { key: enrolled } = await (await initial.get(vaultPath)).json() as { key: VaultKey };
  const itemPassword = randomBytes(24).toString("base64url");
  const envelope = await sealLogin(key, vault, item, 1, { title: "Recovery fixture", username: "", website: "", password: itemPassword });
  assert.equal((await initial.write(itemPath, "PUT", { expectedVersion: 0, envelope })).status, 201);
  const device = await initial.write("/v1/offline-devices", "POST", {}, undefined, scope);
  assert.equal(device.status, 201);
  const { proof } = await device.json() as { proof: string };

  await assert.rejects(prepareRecoveryKit(vault, enrolled, changed));
  const first = await prepareRecoveryKit(vault, enrolled, current);
  assert.equal(JSON.stringify(first.request).includes(first.code), false);
  assert.equal((await foreign.write(kitPath, "PUT", first.request)).status, 403);
  assert.equal((await initial.write(kitPath, "PUT", { ...first.request, signature: randomBytes(64).toString("base64url") })).status, 403);
  const installed = await initial.write(kitPath, "PUT", first.request);
  assert.equal(installed.status, 200);
  const { key: activeKit } = await installed.json() as { key: VaultKey };
  const change = await prepareVaultRotation(vault, activeKit, current, changed);
  const changedWrap = await initial.write(vaultPath + "/" + vault + "/key", "PUT", change);
  assert.equal(changedWrap.status, 200);
  const { key: afterRotation } = await changedWrap.json() as { key: VaultKey };
  assert.deepEqual(afterRotation.recovery, activeKit.recovery);

  const retire = await prepareRecoveryKitRetirement(vault, afterRotation, key);
  const retired = await initial.write(kitPath, "PUT", retire);
  assert.equal(retired.status, 200);
  const { key: retiredKit } = await retired.json() as { key: VaultKey };
  assert.equal(retiredKit.recovery, undefined);
  assert.equal((await initial.write(kitPath, "PUT", first.request)).status, 409);
  const second = await prepareRecoveryKit(vault, retiredKit, changed);
  const replaced = await initial.write(kitPath, "PUT", second.request);
  assert.equal(replaced.status, 200);
  const { key: usable } = await replaced.json() as { key: VaultKey };
  await assert.rejects(prepareVaultRecovery(vault, usable, first.code, next));
  const wrongVault = randomUUID();
  await assert.rejects(prepareVaultRecovery(wrongVault, usable, second.code, next));
  const recover = await prepareVaultRecovery(vault, usable, second.code, next);
  assert.equal(JSON.stringify(recover).includes(second.code), false);

  assert.equal((await send(recoveryPath, { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(recover) })).status, 401);
  assert.equal((await foreign.write(recoveryPath, "POST", recover)).status, 403);
  assert.equal((await replacement.write(recoveryPath, "POST", recover, "https://wrong.invalid")).status, 403);
  assert.equal((await replacement.write(recoveryPath, "POST", { ...recover, vaultSignature: recover.kitSignature })).status, 403);
  assert.equal((await replacement.write(recoveryPath, "POST", { ...recover, kitSignature: recover.vaultSignature })).status, 403);
  assert.equal((await replacement.write(recoveryPath, "POST", { ...recover, salt: randomBytes(16).toString("base64url") })).status, 403);
  const responses = await Promise.all([
    replacement.write(recoveryPath, "POST", recover), replacement.write(recoveryPath, "POST", recover),
  ]);
  assert.deepEqual(responses.map(response => response.status).sort((left, right) => left - right), [200, 409]);
  const recovered = responses.find(response => response.status === 200)!;
  const { key: saved } = await recovered.json() as { key: VaultKey };
  assert.equal(saved.recovery, undefined);
  assert.equal(saved.rotation?.generation, recover.expectedGeneration + 1);
  assert.equal((await initial.get("/v1/session")).status, 401);
  assert.equal((await foreign.get("/v1/session")).status, 200);
  assert.equal((await replacement.get("/v1/offline-devices/current", { ...scope, "x-openpass-device": proof })).status, 403);
  assert.deepEqual(await (await replacement.get("/v1/offline-devices", scope)).json(), []);
  await assert.rejects(unlockKey(vault, saved, changed));
  const reopened = await unlockKey(vault, saved, next);
  const revisions = await (await replacement.get(itemPath)).json() as Revision[];
  assert.deepEqual(revisions.map(row => row.envelope), [envelope]);
  assert.ok(await openPassword(reopened, vault, item, revisions[0]!) === itemPassword);
  return [first.code, second.code];
}

async function verifyManagedRecovery(subject: string, owner: VaultClient, approver: VaultClient, refused: VaultClient[]) {
  const vault = randomUUID();
  const item = randomUUID();
  const vaultPath = "/v1/vault";
  const itemPath = vaultPath + "/" + vault + "/items/" + item;
  const route = "/v1/recovery-requests";
  const completion = "/v1/vault/recover";
  const original = randomBytes(24).toString("base64url");
  const next = randomBytes(24).toString("base64url");
  const { key, ...wrap } = await createKey(vault, original);
  const rotation = await enrollVaultRotation(key, vault);
  assert.equal((await owner.write(vaultPath, "PUT", { id: vault, ...wrap, rotation })).status, 201);
  const { key: created } = await (await owner.get(vaultPath)).json() as { key: VaultKey };
  const { code, request: kit } = await prepareRecoveryKit(vault, created, original);
  const itemPassword = randomBytes(24).toString("base64url");
  const envelope = await sealLogin(key, vault, item, 1, { title: "Managed recovery", username: "", website: "", password: itemPassword });
  assert.equal((await owner.write(itemPath, "PUT", { expectedVersion: 0, envelope })).status, 201);
  const activated = await owner.write(vaultPath + "/recovery-kit", "PUT", kit);
  assert.equal(activated.status, 200);
  const enabled = await activated.json() as { key: VaultKey; recoveryKitActive: boolean };
  assert.equal(enabled.recoveryKitActive, true);
  assert.equal(enabled.key.recovery, undefined);
  const knownPassphrase = randomBytes(24).toString("base64url");
  const normalRotation = await prepareVaultRotation(vault, enabled.key, original, knownPassphrase);
  const rotated = await owner.write(vaultPath + "/" + vault + "/key", "PUT", normalRotation);
  assert.equal(rotated.status, 200);
  const redacted = await rotated.json() as { key: VaultKey; recoveryKitActive: boolean };
  assert.equal(redacted.recoveryKitActive, true);
  assert.equal(redacted.key.recovery, undefined);
  assert.deepEqual(await (await owner.get(vaultPath)).json(), { id: vault, ...redacted });
  assert.equal((await owner.write(route, "POST", {}, "https://wrong.invalid")).status, 403);
  const submitted = await owner.write(route, "POST", {});
  assert.equal(submitted.status, 200);
  const request = await submitted.json() as { id: string; state: string };
  assert.equal(request.state, "pending");
  assert.deepEqual(await (await owner.write(route, "POST", {})).json(), request);
  const materials = route + "/material";
  const requested = { id: request.id };
  assert.equal((await owner.write(materials, "POST", requested)).status, 403);

  for (const actor of refused) {
    const queue = await (await actor.get(route)).json() as { pending: unknown[] };
    assert.deepEqual(queue.pending, []);
    assert.equal((await actor.write(route + "/approve", "POST", { id: request.id })).status, 403);
  }
  const visible = await (await approver.get(route)).json() as { pending: Array<{ id: string; subject: string }> };
  assert.equal(visible.pending.length, 1);
  assert.equal(visible.pending[0]?.subject, subject);
  assert.equal(visible.pending[0]?.id, request.id);
  assert.equal(JSON.stringify(visible).includes(code), false);
  assert.equal((await approver.get(itemPath)).status, 403);
  assert.equal((await approver.write(route + "/approve", "POST", { id: request.id }, "https://wrong.invalid")).status, 403);
  assert.equal((await approver.write(route + "/approve", "POST", { id: request.id })).status, 200);
  assert.equal((await approver.write(route + "/approve", "POST", { id: request.id })).status, 200);
  assert.equal((await approver.write(materials, "POST", requested)).status, 403);
  assert.equal((await owner.write(materials, "POST", requested, "https://wrong.invalid")).status, 403);
  const released = await owner.write(materials, "POST", requested);
  assert.equal(released.status, 200);
  assert.equal(released.headers.get("Cache-Control"), "no-store");
  const { key: enrolled } = await released.json() as { key: VaultKey };
  const withoutApproval = await prepareVaultRecovery(vault, enrolled, code, next);
  assert.equal((await owner.write(completion, "POST", withoutApproval)).status, 403);
  const withApproval = await prepareVaultRecovery(vault, enrolled, code, next, request.id);
  assert.equal((await approver.write(completion, "POST", withApproval)).status, 403);
  assert.equal((await owner.write(completion, "POST", { ...withoutApproval, approval: request.id })).status, 403);
  const recovered = await owner.write(completion, "POST", withApproval);
  assert.equal(recovered.status, 200);
  assert.equal((await owner.write(completion, "POST", withApproval)).status, 409);
  const ownerStatus = await (await owner.get(route)).json() as { own: unknown };
  assert.equal(ownerStatus.own, null);
  assert.equal((await owner.write(materials, "POST", requested)).status, 403);
  const { key: saved, recoveryKitActive } = await recovered.json() as { key: VaultKey; recoveryKitActive: boolean };
  assert.equal(recoveryKitActive, false);
  assert.equal(saved.recovery, undefined);
  const reopened = await unlockKey(vault, saved, next);
  const revisions = await (await owner.get(itemPath)).json() as Revision[];
  assert.ok(await openPassword(reopened, vault, item, revisions[0]!) === itemPassword);
  return request.id;
}

async function verifyTravelPolicy(traveler: VaultClient, admin: VaultClient, other: VaultClient, foreign: VaultClient) {
  const vault = randomUUID();
  const item = randomUUID();
  const vaultPath = "/v1/vault";
  const itemPath = vaultPath + "/" + vault + "/items/" + item;
  const scoped = { "x-openpass-vault": vault };
  const passphrase = randomBytes(24).toString("base64url");
  const itemPassword = randomBytes(24).toString("base64url");
  const { key, ...wrap } = await createKey(vault, passphrase);
  assert.equal((await traveler.write(vaultPath, "PUT", { id: vault, ...wrap })).status, 201);
  const envelope = await sealLogin(key, vault, item, 1, { title: "Travel fixture", username: "", website: "", password: itemPassword });
  assert.equal((await traveler.write(itemPath, "PUT", { expectedVersion: 0, envelope })).status, 201);
  const enrolled = await traveler.write("/v1/offline-devices", "POST", {}, undefined, scoped);
  assert.equal(enrolled.status, 201);
  const { proof } = await enrolled.json() as { proof: string };
  const personal = "/v1/travel/personal";
  const managed = "/v1/travel/managed";
  const target = { subject: "traveler", enabled: true };
  assert.equal((await traveler.get(managed)).status, 403);
  for (const actor of [traveler, other, foreign]) {
    assert.equal((await actor.write(managed, "PUT", target)).status, 403);
  }
  for (const actor of [other, foreign]) {
    const list = await (await actor.get(managed)).json() as Array<{ subject: string }>;
    assert.equal(list.some(row => row.subject === target.subject), false);
  }
  const list = await (await admin.get(managed)).json() as Array<{ subject: string; enabled: boolean }>;
  assert.deepEqual(list.find(row => row.subject === target.subject), { subject: "traveler", enabled: false });
  assert.equal((await admin.write(managed, "PUT", target, "https://wrong.invalid")).status, 403);

  const personalOn = await traveler.write(personal, "PUT", { enabled: true });
  assert.equal(personalOn.status, 200);
  const expected = { vaultId: vault, personal: true, managed: false, restricted: true, generation: 1, canManage: false };
  assert.deepEqual(await personalOn.json(), expected);
  assert.deepEqual(await (await traveler.write(personal, "PUT", { enabled: true })).json(), expected);
  assert.equal((await traveler.get("/v1/session")).status, 200);
  const migration = vaultPath + "/" + vault + "/migration/";
  for (const path of [vaultPath, itemPath, itemPath + "/attachment/1", migration + "export", migration + "marker",
    "/v1/recovery-requests", "/v1/offline-devices", "/v1/vault-directory"]) {
    const denied = await traveler.get(path, scoped);
    assert.equal(denied.status, 423);
    assert.equal(denied.headers.get("x-openpass-travel-vault"), vault);
    assert.equal(denied.headers.get("x-openpass-travel-generation"), "1");
    assert.equal((await denied.text()).includes(envelope.secret.data), false);
  }
  assert.equal((await traveler.write(itemPath, "PUT", { expectedVersion: 1, envelope })).status, 423);
  assert.equal((await traveler.write("/v1/vault/recover", "POST", {})).status, 423);
  assert.equal((await traveler.write("/v1/recovery-requests/material", "POST", {})).status, 423);
  assert.equal((await admin.get(itemPath)).status, 403);
  assert.equal((await admin.write(managed, "PUT", target)).status, 200);
  const personalOff = await traveler.write(personal, "PUT", { enabled: false });
  assert.deepEqual(await personalOff.json(), { ...expected, personal: false, managed: true, generation: 2 });
  assert.equal((await traveler.get(itemPath)).status, 423);

  assert.equal((await admin.write(managed, "PUT", { ...target, enabled: false })).status, 200);
  const status = await (await traveler.get("/v1/travel")).json();
  assert.deepEqual(status, { ...expected, personal: false, restricted: false, generation: 2 });
  // Restrictions withdraw the client copy and leave the original encrypted server revision intact.
  const stored = await (await traveler.get(vaultPath)).json() as { key: VaultKey };
  const reopened = await unlockKey(vault, stored.key, passphrase);
  const revisions = await (await traveler.get(itemPath)).json() as Revision[];
  assert.deepEqual(revisions.map(row => row.envelope), [envelope]);
  assert.ok(await openPassword(reopened, vault, item, revisions[0]!) === itemPassword);
  assert.equal((await traveler.get("/v1/offline-devices/current", { ...scoped, "x-openpass-device": proof })).status, 403);
}

test("vault unlock still accepts the prior AES-GCM wrapKey format", async () => {
  const vault = randomUUID();
  const item = randomUUID();
  const passphrase = randomBytes(24).toString("base64url");
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const legacyKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  const wrapKey = await deriveFixtureWrappingKey(passphrase, salt, "wrapKey");
  const wrapped = await crypto.subtle.wrapKey("raw", legacyKey, wrapKey, fixtureKeyParameters(vault, iv));
  const reopened = await unlockKey(vault, {
    salt: salt.toString("base64url"), wrapped: { iv: iv.toString("base64url"), data: Buffer.from(wrapped).toString("base64url") },
  }, passphrase);
  const secret = { password: randomBytes(24).toString("base64url") };
  const summary = { type: "login", title: "Legacy login", username: "", website: "" };
  const envelope = await sealItem(legacyKey, vault, item, 1, { summary, secret });
  assert.deepEqual(await openItemSummary(reopened, vault, item, { version: 1, envelope }), summary);
  assert.ok((await openItemSecret(reopened, vault, item, { version: 1, envelope }, "login"))
    .password === secret.password);
  assert.equal(reopened.extractable, false);
});
