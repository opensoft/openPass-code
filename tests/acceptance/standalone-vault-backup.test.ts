import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import type { webcrypto } from "node:crypto";
import { once } from "node:events";
import { copyFile, mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { unsealBackup } from "../../src/human-vault/backup-envelope.ts";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { createServer, type Server } from "node:https";
import { createVaultBackup, releaseVaultRestore, restoreVaultBackup } from "../../src/human-vault/vault-backup.ts";
import { partnerPolicy } from "../../src/human-vault/partner-integrations.ts";
import { directoryPolicy } from "../../src/human-vault/directory.ts";
import { RestoreHoldError } from "../../src/human-vault/restore-hold.ts";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { openHumanVault, trashRetentionMs } from "../../src/human-vault/store.ts";
import type { Envelope, ItemEnvelope, Revision, VaultKey, VaultRotation } from "../../src/human-vault/store.ts";
import type { RecoveryKit } from "../../src/human-vault/recovery.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

type BrowserKey = webcrypto.CryptoKey;
type Login = { title: string; username: string; website: string; password: string };
type SavedCollection = { name: string; query: string; tag: string; mode: string };
const cryptoModule = new URL("../../src/human-vault/web/crypto.mjs", import.meta.url);
const cryptoClient = await import(cryptoModule.href) as {
  createKey(id: string, passphrase: string): Promise<VaultKey & { key: BrowserKey }>;
  enrollVaultRotation(key: BrowserKey, vault: string): Promise<Omit<VaultRotation, "generation">>;
  unlockKey(id: string, wrap: VaultKey, passphrase: string): Promise<BrowserKey>;
  sealItem(key: BrowserKey, vault: string, item: string, version: number,
    record: { summary: Record<string, string>; secret: Record<string, string> }): Promise<ItemEnvelope>;
  openItemSecret(key: BrowserKey, vault: string, item: string, revision: Revision, type: string): Promise<Record<string, string>>;
  sealLogin(key: BrowserKey, vault: string, item: string, version: number, login: Login): Promise<ItemEnvelope>;
  openPassword(key: BrowserKey, vault: string, item: string, revision: Revision): Promise<string>;
  sealAttachment(key: BrowserKey, vault: string, item: string, version: number,
    file: { name: string; data: Uint8Array }): Promise<Envelope>;
  openAttachment(key: BrowserKey, vault: string, item: string, version: number,
    file: Envelope): Promise<{ name: string; data: Uint8Array }>;
  sealCollections(key: BrowserKey, vault: string, version: number, collections: SavedCollection[]): Promise<Envelope>;
  openCollections(key: BrowserKey, vault: string,
    stored: { version: number; sealed: Envelope }): Promise<SavedCollection[]>;
  sealIncidentRecord(key: BrowserKey, vault: string, id: string, version: number, record: object): Promise<Envelope>;
  openIncidentRecord(key: BrowserKey, vault: string, id: string, version: number, sealed: Envelope): Promise<object>;
  sealBreachMonitoring(key: BrowserKey, vault: string, version: number, policy: object): Promise<Envelope>;
  openBreachMonitoring(key: BrowserKey, vault: string, version: number, sealed: Envelope): Promise<object>;
  sealMigrationReceipt(key: BrowserKey, vault: string, item: string, fingerprint: string): Promise<Envelope>;
  openMigrationReceipt(key: BrowserKey, vault: string, receipt: { id: string; sealed: Envelope }): Promise<string>;
  prepareRecoveryKit(vault: string, stored: VaultKey, passphrase: string): Promise<{
    code: string; request: { expectedGeneration: number; kit: RecoveryKit; signature: string };
  }>;
  prepareVaultRotation(vault: string, stored: VaultKey, current: string, next: string): Promise<{
    expectedGeneration: number; salt: string; wrapped: Envelope; signature: string;
  }>;
  prepareVaultRecovery(vault: string, stored: VaultKey, code: string, passphrase: string): Promise<{
    expectedGeneration: number; salt: string; wrapped: Envelope; kitSignature: string; vaultSignature: string;
  }>;
  sealItemLink(id: string, record: Login): Promise<{ code: string; sealed: Envelope }>;
};

const exec = promisify(execFile);
const cli = fileURLToPath(new URL("../../src/human-vault/backup-cli.ts", import.meta.url));
const run = (...args: string[]) => exec(process.execPath, [cli, ...args], { timeout: 15_000 });
const sha256 = (value: Buffer) => createHash("sha256").update(value).digest("hex");

test("membership discovery preserves independent Personal stores for an identical sign-in", async t => {
  const actor = { issuer: "https://identity.example.test", tenant: "example", subject: "same-user" };
  const item = randomUUID();
  const secret = () => randomBytes(24).toString("base64url");
  let active = false;

  async function fixture(company: string) {
    const store = openHumanVault(":memory:", Date.now, undefined, undefined, undefined, undefined,
      () => active ? { id: "household", bootstrapOrganizer: true } : undefined,
      () => active ? { id: company, role: "member", memberOf: ["studio"] } : undefined);
    t.after(() => store.close());
    const id = randomUUID();
    const passphrase = secret();
    const password = secret();
    const { key, ...wrap } = await cryptoClient.createKey(id, passphrase);
    store.createVault(actor, id, wrap, randomUUID());
    for (const version of [1, 2]) {
      const encrypted = await cryptoClient.sealLogin(key, id, item, version, {
        title: "Test", website: "https://example.test", username: "test", password: version === 1 ? secret() : password,
      });
      store.put(actor, id, item, version - 1, encrypted, undefined, randomUUID());
    }
    const snapshot = () => sha256(Buffer.from(JSON.stringify([store.getVault(actor), store.history(actor, id, item)])));
    const baseline = snapshot();
    return { id, async verify(otherId: string) {
      const directory = store.shared.directory(actor, () => store.family.activeFamily(actor));
      assert.deepEqual(directory, { family: active ? "household" : null, shared: [],
        businesses: active ? [{ id: company, vaults: [] }, { id: "studio", vaults: [] }] : [] });
      assert.equal(snapshot(), baseline);
      const unlocked = await cryptoClient.unlockKey(id, store.getVault(actor)!.key, passphrase);
      const current = store.history(actor, id, item).find(record => record.version === 2)!;
      const value = await cryptoClient.openItemSecret(unlocked, id, item, current, "login");
      assert.ok(value.password === password);
      assert.throws(() => store.history(actor, otherId, item));
    } };
  }

  const first = await fixture("one");
  const second = await fixture("two");
  for (active of [false, true, false]) {
    await first.verify(second.id);
    await second.verify(first.id);
  }
});

test("operator backup recovers a live standalone vault without restoring prior access", async t => {
  const temp = resolve(tmpdir());
  const directory = await mkdtemp(join(temp, "openpass-backup-test-"));
  assert.equal(dirname(directory), temp);
  let source: ReturnType<typeof openHumanVault> | undefined;
  let closeIssuer: (() => Promise<void>) | undefined;
  let restoredServer: Server | undefined;
  t.after(async () => {
    source?.close();
    try {
      if (restoredServer) await closeHttpsServer(restoredServer);
      await closeIssuer?.();
    } finally {
      await rm(directory, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 });
    }
  });

  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const origin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, origin + "/auth/callback", identities);
  closeIssuer = issuer.close;
  const owner = { issuer: issuer.issuer, tenant: "backup-fixture-tenant", subject: identities.ids.operatorSubject };
  const peer = { ...owner, subject: "backup-fixture-peer" };
  const ownerScope = { kind: "household" as const, id: "backup-home", role: "member" as const };
  const sourcePath = join(directory, "source.sqlite");
  const family = { id: "backup-home" };
  const familyCandidate = { ...owner, subject: "backup-fixture-candidate" };
  const organization = { id: "backup-org" };
  source = openHumanVault(sourcePath, Date.now, actor => actor.subject === owner.subject ? ownerScope : undefined,
    undefined, undefined, undefined, actor => actor.subject === owner.subject ? { ...family, bootstrapOrganizer: true } : family,
    actor => ({ ...organization, role: actor.subject === owner.subject ? "administrator" : "member" }));
  source.organization.addGroup(owner, "backup-group", randomUUID());
  const partnerToken = randomBytes(32).toString("base64url");
  const partner = partnerPolicy([{ id: "fixture-partner", tenant: owner.tenant, organization: organization.id,
    operations: ["events"], token: partnerToken }],
  [{ ...owner, organization: { ...organization, role: "administrator" } }], owner.issuer, [])
    .authenticate("fixture-partner", ["Bearer " + partnerToken]);
  source.partners.decide(partner, owner.subject, partner.version, null, "approve", randomUUID());
  const token = randomBytes(32).toString("base64url");
  const provisioner = directoryPolicy([{ id: "fixture", tenant: owner.tenant, organization: organization.id,
    groups: ["backup-group"], token }], [{ ...peer, organization: { ...organization, role: "member" },
    directory: { connector: "fixture", externalId: "peer-id" } }], owner.issuer);
  const target = provisioner.authenticate("fixture", ["Bearer " + token])("peer-id");
  const directoryState = { externalId: "peer-id", revision: 4, active: true, groups: ["backup-group"] };
  source.directory.reconcile(target, directoryState, randomUUID());
  const pair = { work: peer, personal: { ...owner, tenant: "backup-personal" } };
  const sponsor = { pair, side: "work" as const };
  const eligible = () => source!.directory.epoch(target);
  source.familyBenefits.offer(sponsor, eligible, randomUUID());
  const benefit = source.familyBenefits.view(sponsor, eligible);
  assert.ok("id" in benefit && benefit.id);
  source.familyBenefits.change({ pair, side: "personal" }, eligible, benefit.id, "accept", randomUUID());
  const pairingCode = source.familyBenefits.issuePair(pair.work, randomUUID());
  source.familyBenefits.redeemPair(pair.personal, pairingCode.code, () => true, () => true, randomUUID());
  const membership = source.family.invite(owner, peer.subject, randomUUID());
  source.family.change(peer, membership.id, "accept", randomUUID());
  source.family.change(owner, membership.id, "promote", randomUUID());
  source.family.invite(owner, familyCandidate.subject, randomUUID());

  const passphrase = randomBytes(24).toString("base64url");
  const latestPassphrase = randomBytes(24).toString("base64url");
  const vault = randomUUID();
  const item = randomUUID();
  const sharedId = randomUUID();
  const sharedItem = randomUUID();
  const sharedCode = randomBytes(32).toString("base64url");
  const linkId = randomUUID();
  const contents = { title: "Recovery fixture title", username: "backup-fixture@example.test",
    website: "https://backup-fixture.example.test", password: randomBytes(24).toString("base64url") };
  const file = { name: "recovery-fixture.txt", data: Uint8Array.from(randomBytes(27)) };
  const collections = [{ name: "Backup fixture collection", query: "fixture", tag: "", mode: "items" }];
  const { key, ...wrap } = await cryptoClient.createKey(vault, passphrase);
  const signer = await cryptoClient.enrollVaultRotation(key, vault);
  source.createVault(owner, vault, { ...wrap, rotation: { ...signer, generation: 1 } }, randomUUID());
  const revision = await cryptoClient.sealLogin(key, vault, item, 1, contents);
  const attachment = await cryptoClient.sealAttachment(key, vault, item, 1, file);
  source.put(owner, vault, item, 0, revision, attachment, randomUUID());
  source.walletPasskeys.set(owner, vault, item, 1, null, { sealed: revision.summary, binding: "fixture-binding" });
  source.writeCollections(owner, vault, 0, await cryptoClient.sealCollections(key, vault, 1, collections), randomUUID());
  const oldDevice = source.enrollOfflineDevice(owner, vault, randomUUID());
  const { code: recoveryCode, request } = await cryptoClient.prepareRecoveryKit(vault, source.getVault(owner)!.key, passphrase);
  source.updateRecoveryKit(owner, vault, request.expectedGeneration, request.kit, request.signature, randomUUID());
  source.submitRecoveryRequest(owner, randomUUID());
  const { key: sharedKey, ...sharedWrap } = await cryptoClient.createKey(sharedId, sharedCode);
  source.shared.create(owner, sharedId, sharedWrap, {
    requestId: randomUUID(), action: "create_shared_vault", vault: sharedId, item: null, target: null, role: null,
  });
  source.shared.setMember(owner, sharedId, peer.subject, "viewer", {
    requestId: randomUUID(), action: "set_shared_member", vault: sharedId, item: null, target: peer.subject, role: "viewer",
  });
  source.organization.setPolicy(owner, sharedId, "backup-group", "viewer", randomUUID());
  const sharedLogin = await cryptoClient.sealLogin(sharedKey, sharedId, sharedItem, 1, contents);
  source.shared.write(owner, sharedId, sharedItem, 0, sharedLogin, {
    requestId: randomUUID(), action: "write_shared_item", vault: sharedId, item: sharedItem, target: null, role: null,
  });
  const { code: linkKey, sealed } = await cryptoClient.sealItemLink(linkId, contents);
  source.links.create(owner, { id: linkId, item, version: 1, recipient: peer.subject, duration: 3600, sealed }, randomUUID());
  assert.ok((await stat(sourcePath + "-wal")).size > 0);

  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072 });
  const publicPath = join(directory, "public.pem");
  const privatePath = join(directory, "private.pem");
  const wrongPath = join(directory, "wrong.pem");
  await writeFile(publicPath, publicKey.export({ format: "pem", type: "spki" }), { mode: 0o600 });
  await writeFile(privatePath, privateKey.export({ format: "pem", type: "pkcs8" }), { mode: 0o600 });
  await writeFile(wrongPath, generateKeyPairSync("rsa", { modulusLength: 3072 })
    .privateKey.export({ format: "pem", type: "pkcs8" }), { mode: 0o600 });

  const scope = { issuer: owner.issuer, tenant: owner.tenant, organization: organization.id };
  const reportBefore = source.reporting.events(scope, null, 100);
  assert.equal(reportBefore.events.length, 4);
  const marker = randomUUID();
  const live = new DatabaseSync(sourcePath);
  try {
    live.prepare("INSERT INTO vault_trusted_devices VALUES (?, ?, ?, ?, NULL, ?)")
      .run(randomUUID(), vault, "test", Date.now(), marker);
  } finally { live.close(); }
  const archive = join(directory, "snapshot.opb");
  const restoredPath = join(directory, "restored.sqlite");
  await assert.rejects(run("create", sourcePath, archive, privatePath));
  const { stdout } = await run("create", sourcePath, archive, publicPath);
  const { sha256: digest } = JSON.parse(stdout) as { sha256: string };
  const snapshot = join(directory, "inspect.sqlite");
  await unsealBackup(archive, snapshot, privateKey, digest);
  assert.equal((await readFile(snapshot)).includes(marker), false);
  const online = new DatabaseSync(sourcePath, { readOnly: true });
  try {
    assert.equal(online.prepare("SELECT record FROM vault_trusted_devices WHERE vault = ?").get(vault)?.record, marker);
  } finally { online.close(); }
  const backupBytes = await readFile(archive);
  assert.equal(digest, sha256(backupBytes));
  const markers = [contents.password, contents.title, contents.username, owner.tenant, owner.subject,
    collections[0]!.name, file.name, passphrase, recoveryCode, linkKey, sharedCode, oldDevice.proof];
  for (const value of markers) assert.equal(backupBytes.includes(value), false);
  await assert.rejects(run("create", sourcePath, archive, publicPath));
  assert.deepEqual(await readFile(archive), backupBytes);

  // Post-snapshot changes must not return with the recovered item data.
  source.removeOfflineDevice(owner, vault, oldDevice.id, randomUUID());
  source.shared.setMember(owner, sharedId, peer.subject, null, {
    requestId: randomUUID(), action: "remove_shared_member", vault: sharedId, item: null, target: peer.subject, role: null,
  });
  const lostCursor = source.reporting.events(scope, null, 100).nextCursor;
  assert.ok(lostCursor && lostCursor !== reportBefore.nextCursor);
  source.links.revoke(owner, item, linkId, randomUUID());
  const latest = await cryptoClient.prepareVaultRotation(vault, source.getVault(owner)!.key, passphrase, latestPassphrase);
  source.rotateVaultKey(owner, vault, latest.expectedGeneration, latest, latest.signature, randomUUID());
  const changed = await cryptoClient.sealLogin(key, vault, item, 2, { ...contents, password: "newer-fixture-version" });
  source.put(owner, vault, item, 1, changed, undefined, randomUUID());

  const newerArchive = join(directory, "newer.opb");
  await run("create", sourcePath, newerArchive, publicPath);
  await assert.rejects(run("restore", newerArchive, restoredPath, privatePath, digest));

  const corrupt = Buffer.from(backupBytes);
  corrupt[corrupt.length - 25] = corrupt[corrupt.length - 25]! ^ 0x80;
  const corruptPath = join(directory, "corrupt.opb");
  await writeFile(corruptPath, corrupt);
  await assert.rejects(run("restore", archive, restoredPath, publicPath, digest));
  await assert.rejects(run("restore", archive, restoredPath, wrongPath, digest));
  await assert.rejects(run("restore", archive, restoredPath, privatePath, "0".repeat(64)));
  await assert.rejects(run("restore", corruptPath, restoredPath, privatePath, sha256(corrupt)));
  await assert.rejects(stat(restoredPath), { code: "ENOENT" });
  const orphan = restoredPath + "-wal";
  await writeFile(orphan, "unrelated sidecar");
  await assert.rejects(run("restore", archive, restoredPath, privatePath, digest));
  assert.equal(await readFile(orphan, "utf8"), "unrelated sidecar");
  await rm(orphan);
  assert.ok((await readdir(directory)).every(name => !name.startsWith(".openpass-backup-")));

  const restored = JSON.parse((await run("restore", archive, restoredPath, privatePath, digest)).stdout) as {
    hold: string; retired: Record<string, number>;
  };
  assert.equal(restored.hold, "pending");
  assert.deepEqual(restored.retired, {
    offlineEnrollments: 1, sharedMemberships: 1, familyEntries: 2, familyBenefits: 1, familyPairs: 1,
    partnerApprovals: 1, walletPasskeyLinks: 1, directoryUsers: 1, organizationMemberships: 1,
    recoveryRequests: 1, emergencyKits: 1, rotationGenerations: 1,
    links: 1, travelHolds: 1,
  });
  await assert.rejects(run("restore", archive, restoredPath, privatePath, digest));
  assert.throws(() => openHumanVault(restoredPath), RestoreHoldError);
  await assert.rejects(run("release", restoredPath, "1".repeat(64)));
  assert.throws(() => openHumanVault(restoredPath), RestoreHoldError);
  assert.equal(JSON.parse((await run("release", restoredPath, digest)).stdout).hold, "released");
  const reconciled = new DatabaseSync(restoredPath, { readOnly: true });
  try {
    assert.equal(reconciled.prepare("SELECT COUNT(*) AS total FROM vault_wallet_passkeys").get()?.total, 0);
    assert.equal(reconciled.prepare("SELECT COUNT(*) AS total FROM vault_partner_approvals").get()?.total, 0);
    assert.equal(reconciled.prepare("SELECT action FROM vault_partner_audit").get()?.action, "approve");
    assert.equal(reconciled.prepare("SELECT COUNT(*) AS total FROM vault_family_members").get()?.total, 0);
    assert.equal(reconciled.prepare("SELECT COUNT(*) AS total FROM vault_family_audit").get()?.total, 4);
    assert.equal(reconciled.prepare("SELECT COUNT(*) AS total FROM vault_family_benefits").get()?.total, 0);
    assert.equal(reconciled.prepare("SELECT COUNT(*) AS total FROM vault_family_benefit_audit").get()?.total, 2);
    assert.equal(reconciled.prepare("SELECT COUNT(*) AS total FROM vault_organization_members").get()?.total, 0);
    assert.equal(reconciled.prepare("SELECT access_limit FROM vault_organization_policies WHERE vault = ?").get(sharedId)?.access_limit, "viewer");
    assert.equal(reconciled.prepare("SELECT COUNT(*) AS total FROM vault_organization_audit").get()?.total, 2);
    const state = reconciled.prepare("SELECT revision, active, epoch, groups FROM vault_directory_users").get();
    assert.deepEqual(Object.values(state!), [4, 1, null, '["backup-group"]']);
    assert.equal(reconciled.prepare("SELECT COUNT(*) AS total FROM vault_directory_audit").get()?.total, 1);
  } finally {
    reconciled.close();
  }
  const restoredDirectory = openHumanVault(restoredPath);
  try {
    assert.equal(restoredDirectory.directory.epoch(target), null);
    assert.deepEqual(restoredDirectory.reporting.events(scope, null, 100), reportBefore);
    assert.throws(() => restoredDirectory.reporting.events(scope, lostCursor, 100), { status: 409 });
    assert.throws(() => restoredDirectory.directory.reconcile(target, directoryState, randomUUID()), { status: 409 });
    assert.throws(() => restoredDirectory.directory.reconcile(target,
      { ...directoryState, groups: [], active: false }, randomUUID()), { status: 409 });
  } finally {
    restoredDirectory.close();
  }
  const rawRestored = await readFile(restoredPath);
  for (const value of [contents.password, contents.title, contents.username, collections[0]!.name,
    file.name, passphrase, recoveryCode, linkKey, sharedCode, oldDevice.proof]) assert.equal(rawRestored.includes(value), false);

  const accounts = [{ subject: owner.subject, tenant: owner.tenant, recoveryScope: ownerScope,
    organization: { ...organization, role: "administrator" as const } },
    { subject: peer.subject, tenant: peer.tenant, organization: { ...organization, role: "member" as const } }];
  restoredServer = createVaultServer({
    dbPath: restoredPath, tls, origin, oidc: issuer, jwks: identities.operatorJwks, accounts,
    oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
  });
  restoredServer.listen(port, "127.0.0.1");
  await once(restoredServer, "listening");
  const transport = trustedLoopbackFetch(tls.cert, [origin, issuer.issuer]);
  const send = (path: string, options: RequestInit = {}) =>
    transport(new URL(path, origin), { redirect: "manual", signal: AbortSignal.timeout(5000), ...options });

  async function signIn(sub: string) {
    issuer.setClaims({ sub });
    const start = await send("/auth/login");
    const transaction = start.headers.getSetCookie()[0]!.split(";", 1)[0]!;
    const provider = await send(start.headers.get("Location")!);
    const finish = await send(provider.headers.get("Location")!, { headers: { Cookie: transaction } });
    assert.equal(finish.status, 303);
    const cookie = finish.headers.getSetCookie().find(value => value.startsWith("__Host-openpass-vault="))!.split(";", 1)[0]!;
    const get = (path: string, extra: Record<string, string> = {}) => send(path, { headers: { Cookie: cookie, ...extra } });
    const { csrf } = await (await get("/v1/session")).json() as { csrf: string };
    const write = (path: string, method: string, payload: object, extra: Record<string, string> = {}) =>
      send(path, { method, headers: { Cookie: cookie, "X-CSRF-Token": csrf, Origin: origin,
        "Content-Type": "application/json", ...extra }, body: JSON.stringify(payload) });
    return { get, write };
  }

  const client = await signIn(owner.subject);
  assert.equal((await client.get("/v1/vault")).status, 423);
  assert.equal((await client.write("/v1/travel/personal", "PUT", { enabled: false })).status, 200);
  const { id, key: restoredKey } = await (await client.get("/v1/vault")).json() as { id: string; key: VaultKey };
  assert.equal(id, vault);
  assert.equal(restoredKey.recovery, undefined);
  assert.notEqual(restoredKey.rotation?.generation, latest.expectedGeneration);
  assert.equal((await client.write("/v1/vault/" + id + "/key", "PUT", latest)).status, 409);
  await assert.rejects(cryptoClient.unlockKey(vault, restoredKey, latestPassphrase));
  const unlocked = await cryptoClient.unlockKey(id, restoredKey, passphrase);
  const itemPath = "/v1/vault/" + id + "/items/" + item;
  const history = await (await client.get(itemPath)).json() as Revision[];
  assert.equal(history.length, 1);
  assert.equal(await cryptoClient.openPassword(unlocked, id, item, history[0]!), contents.password);
  const storedAttachment = await (await client.get(itemPath + "/attachment/1")).json() as Envelope;
  assert.deepEqual(await cryptoClient.openAttachment(unlocked, id, item, 1, storedAttachment), file);
  const storedCollections = await (await client.get("/v1/vault/" + id + "/collections")).json() as { version: number; sealed: Envelope };
  assert.deepEqual(await cryptoClient.openCollections(unlocked, id, storedCollections), collections);
  const scoped = { "X-OpenPass-Vault": id };
  assert.equal((await client.get("/v1/offline-devices/current", { ...scoped, "X-OpenPass-Device": oldDevice.proof })).status, 403);
  const fresh = await client.write("/v1/offline-devices", "POST", {}, scoped);
  assert.equal(fresh.status, 201);
  const { id: newDevice } = await fresh.json() as { id: string };
  assert.notEqual(newDevice, oldDevice.id);

  const sharedPath = "/v1/shared-vaults/" + sharedId;
  const sharedState = async () => {
    const response = await client.get(sharedPath);
    assert.equal(response.status, 200);
    return await response.json() as { key: VaultKey; role: string; keyGeneration: number;
      rotationRequired: boolean; rotationEpoch: number };
  };
  const readSharedItem = async () => {
    const response = await client.get(sharedPath + "/items");
    assert.equal(response.status, 200);
    const rows = await response.json() as (Revision & { id: string })[];
    assert.equal(rows.length, 1);
    assert.equal(rows[0]!.id, sharedItem);
    return rows[0]!;
  };
  const shared = await sharedState();
  assert.equal(shared.role, "owner");
  assert.ok(shared.keyGeneration > 1);
  assert.equal(shared.rotationRequired, true);
  const reopenedShare = await cryptoClient.unlockKey(sharedId, shared.key, sharedCode);
  const original = await readSharedItem();
  assert.equal(original.version, 1);
  assert.ok(await cryptoClient.openPassword(reopenedShare, sharedId, sharedItem, original) === contents.password);

  const formerMember = await signIn(peer.subject);
  assert.equal((await formerMember.get(sharedPath)).status, 403);

  await t.test("a restored share refuses writes until the owner replaces its data key", async () => {
    const itemUrl = sharedPath + "/items/" + sharedItem;
    const changedLogin = { ...contents, password: randomBytes(24).toString("base64url") };
    const staleWrite = {
      expectedVersion: 1, keyGeneration: shared.keyGeneration,
      envelope: await cryptoClient.sealLogin(reopenedShare, sharedId, sharedItem, 2, changedLogin),
    };
    assert.equal((await client.write(itemUrl, "PUT", staleWrite)).status, 409);
    assert.deepEqual(await readSharedItem(), original);

    const replacementCode = randomBytes(32).toString("base64url");
    const { key: freshKey, salt, wrapped } = await cryptoClient.createKey(sharedId, replacementCode);
    const rotation = {
      expectedKeyGeneration: shared.keyGeneration, expectedRotationEpoch: shared.rotationEpoch, salt, wrapped,
      items: [{ id: sharedItem, version: 1, envelope: await cryptoClient.sealLogin(freshKey, sharedId, sharedItem, 1, contents) }],
    };
    const rotatePath = sharedPath + "/rotation";
    assert.equal((await formerMember.write(rotatePath, "PUT", rotation)).status, 403);
    assert.equal((await client.write(rotatePath, "PUT", { ...rotation, items: [] })).status, 409);
    assert.deepEqual(await sharedState(), shared);
    assert.deepEqual(await readSharedItem(), original);
    assert.equal((await client.write(rotatePath, "PUT", rotation)).status, 200);
    const current = await sharedState();
    assert.equal(current.rotationRequired, false);
    assert.equal(current.keyGeneration, shared.keyGeneration + 1);
    assert.equal((await formerMember.get(sharedPath)).status, 403);
    assert.equal((await formerMember.get(sharedPath + "/items")).status, 403);
    await assert.rejects(cryptoClient.unlockKey(sharedId, current.key, sharedCode));
    const currentKey = await cryptoClient.unlockKey(sharedId, current.key, replacementCode);
    const verifyRevision = async (version: number, password: string) => {
      const row = await readSharedItem();
      assert.equal(row.version, version);
      assert.ok(await cryptoClient.openPassword(currentKey, sharedId, sharedItem, row) === password);
      await assert.rejects(cryptoClient.openPassword(reopenedShare, sharedId, sharedItem, row));
    };
    assert.equal((await client.write(itemUrl, "PUT", staleWrite)).status, 409);
    await verifyRevision(1, contents.password);
    const update = {
      expectedVersion: 1, keyGeneration: current.keyGeneration,
      envelope: await cryptoClient.sealLogin(currentKey, sharedId, sharedItem, 2, changedLogin),
    };
    assert.equal((await client.write(itemUrl, "PUT", update)).status, 201);
    await verifyRevision(2, changedLogin.password);
  });
  assert.equal((await formerMember.get("/v1/item-links/" + linkId)).status, 403);
  assert.equal((await formerMember.get(itemPath)).status, 403);
  assert.equal(source.latest(owner, vault)[0]?.version, 2);

  const receiptDb = new DatabaseSync(restoredPath, { readOnly: true });
  try {
    const receipt = receiptDb.prepare("SELECT sha256, released_at FROM vault_restore_receipt").get();
    assert.equal(receipt?.sha256, digest);
    assert.equal(typeof receipt?.released_at, "number");
    assert.equal(receiptDb.prepare("SELECT COUNT(*) AS total FROM vault_recovery_requests").get()?.total, 0);
  } finally {
    receiptDb.close();
  }
});

test("incident restore replaces the data key and can be backed up and restored again", async t => {
  const directory = await mkdtemp(join(resolve(tmpdir()), "openpass-incident-backup-"));
  t.after(() => rm(directory, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 }));
  const sourcePath = join(directory, "original.sqlite");
  const archive = join(directory, "source.opb");
  const heldPath = join(directory, "held.sqlite");
  const replacementArchive = join(directory, "replacement.opb");
  const finalPath = join(directory, "verified.sqlite");
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072 });
  const owner = { issuer: "https://issuer.example.test", tenant: "qa", subject: "owner" };
  const peer = { ...owner, subject: "peer" };
  const vault = randomUUID();
  const login = randomUUID();
  const note = randomUUID();
  const recoveryCodes = randomUUID();
  const apiCredential = randomUUID();
  const migration = randomUUID();
  const incidentId = randomUUID();
  const peerVault = randomUUID();
  const previousPassphrase = randomBytes(24).toString("base64url");
  const replacementPassphrase = randomBytes(24).toString("base64url").padEnd(256, "x");
  const { key: retiredKey, ...wrap } = await cryptoClient.createKey(vault, previousPassphrase);
  const signer = await cryptoClient.enrollVaultRotation(retiredKey, vault);
  const { key: _peerKey, ...peerWrap } = await cryptoClient.createKey(peerVault, previousPassphrase);
  const contents = { title: "Incident login", username: "fixture", website: "https://service.example.test",
    password: randomBytes(24).toString("base64url") };
  const { reconcileValidatedIncident } = await import(
    new URL("../../src/human-vault/web/incident-response.mjs", import.meta.url).href);
  const incidentRecord = reconcileValidatedIncident(null, vault, {
    source: "synthetic", notice: "restore-case", revision: 1, reportedOn: "2026-12-01",
    host: "service.example.test", state: "active", types: ["credentials"],
  }, [{ itemId: migration, itemVersion: 1, origin: contents.website, relationship: "affected" }]).record;
  const correctedIncident = reconcileValidatedIncident(incidentRecord, vault, {
    source: "synthetic", notice: "restore-case", revision: 2, reportedOn: "2026-12-01",
    host: "service.example.test", state: "active", types: ["credentials", "identity"],
  }, [{ itemId: migration, itemVersion: 1, origin: contents.website, relationship: "affected" }]).record;
  const secondPassword = randomBytes(24).toString("base64url");
  const noteContents = { note: "Retained encrypted note" };
  const retiredCodes = [randomUUID(), randomUUID()];
  const [verificationCode, retainedCode] = [randomUUID(), randomUUID()];
  const recoveryCodesSummary = { title: "Synthetic service recovery codes", type: "recovery-codes" };
  const originalCodes = { codes: retiredCodes.join("\n") };
  const operatorToken = randomUUID();
  const retiredApiToken = randomUUID();
  const replacementApiToken = randomUUID();
  const apiSummary = { title: "Synthetic metadata API token", type: "secure-note" };
  const loginHeader = (password: string) => "Basic " + Buffer.from(contents.username + ":" + password).toString("base64");
  let acceptedPassword = secondPassword;
  let acceptedApiToken = retiredApiToken;
  let acceptedCodes = new Set<string>(retiredCodes);
  const tls = await createOidcTls();
  const relyingService = createServer(tls, (request, response) => {
    const credential = request.headers.authorization?.match(/^Bearer (\S+)$/)?.[1];
    if (request.method === "POST" && request.url === "/session") {
      const authorized = request.headers.authorization === loginHeader(acceptedPassword);
      return response.writeHead(authorized ? 204 : 401).end();
    }
    if (request.method === "POST" && request.url === "/rotate-password" && credential === operatorToken) {
      acceptedPassword = randomBytes(24).toString("base64url");
      return response.writeHead(200, { "content-type": "text/plain", "cache-control": "no-store" }).end(acceptedPassword);
    }
    if (request.method === "GET" && request.url === "/metadata" && credential === acceptedApiToken) {
      return response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ name: "fixture" }));
    }
    if (request.method === "POST" && request.url === "/rotate-api" && credential === operatorToken) {
      acceptedApiToken = replacementApiToken;
      return response.writeHead(204).end();
    }
    if (request.method === "POST" && request.url === "/rotate" && credential === operatorToken) {
      acceptedCodes = new Set([verificationCode, retainedCode]);
      return response.writeHead(204).end();
    }
    if (request.method === "POST" && request.url === "/recover" && credential && acceptedCodes.delete(credential)) {
      return response.writeHead(204).end();
    }
    response.writeHead(401).end();
  });
  t.after(() => closeHttpsServer(relyingService));
  relyingService.listen(0, "127.0.0.1");
  await once(relyingService, "listening");
  const address = relyingService.address();
  if (!address || typeof address === "string") throw new Error("Missing loopback service address");
  const relyingOrigin = "https://127.0.0.1:" + address.port;
  const relyingFetch = trustedLoopbackFetch(tls.cert, [relyingOrigin]);
  const relyingRequest = (path: string, credential: string) => relyingFetch(relyingOrigin + path, {
    method: "POST", headers: { authorization: "Bearer " + credential },
  });
  const metadataRequest = (token: string) => relyingFetch(relyingOrigin + "/metadata", {
    headers: { authorization: "Bearer " + token },
  });
  const signIn = async (password: string) => (await relyingFetch(relyingOrigin + "/session", {
    method: "POST", headers: { authorization: loginHeader(password) },
  })).status;
  assert.equal(await signIn(secondPassword), 204);
  assert.equal(await signIn(contents.password), 401);
  const originalMetadata = await metadataRequest(retiredApiToken);
  assert.equal(originalMetadata.status, 200);
  assert.deepEqual(await originalMetadata.json(), { name: "fixture" });
  assert.equal((await relyingRequest("/recover", retiredCodes[0]!)).status, 204);
  const file = { name: "incident-fixture.txt", data: Uint8Array.from(randomBytes(27)) };
  const collections = [{ name: "Incident collection", query: "incident", tag: "", mode: "items" }];
  const monitoringPolicy = { enabled: true, auditSchedule: "daily", externalAlerts: false,
    lastAudit: null, lastCompleteAt: null };
  const fingerprint = randomBytes(32).toString("hex");

  const source = openHumanVault(sourcePath);
  let previousKitCode, oldProof;
  try {
    source.createVault(owner, vault, { ...wrap, rotation: { ...signer, generation: 1 } }, randomUUID());
    source.createVault(peer, peerVault, peerWrap, randomUUID());
    const first = await cryptoClient.sealLogin(retiredKey, vault, login, 1, contents);
    const second = await cryptoClient.sealLogin(retiredKey, vault, login, 2, { ...contents, password: secondPassword });
    source.put(owner, vault, login, 0, first, await cryptoClient.sealAttachment(retiredKey, vault, login, 1, file), randomUUID());
    source.put(owner, vault, login, 1, second, undefined, randomUUID());
    source.setArchive(owner, vault, login, 2, true, randomUUID());
    const noteRecord = await cryptoClient.sealItem(retiredKey, vault, note, 1, {
      summary: { title: "Incident note", type: "secure-note" }, secret: noteContents,
    });
    source.put(owner, vault, note, 0, noteRecord, undefined, randomUUID());
    source.put(owner, vault, note, 1, null, undefined, randomUUID());
    const recoveryRecord = await cryptoClient.sealItem(retiredKey, vault, recoveryCodes, 1, {
      summary: recoveryCodesSummary, secret: originalCodes,
    });
    source.put(owner, vault, recoveryCodes, 0, recoveryRecord, undefined, randomUUID());
    const apiRecord = await cryptoClient.sealItem(retiredKey, vault, apiCredential, 1, {
      summary: apiSummary, secret: { note: retiredApiToken },
    });
    source.put(owner, vault, apiCredential, 0, apiRecord, undefined, randomUUID());
    const { marker } = source.readMigration(owner, vault, randomUUID());
    source.importMigration(owner, vault, marker, [{
      id: migration, envelope: await cryptoClient.sealLogin(retiredKey, vault, migration, 1, contents),
      receipt: await cryptoClient.sealMigrationReceipt(retiredKey, vault, migration, fingerprint),
    }], randomUUID());
    source.writeCollections(owner, vault, 0, await cryptoClient.sealCollections(retiredKey, vault, 1, collections), randomUUID());
    source.writeIncidentHistory(owner, vault, incidentId, 0,
      await cryptoClient.sealIncidentRecord(retiredKey, vault, incidentId, 1, incidentRecord), randomUUID());
    source.writeIncidentHistory(owner, vault, incidentId, 1,
      await cryptoClient.sealIncidentRecord(retiredKey, vault, incidentId, 2, correctedIncident), randomUUID());
    source.writeBreachMonitoring(owner, vault, 0,
      await cryptoClient.sealBreachMonitoring(retiredKey, vault, 1, monitoringPolicy), randomUUID());
    oldProof = source.enrollOfflineDevice(owner, vault, randomUUID()).proof;
    const oldKit = await cryptoClient.prepareRecoveryKit(vault, source.getVault(owner)!.key, previousPassphrase);
    previousKitCode = oldKit.code;
    const { expectedGeneration, kit, signature } = oldKit.request;
    source.updateRecoveryKit(owner, vault, expectedGeneration, kit, signature, randomUUID());
  } finally {
    source.close();
  }

  const { sha256: digest } = await createVaultBackup(sourcePath, archive, publicKey);
  const incident = { vault, previousPassphrase, replacementPassphrase };
  await assert.rejects(run("incident-restore", archive, heldPath, join(directory, "unused.pem"), digest, vault),
    /requires an attended terminal/);
  await assert.rejects(restoreVaultBackup(archive, heldPath, privateKey, digest, {
    ...incident, previousPassphrase: "Incorrect fixture passphrase",
  }), /previous passphrase could not unlock/);
  await assert.rejects(stat(heldPath), { code: "ENOENT" });
  // Both browser unlock forms cap the passphrase at 256 UTF-16 code units.
  for (const invalid of [replacementPassphrase + "x", "x".repeat(15), previousPassphrase]) {
    await assert.rejects(restoreVaultBackup(archive, heldPath, privateKey, digest, {
      ...incident, replacementPassphrase: invalid,
    }), /different vault passphrase of 16 to 256 characters/);
    await assert.rejects(stat(heldPath), { code: "ENOENT" });
  }
  assert.equal(sha256(await readFile(archive)), digest);
  const receipt = await restoreVaultBackup(archive, heldPath, privateKey, digest, incident);
  assert.equal(receipt.hold, "pending");
  assert.deepEqual(receipt.rekey, {
    vault, revisions: 6, attachments: 1, collections: 1, migrationReceipts: 1, incidents: 1,
    incidentRevisions: 1,
  });
  assert.equal(receipt.retired.emergencyKits, 1);
  assert.equal(receipt.retired.offlineEnrollments, 1);
  assert.throws(() => openHumanVault(heldPath), RestoreHoldError);
  assert.equal(sha256(await readFile(archive)), digest);

  const damagedPath = join(directory, "damaged.sqlite");
  const damagedArchive = join(directory, "damaged.opb");
  const refusedPath = join(directory, "refused.sqlite");
  await restoreVaultBackup(archive, damagedPath, privateKey, digest);
  const damaged = new DatabaseSync(damagedPath);
  try {
    damaged.prepare("UPDATE collections SET sealed = json_set(sealed, '$.iv', ?) WHERE vault = ?")
      .run(randomBytes(12).toString("base64url"), vault);
  } finally {
    damaged.close();
  }
  const { sha256: damagedDigest } = await createVaultBackup(damagedPath, damagedArchive, publicKey);
  await assert.rejects(restoreVaultBackup(damagedArchive, refusedPath, privateKey, damagedDigest, incident));
  await assert.rejects(stat(refusedPath), { code: "ENOENT" });

  const { sha256: replacementDigest } = await createVaultBackup(heldPath, replacementArchive, publicKey);
  assert.notEqual(replacementDigest, digest);
  await restoreVaultBackup(replacementArchive, finalPath, privateKey, replacementDigest);
  await releaseVaultRestore(finalPath, replacementDigest);
  const restored = openHumanVault(finalPath);
  try {
    restored.setPersonalTravel(owner, false, randomUUID());
    const newWrap = restored.getVault(owner)!.key;
    const replacementKey = await cryptoClient.unlockKey(vault, newWrap, replacementPassphrase);
    await assert.rejects(cryptoClient.unlockKey(vault, newWrap, previousPassphrase));
    assert.notEqual(newWrap.rotation?.x, signer.x);
    assert.equal(newWrap.recovery, undefined);
    assert.throws(() => restored.checkOfflineDevice(owner, vault, oldProof));
    assert.equal(restored.latest(owner, vault).find(row => row.id === login)?.archived, true);
    const [current, prior] = restored.history(owner, vault, login);
    assert.equal(current?.version, 2);
    assert.equal(prior?.version, 1);
    assert.ok(await cryptoClient.openPassword(replacementKey, vault, login, current!) === secondPassword);
    assert.ok(await cryptoClient.openPassword(replacementKey, vault, login, prior!) === contents.password);
    await assert.rejects(cryptoClient.openPassword(retiredKey, vault, login, current!));
    const [removed, retained] = restored.history(owner, vault, note);
    assert.equal(removed?.envelope, null);
    assert.deepEqual(await cryptoClient.openItemSecret(replacementKey, vault, note, retained!, "secure-note"), noteContents);
    await assert.rejects(cryptoClient.openItemSecret(retiredKey, vault, note, retained!, "secure-note"));
    const attachment = restored.readAttachment(owner, vault, login, 1);
    assert.deepEqual(await cryptoClient.openAttachment(replacementKey, vault, login, 1, attachment), file);
    await assert.rejects(cryptoClient.openAttachment(retiredKey, vault, login, 1, attachment));
    const savedCollections = restored.readCollections(owner, vault, randomUUID()) as { version: number; sealed: Envelope };
    assert.deepEqual(await cryptoClient.openCollections(replacementKey, vault, savedCollections), collections);
    await assert.rejects(cryptoClient.openCollections(retiredKey, vault, savedCollections));
    const [savedIncident] = restored.readIncidentHistory(owner, vault, randomUUID());
    assert.ok(savedIncident);
    assert.deepEqual(await cryptoClient.openIncidentRecord(replacementKey, vault, incidentId,
      savedIncident.version, savedIncident.sealed), correctedIncident);
    await assert.rejects(cryptoClient.openIncidentRecord(retiredKey, vault, incidentId,
      savedIncident.version, savedIncident.sealed));
    const archivedIncidents = restored.readIncidentRevisions(owner, vault, incidentId, 0, 50, randomUUID());
    assert.equal(archivedIncidents.hasMore, false);
    assert.deepEqual(archivedIncidents.revisions.map(row => row.version), [1]);
    assert.deepEqual(await cryptoClient.openIncidentRecord(replacementKey, vault, incidentId,
      1, archivedIncidents.revisions[0]!.sealed), incidentRecord);
    await assert.rejects(cryptoClient.openIncidentRecord(retiredKey, vault, incidentId,
      1, archivedIncidents.revisions[0]!.sealed));
    assert.throws(() => restored.readIncidentRevisions(peer, vault, incidentId, 0, 50, randomUUID()));
    const savedMonitoring = restored.readBreachMonitoring(owner, vault, randomUUID());
    assert.ok(savedMonitoring);
    assert.deepEqual(await cryptoClient.openBreachMonitoring(replacementKey, vault,
      savedMonitoring.version, savedMonitoring.sealed), monitoringPolicy);
    await assert.rejects(cryptoClient.openBreachMonitoring(retiredKey, vault,
      savedMonitoring.version, savedMonitoring.sealed));
    const [migrationReceipt] = restored.readMigration(owner, vault, randomUUID()).receipts;
    assert.ok(await cryptoClient.openMigrationReceipt(replacementKey, vault, migrationReceipt!) === fingerprint);
    await assert.rejects(cryptoClient.openMigrationReceipt(retiredKey, vault, migrationReceipt!));
    assert.deepEqual(restored.getVault(peer)?.key, peerWrap);

    const [codesRevision] = restored.history(owner, vault, recoveryCodes);
    const restoredCodes = await cryptoClient.openItemSecret(replacementKey, vault, recoveryCodes, codesRevision!, "recovery-codes");
    assert.ok(restoredCodes.codes === originalCodes.codes);
    await assert.rejects(cryptoClient.openItemSecret(retiredKey, vault, recoveryCodes, codesRevision!, "recovery-codes"));
    assert.equal((await relyingRequest("/rotate", retiredCodes[1]!)).status, 401);
    assert.equal((await relyingRequest("/rotate", operatorToken)).status, 204);
    assert.equal((await relyingRequest("/recover", retiredCodes[1]!)).status, 401);
    assert.equal((await relyingRequest("/recover", verificationCode)).status, 204);
    assert.equal((await relyingRequest("/recover", verificationCode)).status, 401);

    const updatedCodes = await cryptoClient.sealItem(replacementKey, vault, recoveryCodes, 2, {
      summary: recoveryCodesSummary, secret: { codes: retainedCode },
    });
    restored.put(owner, vault, recoveryCodes, 1, updatedCodes, undefined, randomUUID());

    const [apiRevision] = restored.history(owner, vault, apiCredential);
    const restoredApi = await cryptoClient.openItemSecret(replacementKey, vault, apiCredential, apiRevision!, "secure-note");
    assert.ok(restoredApi.note === retiredApiToken);
    await assert.rejects(cryptoClient.openItemSecret(retiredKey, vault, apiCredential, apiRevision!, "secure-note"));
    assert.equal((await relyingRequest("/rotate-api", restoredApi.note!)).status, 401);
    assert.equal((await relyingRequest("/rotate-api", operatorToken)).status, 204);
    assert.equal((await metadataRequest(restoredApi.note!)).status, 401);
    const updatedApi = await cryptoClient.sealItem(replacementKey, vault, apiCredential, 2, {
      summary: apiSummary, secret: { note: replacementApiToken },
    });
    restored.put(owner, vault, apiCredential, 1, updatedApi, undefined, randomUUID());

    const nextKit = await cryptoClient.prepareRecoveryKit(vault, newWrap, replacementPassphrase);
    const { expectedGeneration, kit, signature } = nextKit.request;
    restored.updateRecoveryKit(owner, vault, expectedGeneration, kit, signature, randomUUID());
    const enrolled = restored.getVault(owner)!.key;
    // The data-key change alone has no effect on credentials held by the service.
    const exposedPassword = await cryptoClient.openPassword(replacementKey, vault, login, current!);
    assert.equal(await signIn(exposedPassword), 204);
    assert.equal((await relyingRequest("/rotate-password", exposedPassword)).status, 401);
    const change = await relyingRequest("/rotate-password", operatorToken);
    assert.equal(change.status, 200);
    const newPassword = await change.text();
    assert.ok(newPassword.length > 0 && newPassword !== exposedPassword);
    assert.equal(await signIn(exposedPassword), 401, "Old service password still works");
    const nextLogin = await cryptoClient.sealLogin(replacementKey, vault, login, 3, { ...contents, password: newPassword });
    restored.setArchive(owner, vault, login, 2, false, randomUUID());
    assert.equal(restored.put(owner, vault, login, 2, nextLogin, undefined, randomUUID()), 3);
    restored.setArchive(owner, vault, login, 3, true, randomUUID());

    const recoveryPassphrase = randomBytes(24).toString("base64url");
    await assert.rejects(cryptoClient.prepareVaultRecovery(vault, enrolled, previousKitCode, recoveryPassphrase));
    const recovery = await cryptoClient.prepareVaultRecovery(vault, enrolled, nextKit.code, recoveryPassphrase);
    const recovered = restored.completeRecovery(owner, vault, recovery.expectedGeneration, recovery,
      recovery.kitSignature, recovery.vaultSignature, randomUUID());
    const recoveredKey = await cryptoClient.unlockKey(vault, recovered, recoveryPassphrase);
    assert.ok(await cryptoClient.openPassword(recoveredKey, vault, login, current!) === secondPassword);
    const [latestLogin, olderLogin, firstLogin] = restored.history(owner, vault, login);
    assert.deepEqual([latestLogin?.version, olderLogin?.version, firstLogin?.version], [3, 2, 1]);
    assert.equal(restored.latest(owner, vault).find(row => row.id === login)?.archived, true);
    const savedPassword = await cryptoClient.openPassword(recoveredKey, vault, login, latestLogin!);
    assert.ok(savedPassword === newPassword, "Recovery did not preserve the rotated password");
    await assert.rejects(cryptoClient.openPassword(retiredKey, vault, login, latestLogin!));
    assert.equal(await signIn(savedPassword), 204);
    for (const row of [olderLogin!, firstLogin!]) {
      assert.equal(await signIn(await cryptoClient.openPassword(recoveredKey, vault, login, row)), 401);
    }
    const savedAttachment = restored.readAttachment(owner, vault, login, 1);
    assert.deepEqual(await cryptoClient.openAttachment(recoveredKey, vault, login, 1, savedAttachment), file);
    const [savedCodes] = restored.history(owner, vault, recoveryCodes);
    assert.equal(savedCodes?.version, 2);
    const recoveredCodes = await cryptoClient.openItemSecret(recoveredKey, vault, recoveryCodes, savedCodes!, "recovery-codes");
    assert.ok(recoveredCodes.codes === retainedCode);
    await assert.rejects(cryptoClient.openItemSecret(retiredKey, vault, recoveryCodes, savedCodes!, "recovery-codes"));
    assert.equal((await relyingRequest("/recover", recoveredCodes.codes!)).status, 204);
    const [savedApi] = restored.history(owner, vault, apiCredential);
    assert.equal(savedApi?.version, 2);
    const recoveredApi = await cryptoClient.openItemSecret(recoveredKey, vault, apiCredential, savedApi!, "secure-note");
    assert.ok(recoveredApi.note === replacementApiToken);
    await assert.rejects(cryptoClient.openItemSecret(retiredKey, vault, apiCredential, savedApi!, "secure-note"));
    const metadata = await metadataRequest(recoveredApi.note!);
    assert.equal(metadata.status, 200);
    assert.deepEqual(await metadata.json(), { name: "fixture" });
  } finally {
    restored.close();
  }
});

test("restore needs an intact receipt before release and startup", async t => {
  const directory = await mkdtemp(join(tmpdir(), "openpass-restore-hold-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const source = join(directory, "live.sqlite");
  const archive = join(directory, "backup.opb");
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072 });
  openHumanVault(source).close();
  const { sha256: digest } = await createVaultBackup(source, archive, publicKey);
  const staged = join(directory, "held.sqlite");
  await restoreVaultBackup(archive, staged, privateKey, digest);
  assert.throws(() => openHumanVault(staged), RestoreHoldError);

  async function copyWith(name: string, sql: string) {
    const target = join(directory, name + ".sqlite");
    await copyFile(staged, target);
    const copy = new DatabaseSync(target);
    try {
      copy.exec(sql);
      assert.equal(copy.prepare("PRAGMA integrity_check").get()?.integrity_check, "ok");
    } finally {
      copy.close();
    }
    return target;
  }

  const cases = [
    ["missing row", "DELETE FROM vault_restore_receipt"],
    ["missing table", "DROP TABLE vault_restore_receipt"],
    ["invalid digest", "UPDATE vault_restore_receipt SET sha256='invalid', released_at=restored_at"],
    ["invalid staging time", "UPDATE vault_restore_receipt SET restored_at=0"],
    ["premature release", "UPDATE vault_restore_receipt SET released_at=restored_at-1"],
    ["duplicate receipts", `ALTER TABLE vault_restore_receipt RENAME TO original;
      CREATE TABLE vault_restore_receipt AS SELECT * FROM original UNION ALL SELECT * FROM original;
      DROP TABLE original;`],
  ] as const;
  for (const [name, sql] of cases) {
    await t.test(name, async () => {
      const target = await copyWith(name, sql);
      assert.throws(() => openHumanVault(target).close(), RestoreHoldError);
      await assert.rejects(releaseVaultRestore(target, digest), RestoreHoldError);
      assert.throws(() => openHumanVault(target).close(), RestoreHoldError);
    });
  }
  await t.test("a clock behind staging leaves the restore held", async () => {
    const future = await copyWith("future", "UPDATE vault_restore_receipt SET restored_at=restored_at+86400000");
    await assert.rejects(releaseVaultRestore(future, digest), /clock/);
    assert.throws(() => openHumanVault(future).close(), RestoreHoldError);
  });

  await t.test("old receipts still require release and retry preserves the first release time", async () => {
    const legacy = await copyWith("legacy", "PRAGMA application_id = 0");
    assert.throws(() => openHumanVault(legacy).close(), RestoreHoldError);
    await releaseVaultRestore(legacy, digest);
    openHumanVault(legacy).close();
    const receipt = new DatabaseSync(legacy, { readOnly: true });
    try {
      const read = () => receipt.prepare("SELECT released_at FROM vault_restore_receipt").get()?.released_at;
      const first = read();
      assert.equal(typeof first, "number");
      await assert.rejects(releaseVaultRestore(legacy, "0".repeat(64)), /does not match/);
      await releaseVaultRestore(legacy, digest);
      assert.equal(read(), first);
    } finally {
      receipt.close();
    }
  });
  assert.throws(() => openHumanVault(staged).close(), RestoreHoldError);
  await releaseVaultRestore(staged, digest);
  openHumanVault(staged).close();
  await assert.rejects(releaseVaultRestore(source, digest), /staged/);
  openHumanVault(source).close();
});

test("standalone restore accepts a pre-family S12 archive", async t => {
  const directory = await mkdtemp(join(tmpdir(), "openpass-legacy-backup-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const sourcePath = join(directory, "legacy.sqlite");
  openHumanVault(sourcePath).close();
  const legacy = new DatabaseSync(sourcePath);
  try {
    legacy.exec("DROP TABLE vault_organization_policies; DROP TABLE vault_organization_members;");
    legacy.exec("DROP TABLE vault_organization_groups; DROP TABLE vault_organization_audit;");
    legacy.exec("DROP TABLE vault_family_members; DROP TABLE vault_family_audit;");
    legacy.exec("DROP TABLE vault_directory_users; DROP TABLE vault_directory_audit;");
    legacy.exec("DROP TABLE vault_report_events;");
    legacy.exec("DROP TRIGGER shared_vault_member_removed; DROP TABLE shared_vault_key_state;");
    legacy.exec("DROP TABLE vault_family_benefits; DROP TABLE vault_family_benefit_audit; DROP TABLE vault_browser_handoff_audit; DROP TABLE vault_partner_approvals; DROP TABLE vault_partner_audit; DROP TABLE vault_wallet_passkeys;");
  } finally {
    legacy.close();
  }
  const archive = join(directory, "legacy.opb");
  const target = join(directory, "restored.sqlite");
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072 });
  const { sha256: digest } = await createVaultBackup(sourcePath, archive, publicKey);
  assert.equal((await restoreVaultBackup(archive, target, privateKey, digest)).retired.familyEntries, 0);
  await releaseVaultRestore(target, digest);
  const restored = openHumanVault(target);
  restored.close();
});

test("incident restore removes purged attachment ciphertext from the staged file", async t => {
  const directory = await mkdtemp(join(resolve(tmpdir()), "openpass-incident-pages-"));
  t.after(() => rm(directory, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 }));
  const sourcePath = join(directory, "before.sqlite");
  const archive = join(directory, "before.opb");
  const heldPath = join(directory, "held.sqlite");
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072 });
  const owner = { issuer: "https://issuer.example.test", tenant: "pages-fixture", subject: "owner" };
  const vault = randomUUID();
  const item = randomUUID();
  const previousPassphrase = randomBytes(24).toString("base64url");
  const replacementPassphrase = randomBytes(24).toString("base64url");
  const { key, ...wrap } = await cryptoClient.createKey(vault, previousPassphrase);
  const envelope = await cryptoClient.sealLogin(key, vault, item, 1, {
    title: "Expired test item", username: "fixture", website: "", password: "synthetic test data",
  });
  const attachment = await cryptoClient.sealAttachment(key, vault, item, 1, {
    name: "fixture.bin", data: Uint8Array.from(randomBytes(32_768)),
  });
  const marker = Buffer.from(attachment.data, "base64url").subarray(1024, 1088);
  let now = Date.now();
  const source = openHumanVault(sourcePath, () => now);
  try {
    source.createVault(owner, vault, wrap, randomUUID());
    source.put(owner, vault, item, 0, envelope, attachment, randomUUID());
    source.put(owner, vault, item, 1, null, undefined, randomUUID());
    now += trashRetentionMs + 1;
    assert.equal(source.latest(owner, vault).some(row => row.id === item), false);
  } finally {
    source.close();
  }

  assert.equal((await readFile(sourcePath)).includes(marker), true, "The fixture must retain deleted bytes");
  const { sha256: digest } = await createVaultBackup(sourcePath, archive, publicKey);
  const receipt = await restoreVaultBackup(archive, heldPath, privateKey, digest,
    { vault, previousPassphrase, replacementPassphrase });

  assert.equal(receipt.hold, "pending");
  assert.equal(receipt.rekey?.attachments, 0);
  assert.equal((await readFile(heldPath)).includes(marker), false,
    "The staged incident restore must exclude ciphertext from purged attachment pages");
  assert.equal(sha256(await readFile(archive)), digest);
});

test("household configuration withdrawal and restore never revive a previous grant", async t => {
  const directory = await mkdtemp(join(tmpdir(), "openpass-household-backup-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const sourcePath = join(directory, "family.sqlite");
  const owner = { issuer: "https://identity.example.test", tenant: "example", subject: "one" };
  const peer = { ...owner, subject: "two" };
  const id = randomUUID();
  const item = randomUUID();
  const event = (action: string) => ({ action, requestId: randomUUID(), vault: id, item: null, target: null, role: null });
  const open = (path: string, allowed = true) => openHumanVault(path, Date.now, undefined, undefined, undefined, undefined,
    account => ({ id: "family", bootstrapOrganizer: account.subject === owner.subject,
      sharedGroups: allowed || account.subject !== peer.subject ? ["home"] : ["other"] }));
  const { key, salt, wrapped } = await cryptoClient.createKey(id, randomUUID());
  const sealed = await cryptoClient.sealLogin(key, id, item, 1, {
    title: "Fixture", username: "test", website: "https://example.test", password: randomUUID(),
  });
  const source = open(sourcePath);
  try {
    const entry = source.family.invite(owner, peer.subject, randomUUID());
    source.family.change(peer, entry.id, "accept", randomUUID());
    source.household.create(owner, id, { salt, wrapped }, event("create_household_vault"), { family: "family", group: "home" });
    source.household.setMember(owner, id, peer.subject, "viewer", event("set_household_member"));
    const audience = source.household.open(owner, id).audience!;
    source.household.write(owner, id, item, 0, sealed, event("write_household_item"), 1, audience.version);
    assert.equal(source.household.open(peer, id).role, "viewer");
  } finally {
    source.close();
  }
  const archive = join(directory, "backup.opb");
  const target = join(directory, "restored.sqlite");
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072 });
  const { sha256: digest } = await createVaultBackup(sourcePath, archive, publicKey);
  for (const allowed of [false, true]) {
    const current = open(sourcePath, allowed);
    try {
      current.household.reconcile();
      assert.throws(() => current.household.open(peer, id), { status: 403 });
      assert.equal(current.household.open(owner, id).rotationRequired, true);
    } finally {
      current.close();
    }
  }
  const { retired } = await restoreVaultBackup(archive, target, privateKey, digest);
  assert.equal(retired.sharedMemberships, 2);
  assert.throws(() => open(target), RestoreHoldError);
  await releaseVaultRestore(target, digest);
  const restored = open(target);
  try {
    const entry = restored.family.invite(owner, peer.subject, randomUUID());
    restored.family.change(peer, entry.id, "accept", randomUUID());
    for (const actor of [owner, peer]) {
      assert.throws(() => restored.household.open(actor, id), { status: 403 });
      assert.throws(() => restored.shared.open(actor, id), { status: 403 });
    }
  } finally {
    restored.close();
  }
  const snapshot = new DatabaseSync(target, { readOnly: true });
  try {
    const row = snapshot.prepare("SELECT held, generation FROM household_vaults WHERE id = ?").get(id);
    assert.equal(row?.held, 1);
    assert.ok(Number(row?.generation) > 1);
    const retained = snapshot.prepare("SELECT envelope FROM household_items WHERE vault = ? AND id = ?").get(id, item);
    assert.deepEqual(JSON.parse(String(retained?.envelope)), sealed);
  } finally {
    snapshot.close();
  }
});
