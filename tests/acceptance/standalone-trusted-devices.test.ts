import assert from "node:assert/strict";
import { createECDH, createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { backup, DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { openHumanVault } from "../../src/human-vault/store.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { pilot } from "../fixtures/pilot.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

const client = await import(new URL("../../src/human-vault/web/crypto.mjs", import.meta.url).href);
const trust = await import(new URL("../../src/human-vault/web/device-crypto.mjs", import.meta.url).href);
const random = () => randomBytes(32).toString("base64url");
const path = "/v1/trusted-devices/";

function platform() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const signing = publicKey.export({ format: "der", type: "spki" }).subarray(-65).toString("base64url");
  const exchange = createECDH("prime256v1");
  const agreement = exchange.generateKeys().toString("base64url");
  const local = { signing, agreement, id: randomUUID(), label: "Test phone" };
  return {
    local,
    accountProof(nonce: string) {
      return sign("sha256", Buffer.from("openpass-account-device-v1:" + nonce), privateKey).toString("base64url");
    },
    verifyOnly(nonce: string) {
      return sign("sha256", Buffer.from("openpass-verify-only-v1:" + nonce), privateKey).toString("base64url");
    },
    verify({ nonce, peer }: { nonce: string; peer: string }) {
      return { proof: sign("sha256", Buffer.from(nonce), privateKey).toString("base64url"),
        shared: exchange.computeSecret(Buffer.from(peer, "base64url")).toString("base64url") };
    },
  };
}

function checkStoredDevice(dbPath: string, id: string, privateValues: string[]) {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const row = db.prepare("SELECT * FROM vault_trusted_devices WHERE id = ?").get(id);
    assert.ok(row && typeof row.record === "string");
    assert.deepEqual(Object.keys(row).sort(), ["enrolled", "id", "record", "scope", "used", "vault"]);
    const record = JSON.parse(row.record);
    assert.deepEqual(Object.keys(record).sort(), ["pair", "signature", "wrap"]);
    assert.equal(row.scope, record.pair.scope, "Preserve the vault-only lookup scope");
    assert.deepEqual(Object.keys(record.pair).sort(), ["agreement", "expires", "id", "label", "scope", "signing", "ticket"]);
    assert.deepEqual(Object.keys(record.wrap).sort(), ["data", "ephemeral", "iv"]);
    const serialized = JSON.stringify(row);
    for (const value of privateValues) assert.ok(!serialized.includes(value), "Unexpected device record content");
    return record;
  } finally { db.close(); }
}

// Copy the synthetic fixture before recreating the earlier preview format.
async function checkPreviewUpgrade(source: string, id: string) {
  const path = source + ".preview";
  const original = new DatabaseSync(source, { readOnly: true });
  try {
    await backup(original, path);
  } finally {
    original.close();
  }

  const select = "SELECT * FROM vault_trusted_devices WHERE id = ?";
  const preview = new DatabaseSync(path);
  let expected;
  try {
    const row = preview.prepare(select).get(id);
    assert.ok(row && typeof row.record === "string");
    const { account, pair } = JSON.parse(row.record);
    assert.ok(account && pair.scope && row.scope !== pair.scope, "A linked grant needs a separate storage scope");
    expected = JSON.stringify(row);
    assert.equal(preview.prepare("UPDATE vault_trusted_devices SET scope = ? WHERE id = ?").run(pair.scope, id).changes, 1);
  } finally {
    preview.close();
  }
  for (let i = 0; i < 2; i++) {
    openHumanVault(path).close();
    const reopened = new DatabaseSync(path, { readOnly: true });
    try {
      assert.ok(JSON.stringify(reopened.prepare(select).get(id)) === expected,
        "The migrated device must match the current format and survive a second startup");
    } finally {
      reopened.close();
    }
  }
}

function checkAudit(dbPath: string, id: string, retired: Record<string, string>, privateValues: string[]) {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const records = db.prepare("SELECT * FROM vault_audit WHERE action GLOB 'trusted_device_*'").all();
    for (const row of records) {
      assert.match(String(row.subject), /^[A-Za-z0-9_-]{43}$/);
      assert.ok(Number.isFinite(Date.parse(String(row.at))));
      assert.equal(typeof row.request, "string");
    }
    assert.equal(new Set(records.map(row => row.request)).size, records.length);
    for (const value of privateValues) assert.ok(!JSON.stringify(records).includes(value), "Sensitive audit field");
    for (const [reason, deviceId] of Object.entries(retired)) {
      const events = records.filter(row => row.action === "trusted_device_retired_" + reason && row.item === deviceId);
      assert.equal(events.length, 1);
      const parent = String(events[0]!.request).split(".")[0]!;
      const action = db.prepare("SELECT action FROM vault_audit WHERE request = ?").get(parent)?.action;
      assert.equal(action, reason === "recovery" ? "recover_vault" : "rotate_vault_key");
    }
    for (const [action, status] of [["approve", 403], ["finish", 403], ["approve", 200],
      ["finish", 200], ["remove", 200]] as const) {
      assert.ok(records.some(row => row.action === "trusted_device_" + action &&
        row.status === status && row.item === id), "Missing scoped device audit for " + action + " " + status);
    }
  } finally { db.close(); }
}

test("standalone device enrollment, SSO return, local unwrap, isolation and lifecycle", async t => {
  let now = Date.now();
  const [port, tls, keys] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture(() => now)]);
  const origin = "https://127.0.0.1:" + port;
  const primary = await startOidcIssuer(tls, origin + "/auth/callback", keys);
  const work = await startOidcIssuer(tls, origin + "/auth/callback/work", keys);
  t.after(primary.close);
  t.after(work.close);
  const transport = trustedLoopbackFetch(tls.cert, [origin, primary.issuer, work.issuer]);
  const owner = keys.ids.operatorSubject;
  const exp = Math.floor(now / 1000) + 900;
  primary.setClaims({ sub: owner, exp });
  work.setClaims({ sub: "employee", exp });
  const directory = await mkdtemp(join(tmpdir(), "openpass-device-test-"));
  const dbPath = join(directory, "vault.sqlite");
  const server = createVaultServer({
    origin, tls, dbPath, oidc: primary, jwks: keys.operatorJwks, oidcFetch: transport,
    providers: [{ ...work, id: "work", label: "Work", algorithm: "ES256", jwks: keys.operatorJwks }],
    clock: () => now, trustedAndroidCertificate: Array(32).fill("AB").join(":"),
    accounts: [{ subject: owner, tenant: "t1", signIn: { allowPrimary: true,
      bindings: [{ issuer: work.issuer, subject: "employee" }] } }, { subject: "other", tenant: "t2" }],
  });
  server.listen(port, "127.0.0.1");
  await once(server, "listening");
  t.after(async () => {
    await closeHttpsServer(server);
    await rm(directory, { recursive: true, force: true, maxRetries: 3 });
  });
  const send = (url: string, options: RequestInit = {}) => transport(new URL(url, origin), { redirect: "manual", ...options });
  const post = (url: string, body: object, headers = {}, method = "POST") =>
    send(url, { method, headers: { "Content-Type": "application/json", Origin: origin, ...headers }, body: JSON.stringify(body) });
  async function login(url = "/auth/login/primary") {
    const start = await send(url);
    const authorize = await send(start.headers.get("location")!);
    const callback = await send(authorize.headers.get("location")!, {
      headers: { Cookie: start.headers.getSetCookie()[0]!.split(";")[0]! },
    });
    assert.equal(callback.status, 303);
    return callback;
  }
  async function session(response: Response) {
    const Cookie = response.headers.getSetCookie().find(line => line.startsWith("__Host-openpass-vault="))!.split(";")[0]!;
    const get = (url: string) => send(url, { headers: { Cookie } });
    const { csrf } = await (await get("/v1/session")).json() as { csrf: string };
    const write = (url: string, body: object, method = "POST") => post(url, body, { Cookie, "x-csrf-token": csrf }, method);
    async function op(action: string, body = {}, status = 200) {
      const result = await write(path + action, body);
      assert.equal(result.status, status, action);
      return result.json() as Promise<Record<string, any>>;
    }
    return { get, op, write, Cookie };
  }
  const browser = await session(await login());
  let provider = await session(await login("/auth/login/work"));
  const redeem = (code: string, verifier: string) => post("/auth/android/redeem", { code, verifier });
  async function handoff(verifier: string) {
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    const result = await login("/auth/android/start/" + challenge + "/primary");
    assert.ok(!result.headers.getSetCookie().some(c => c.startsWith("__Host-openpass-vault=")));
    const location = result.headers.get("location")!;
    assert.match(location, /^\/auth\/android\/finish#[a-zA-Z0-9_-]{43}$/);
    return location.split("#")[1]!;
  }
  const verifier = random();
  const first = await handoff(verifier);
  assert.equal((await redeem(first, random())).status, 401);
  const code = await handoff(verifier);
  const phone = await session(await redeem(code, verifier));
  assert.equal((await redeem(code, verifier)).status, 401);
  primary.setClaims({ sub: "other", exp });
  const other = await session(await login());
  primary.setClaims({ sub: owner, exp });

  // No vault exists yet. Account signing and vault signing use distinct keys.
  const accountPhone = await session(await login());
  const accountKey = platform();
  const { id: accountId, label, signing } = accountKey.local;
  const register = { id: accountId, label, signing };
  const accountTarget = { id: accountId };
  const before = await accountPhone.op("account_list");
  assert.deepEqual(before.devices, []);
  const wrong = await accountPhone.op("account_register", register);
  await accountPhone.op("account_confirm", { ticket: wrong.ticket, proof: accountKey.verifyOnly(wrong.nonce) }, 403);
  const challenge = await accountPhone.op("account_register", register);
  const confirmation = { ticket: challenge.ticket, proof: accountKey.accountProof(challenge.nonce) };
  await provider.op("account_confirm", confirmation, 403);
  await browser.op("account_confirm", confirmation, 403);
  assert.deepEqual(await accountPhone.op("account_confirm", confirmation), { scope: before.scope, id: accountId });
  await accountPhone.op("account_confirm", confirmation, 403);
  assert.deepEqual((await other.op("account_list")).devices, []);
  assert.deepEqual((await provider.op("account_list")).devices, []);
  await other.op("account_verify", accountTarget, 403);
  await browser.op("account_check", accountTarget, 403);
  assert.equal(await (await accountPhone.get("/v1/vault")).json(), null);

  const id = randomUUID();
  const passphrase = random();
  const { key: initialKey, ...wrap } = await client.createKey(id, passphrase);
  let key = initialKey;
  const rotation = await client.enrollVaultRotation(key, id);
  assert.equal((await browser.write("/v1/vault", { id, ...wrap, rotation }, "PUT")).status, 201);
  const read = () => browser.get("/v1/vault").then(r => r.json()) as Promise<{ id: string; key: object }>;
  const kit = await client.prepareRecoveryKit(id, (await read()).key, passphrase);
  assert.equal((await browser.write("/v1/vault/recovery-kit", kit.request, "PUT")).status, 200);
  let vault = await read();
  let raw = await client.openVaultMaterial(id, vault.key, passphrase);
  const item = randomUUID();
  const itemPath = "/v1/vault/" + id + "/items/" + item;
  const password = random();
  const saved = await client.sealLogin(key, id, item, 1, {
    title: "Recovery fixture", username: "recovery@example.invalid", website: "https://example.invalid/", password,
  });
  assert.equal((await browser.write(itemPath, { expectedVersion: 0, envelope: saved }, "PUT")).status, 201);
  const { scope } = await phone.op("list");
  const device = platform();
  const local = { ...device.local, scope };

  async function request(target: typeof phone, candidate: typeof device) {
    const enrollment = await target.op("enroll", candidate.local);
    const { proof, shared } = candidate.verify(enrollment as { nonce: string; peer: string });
    const proofBody = { ticket: enrollment.pair.ticket, proof, confirmation: await trust.confirmAgreement(shared, enrollment.nonce) };
    const { pair } = await target.op("prove", proofBody);
    await target.op("prove", proofBody, 403);
    const code = await trust.pairingCode(pair);
    await provider.op("inspect", { code }, 403);
    await other.op("inspect", { code }, 403);
    assert.deepEqual((await browser.op("inspect", { code })).pair, pair);
    return trust.approveDevice(vault, key, raw, pair);
  }

  // A new sign-in verifies the same registration, independently of key changes.
  async function verifyAccount() {
    const target = await session(await login());
    assert.equal((await target.op("account_list")).scope, before.scope);
    await target.op("account_check", accountTarget, 403);
    const challenge = await target.op("account_verify", accountTarget);
    await target.op("account_confirm", { ticket: challenge.ticket, proof: accountKey.accountProof(challenge.nonce) });
    assert.deepEqual(await target.op("account_check", accountTarget), { scope: before.scope });
    return target;
  }
  const linkedKey = platform();
  const linkedId = { id: linkedKey.local.id };
  const authorized = await verifyAccount();
  await browser.op("authorize", linkedKey.local, 403);
  await authorized.op("authorize", { ...linkedKey.local, label: "Different vault alias" }, 403);
  await authorized.op("authorize", { ...linkedKey.local, signing: accountKey.local.signing }, 403);
  await authorized.op("unlock", linkedId, 403);
  async function linkVault(target: typeof phone) {
    const enrollment = await target.op("authorize", linkedKey.local);
    const { proof, shared } = linkedKey.verify(enrollment as { nonce: string; peer: string });
    const { pair } = await target.op("prove", { ticket: enrollment.pair.ticket, proof,
      confirmation: await trust.confirmAgreement(shared, enrollment.nonce) });
    await target.op("unlock", linkedId, 403);
    await browser.op("approve", await trust.approveDevice(vault, key, raw, pair));
  }
  await linkVault(authorized);
  await t.test("preview grants migrate once without changing the signed approval",
    () => checkPreviewUpgrade(dbPath, linkedId.id));
  await browser.op("unlock", linkedId, 403);
  const attempt = await authorized.op("unlock", linkedId);
  await authorized.op("finish", { ticket: attempt.ticket, proof: accountKey.accountProof(attempt.nonce) }, 403);
  const forUnlock = await authorized.op("unlock", linkedId);
  const vaultProof = linkedKey.verify(forUnlock as { nonce: string; peer: string });
  const released = await authorized.op("finish", { ticket: forUnlock.ticket, proof: vaultProof.proof });
  assert.ok(released.wrap && !released.account);
  await t.test("removing Personal ends fresh verified sessions but keeps the account device", async () => {
    const locked = await verifyAccount();
    const inventory = await browser.op("account_list");
    await browser.op("remove", await trust.signRemoval(vault, key, await browser.op("retire", linkedId)));
    await locked.op("account_check", accountTarget, 401);
    for (const former of [locked, authorized, accountPhone]) {
      assert.equal((await former.get("/v1/session")).status, 401);
    }
    assert.deepEqual(await browser.op("account_list"), inventory);
    assert.deepEqual((await browser.op("list")).devices, []);
    assert.deepEqual(await read(), vault);
  });
  const returning = await verifyAccount();
  await returning.op("unlock", linkedId, 403);
  await linkVault(returning);
  const outstandingUnlock = await returning.op("unlock", linkedId);
  const revoker = await verifyAccount();
  const removal = await revoker.op("account_retire", { id: accountId, target: accountId });
  await revoker.op("account_remove", { ticket: removal.ticket, proof: accountKey.accountProof(removal.nonce) });
  await returning.op("finish", { ticket: outstandingUnlock.ticket, proof: random() }, 401);
  assert.deepEqual((await browser.op("list")).devices, []);
  assert.deepEqual((await browser.op("account_list")).devices, []);
  assert.deepEqual(await read(), vault);

  const cancelled = await request(phone, device);
  await phone.op("cancel", { ticket: cancelled.ticket });
  await browser.op("approve", cancelled, 403);
  const expired = await request(phone, device);
  now += 180_001;
  await browser.op("approve", expired, 403);
  const rejected = await request(phone, device);
  await browser.op("approve", { ...rejected, signature: randomBytes(64).toString("base64url") }, 403);
  assert.deepEqual((await phone.op("list")).devices, []);
  const competing = platform();
  const outstanding = await request(phone, competing);
  const approval = await request(phone, device);
  const results = await Promise.all([browser.write(path + "approve", approval), browser.write(path + "approve", approval)]);
  assert.deepEqual(results.map(r => r.status).sort(), [200, 403]);
  await browser.op("approve", outstanding, 403);
  assert.equal((await browser.op("list")).devices.length, 1);
  await phone.op("unlock", { id: competing.local.id }, 403);
  assert.deepEqual(await read(), vault);
  const target = { id: local.id };
  await provider.op("unlock", target, 403);
  await other.op("unlock", target, 403);
  const unlock = async (owner: typeof phone, source = device) => {
    const challenge = await owner.op("unlock", { id: source.local.id });
    const { proof, shared } = source.verify(challenge as { nonce: string; peer: string });
    return { payload: { ticket: challenge.ticket, proof }, shared };
  };
  await other.op("verify", target, 403);
  await provider.op("verify", target, 403);
  await browser.op("observe", target, 403);
  const locked = await session(await login());
  const expiredProof = await locked.op("verify", target);
  const lateProof = device.verifyOnly(String(expiredProof.nonce));
  // The second challenge is still valid on the first one's expiry boundary.
  now += 1;
  const probe = await locked.op("verify", target);
  now += 89_999;
  await locked.op("confirm", { ticket: expiredProof.ticket, proof: lateProof }, 403);
  await locked.op("observe", target, 403);
  await locked.op("check", target, 403);
  assert.equal((await locked.op("list")).devices[0].used, null);
  assert.deepEqual(Object.keys(probe).sort((a, b) => a.localeCompare(b)), ["nonce", "ticket"]);
  const statement = { ticket: probe.ticket, proof: device.verifyOnly(String(probe.nonce)) };
  await locked.op("finish", statement, 403);
  await phone.op("confirm", statement, 403);
  assert.deepEqual(await locked.op("confirm", statement), { scope: local.scope });
  await locked.op("confirm", statement, 403);
  assert.deepEqual(await locked.op("observe", target), { scope: local.scope });
  await phone.op("observe", target, 403);
  await locked.op("check", target, 403);
  assert.equal((await locked.op("list")).devices[0].used, null);
  await browser.op("observe", target, 403);
  const wrongPurpose = await phone.op("unlock", target);
  await phone.op("finish", { ticket: wrongPurpose.ticket, proof: device.verifyOnly(String(wrongPurpose.nonce)) }, 403);
  const badProbe = await phone.op("verify", target);
  await phone.op("confirm", { ticket: badProbe.ticket, proof: random() }, 403);
  await phone.op("confirm", { ticket: badProbe.ticket, proof: device.verifyOnly(String(badProbe.nonce)) }, 403);
  assert.deepEqual(await read(), vault);
  const substituted = await unlock(phone);
  await phone.op("finish", { ...substituted.payload, proof: random() }, 403);
  await phone.op("finish", substituted.payload, 403);
  const { payload, shared } = await unlock(phone);
  await browser.op("finish", payload, 403);
  const envelope = await phone.op("finish", payload);
  await phone.op("finish", payload, 403);
  await assert.rejects(trust.openDevice(vault, { ...local, scope: random() }, shared, envelope));
  await assert.rejects(trust.openDevice(vault, local, shared, { ...envelope, wrap: { ...envelope.wrap, iv: random() } }));
  const stored = checkStoredDevice(dbPath, local.id, [
    passphrase, password, kit.code, shared, payload.proof, Buffer.from(raw).toString("base64url"),
  ]);
  assert.ok(stored.wrap.data === envelope.wrap.data);
  // The authentic service record and public metadata still require the
  // matching agreement secret from this device to release the vault key.
  await assert.rejects(trust.openDevice(vault, local, random(), stored), { name: "OperationError" });
  const opened = await trust.openDevice(vault, local, shared, envelope);
  assert.deepEqual(opened.raw, raw);
  assert.equal(opened.key.extractable, false);
  opened.raw.fill(0);
  await t.test("a verified Personal device confers no offline, operator or agent authority", async t => {
    await phone.op("check", target);
    for (const value of [payload.proof, local.scope]) {
      const offline = await send("/v1/offline-devices/current", {
        headers: { Cookie: phone.Cookie, "x-openpass-vault": id, "x-openpass-device": value },
      });
      assert.equal(offline.status, 403);
    }

    // Only local synthetic services participate. Prove each rejected operation
    // would otherwise work with the independent authority it requires.
    const broker = await pilot();
    t.after(broker.close);
    const { itemId, grantId } = await broker.enrollAndGrant();
    const counts = () => [broker.custody.readAttempts.length, broker.upstream.attempts.length];
    const before = counts();
    const items = "/v1/operator/items";
    assert.equal((await broker.send(items, { headers: { Cookie: phone.Cookie } })).status, 401);
    assert.equal((await broker.operator(items)).status, 200);
    assert.equal((await broker.use(itemId, grantId, { workload: payload.proof })).status, 401);
    assert.equal((await broker.use(itemId, grantId, { proof: payload.proof })).status, 403);
    assert.deepEqual(counts(), before);
    assert.equal((await broker.use(itemId, grantId)).status, 200);
    assert.deepEqual(counts(), before.map(count => count + 1));
    await phone.op("check", target);
  });
  const travel = await unlock(phone);
  assert.equal((await browser.write("/v1/travel/personal", { enabled: true }, "PUT")).status, 200);
  await phone.op("finish", travel.payload, 423);
  assert.equal((await browser.write("/v1/travel/personal", { enabled: false }, "PUT")).status, 200);
  await phone.op("finish", travel.payload, 403);
  const late = await unlock(phone);
  const dispose = await handoff(verifier);
  const alternate = await session(await login());
  const oldCookie = await unlock(alternate);
  assert.equal((await alternate.write("/v1/sign-out", {})).status, 200);
  await alternate.op("finish", oldCookie.payload, 401);
  await phone.op("finish", oldCookie.payload, 403);
  now += 91_000;
  assert.equal((await redeem(dispose, verifier)).status, 401);
  await phone.op("finish", late.payload, 403);
  const next = await unlock(phone);
  assert.equal((await locked.get("/v1/session")).status, 200);
  const signed = await trust.signRemoval(vault, key, await browser.op("retire", target));
  await browser.op("remove", signed);
  await browser.op("remove", signed, 403);
  await phone.op("finish", next.payload, 401);
  assert.equal((await locked.get("/v1/session")).status, 401, "Removed device retained a verification-only session");
  await locked.op("observe", target, 401);
  assert.equal((await browser.get("/v1/session")).status, 200);
  const fresh = await session(await login());
  await fresh.op("unlock", target, 403);
  const replacement = platform();
  await browser.op("approve", await request(fresh, replacement));
  const beforeRecovery = await unlock(fresh, replacement);
  const nextPassphrase = random();
  const recovery = await client.prepareVaultRecovery(id, vault.key, kit.code, nextPassphrase);
  assert.equal((await browser.write("/v1/vault/recover", recovery)).status, 200);
  assert.deepEqual((await browser.op("list")).devices, []);
  await fresh.op("finish", beforeRecovery.payload, 401);
  raw.fill(0);

  // Recovery changes the enrollment scope. Sign-in alone cannot revive old trust.
  vault = await read();
  await provider.op("list", {}, 401);
  provider = await session(await login("/auth/login/work"));
  const restored = await session(await login());
  const { scope: newScope } = await restored.op("list");
  assert.notEqual(newScope, scope);
  await restored.op("unlock", { id: replacement.local.id }, 403);
  await restored.op("finish", beforeRecovery.payload, 403);
  await assert.rejects(client.openVaultMaterial(id, vault.key, passphrase));
  raw = await client.openVaultMaterial(id, vault.key, nextPassphrase);
  key = await client.importVaultKey(raw);
  const reactivated = platform();
  await browser.op("approve", await request(restored, reactivated));
  const freshProof = await unlock(restored, reactivated);
  const freshRecord = await restored.op("finish", freshProof.payload);
  const rekeyed = await trust.openDevice(vault, { ...reactivated.local, scope: newScope },
    freshProof.shared, freshRecord);
  const history = await (await restored.get(itemPath)).json() as { version: number }[];
  assert.equal(history.length, 1);
  assert.equal(history[0]!.version, 1);
  assert.equal(await client.openPassword(rekeyed.key, id, item, history[0]), password);
  rekeyed.raw.fill(0);
  raw.fill(0);

  const rotating = await unlock(restored, reactivated);
  const change = await client.prepareVaultRotation(id, vault.key, nextPassphrase, random());
  assert.equal((await browser.write("/v1/vault/" + id + "/key", change, "PUT")).status, 200);
  await restored.op("finish", rotating.payload, 401);
  assert.deepEqual((await browser.op("list")).devices, []);
  await browser.op("unlock", { id: reactivated.local.id }, 403);
  checkAudit(dbPath, local.id, { recovery: replacement.local.id, rotation: reactivated.local.id },
    [passphrase, password, nextPassphrase, owner, verifier, code, kit.code,
      local.label, local.signing, local.agreement, approval.ticket, payload.proof, shared, envelope.wrap.data]);
});
