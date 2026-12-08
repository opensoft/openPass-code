
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { Problem } from "../../src/api/problems.ts";
import { openHumanVault, trashRetentionMs } from "../../src/human-vault/store.ts";

const actor = { issuer: "https://fixture.invalid", tenant: "fixture", subject: "owner" };
const first = { summary: { iv: "opaque", data: "summary" }, secret: { iv: "opaque", data: "secret" } };
const offline = { ...first, secret: { iv: "opaque", data: "offline" } };
const online = { ...first, secret: { iv: "opaque", data: "online" } };
const stale = (error: unknown) => error instanceof Problem && error.status === 409;

test("offline sync retains remote changes and retries an exact committed ciphertext once", t => {
  const db = openHumanVault(":memory:", Date.now);
  t.after(db.close);
  const vault = randomUUID();
  const item = randomUUID();
  db.createVault(actor, vault, { salt: "salt", wrapped: first.secret }, randomUUID());
  const { proof } = db.enrollOfflineDevice(actor, vault, randomUUID());
  assert.equal(db.put(actor, vault, item, 0, first, undefined, randomUUID()), 1);
  assert.equal(db.put(actor, vault, item, 1, offline, undefined, randomUUID(), proof), 2);
  assert.equal(db.put(actor, vault, item, 2, online, undefined, randomUUID()), 3);
  assert.equal(db.put(actor, vault, item, 1, offline, undefined, randomUUID(), proof), 2);
  assert.throws(() => db.put(actor, vault, item, 1, online, undefined, randomUUID(), proof), stale);
  assert.throws(() => db.put({ ...actor, subject: "other" }, vault, item, 1, offline, undefined, randomUUID(), proof),
    (error: unknown) => error instanceof Problem && error.status === 403);
  assert.deepEqual(db.history(actor, vault, item).map(row => row.envelope), [online, offline, first]);
});

test("offline sync rejects attachment omission and edits to archived, trashed, or purged items", t => {
  let now = Date.UTC(2026, 11, 2);
  const db = openHumanVault(":memory:", () => now);
  t.after(db.close);
  const vault = randomUUID();
  const archived = randomUUID();
  const attached = randomUUID();
  const trashed = randomUUID();
  db.createVault(actor, vault, { salt: "salt", wrapped: first.secret }, randomUUID());
  const { proof } = db.enrollOfflineDevice(actor, vault, randomUUID());
  const attachment = { iv: "opaque", data: Buffer.from("fixture").toString("base64url") };
  db.put(actor, vault, attached, 0, first, attachment, randomUUID());
  db.put(actor, vault, archived, 0, first, undefined, randomUUID());
  db.setArchive(actor, vault, archived, 1, true, randomUUID());
  db.put(actor, vault, trashed, 0, first, undefined, randomUUID());
  db.put(actor, vault, trashed, 1, null, undefined, randomUUID());
  for (const id of [archived, attached, trashed]) {
    assert.throws(() => db.put(actor, vault, id, 1, offline, undefined, randomUUID(), proof), stale);
  }
  now += trashRetentionMs;
  assert.throws(() => db.put(actor, vault, trashed, 1, offline, undefined, randomUUID(), proof), stale);
  assert.equal(db.history(actor, vault, archived).length, 1);
  assert.equal(db.history(actor, vault, attached).length, 1);
});

test("offline sync replays only the exact item and attachment revision", t => {
  const db = openHumanVault(":memory:", Date.now);
  t.after(db.close);
  const vault = randomUUID();
  const item = randomUUID();
  const attachment = (value: string) => ({ iv: "opaque", data: Buffer.from(value).toString("base64url") });
  const original = attachment("first file");
  const local = attachment("offline file");
  const remote = attachment("online file");
  db.createVault(actor, vault, { salt: "salt", wrapped: first.secret }, randomUUID());
  const device = db.enrollOfflineDevice(actor, vault, randomUUID());
  assert.equal(db.put(actor, vault, item, 0, first, original, randomUUID()), 1);
  assert.equal(db.put(actor, vault, item, 1, offline, local, randomUUID(), device.proof), 2);
  assert.equal(db.put(actor, vault, item, 2, online, remote, randomUUID()), 3);
  assert.equal(db.put(actor, vault, item, 1, offline, local, randomUUID(), device.proof), 2);
  assert.throws(() => db.put(actor, vault, item, 1, offline, remote, randomUUID(), device.proof), stale);
  assert.throws(() => db.put(actor, vault, item, 1, offline, undefined, randomUUID(), device.proof), stale);
  assert.throws(() => db.put(actor, vault, item, 1, offline, { ...local, iv: "changed" }, randomUUID(), device.proof), stale);
  assert.deepEqual(db.history(actor, vault, item).map(row => row.envelope), [online, offline, first]);
  assert.deepEqual(db.readAttachment(actor, vault, item, 1), original);
  assert.deepEqual(db.readAttachment(actor, vault, item, 2), local);
  assert.deepEqual(db.readAttachment(actor, vault, item, 3), remote);
  const copy = randomUUID();
  assert.equal(db.put(actor, vault, copy, 0, offline, local, randomUUID(), device.proof), 1);
  assert.deepEqual(db.readAttachment(actor, vault, copy, 1), local);
  db.removeOfflineDevice(actor, vault, device.id, randomUUID());
  assert.throws(() => db.put(actor, vault, item, 1, offline, local, randomUUID(), device.proof),
    (error: unknown) => error instanceof Problem && error.status === 403);
});

test("offline unlock has an exact deadline and rejects an observed revocation or backwards clock", async () => {
  const { canUnlockOffline, offlineWindowMs } = await import(
    new URL("../../src/human-vault/web/offline-cache.mjs", import.meta.url).href);
  const checkedAt = Date.UTC(2026, 11, 2);
  const device = { id: randomUUID(), proof: "fixture-proof" };
  const snapshot = { checkedAt, device };
  assert.equal(canUnlockOffline(snapshot, checkedAt), true);
  assert.equal(canUnlockOffline(snapshot, checkedAt + offlineWindowMs - 1), true);
  assert.equal(canUnlockOffline(snapshot, checkedAt + offlineWindowMs), false);
  assert.equal(canUnlockOffline(snapshot, checkedAt - 1), false);
  assert.equal(canUnlockOffline({ ...snapshot, checkedAt: null }, checkedAt + 10), false);
  assert.equal(canUnlockOffline({ checkedAt }, checkedAt), false, "legacy copies must enroll online");
});


test("travel discards only the excluded vault and invalidates a copy that missed the restriction window", async () => {
  const { travelExcludes } = await import(new URL("../../src/human-vault/web/offline-cache.mjs", import.meta.url).href);
  const vault = { id: randomUUID() };
  const snapshot = { vault, travelGeneration: 2 };
  assert.equal(travelExcludes(snapshot, { vaultId: vault.id, generation: 2, restricted: true }), true);
  assert.equal(travelExcludes(snapshot, { vaultId: vault.id, generation: 2, restricted: false }), false);
  assert.equal(travelExcludes(snapshot, { vaultId: vault.id, generation: 3, restricted: false }), true);
  assert.equal(travelExcludes({ vault }, { vaultId: vault.id, generation: 1, restricted: false }), true);
  assert.equal(travelExcludes(snapshot, { vaultId: randomUUID(), generation: 3, restricted: true }), false);
});

test("a travel denial carries a removal generation independently of a response body", async () => {
  const { travelPolicyFromDenial } = await import(new URL("../../src/human-vault/web/offline-cache.mjs", import.meta.url).href);
  const vaultId = randomUUID();
  const headers = { "x-openpass-travel-vault": vaultId, "x-openpass-travel-generation": "2" };
  assert.deepEqual(travelPolicyFromDenial(new Response(null, { status: 423, headers })),
    { vaultId, generation: 2, restricted: true });
  assert.equal(travelPolicyFromDenial(new Response(null, { status: 423 })), undefined);
  assert.equal(travelPolicyFromDenial(new Response(null, { status: 403, headers })), undefined);
});

test("offline browser requests reject IDs containing path or query delimiters before sending a request", async t => {
  const { listOfflineDevices, removeOfflineDevice } = await import(
    new URL("../../src/human-vault/web/offline-sync.mjs", import.meta.url).href);
  const fetch = t.mock.method(globalThis, "fetch");
  const vault = { id: randomUUID() };
  for (const id of ["..", "%2f", "a?b=c", "a#b", vault.id + "\n"]) {
    assert.throws(() => listOfflineDevices(id), { status: 400 });
    assert.throws(() => removeOfflineDevice({ vault }, id), { status: 400 });
  }
  assert.equal(fetch.mock.callCount(), 0);
});

test("interrupted sync keeps exact ciphertext pending and retains a conflicting draft", async t => {
  const { synchronizeDrafts, OfflineRequestError } = await import(
    new URL("../../src/human-vault/web/offline-sync.mjs", import.meta.url).href);
  const vault = { id: randomUUID() };
  const a = { id: randomUUID(), expectedVersion: 1, envelope: offline };
  const b = { id: randomUUID(), expectedVersion: 3, envelope: first };
  const device = { id: randomUUID(), proof: "fixture-proof" };
  const snapshot = { vault, device, rows: [], drafts: [a, b] };
  const bodies: string[] = [];
  t.mock.method(globalThis, "fetch", async (_path: string, options: RequestInit) => {
    assert.equal(options.method, "PUT");
    assert.equal(new Headers(options.headers).get("x-openpass-device"), device.proof);
    bodies.push(String(options.body));
    if (bodies.length === 1) throw new Error("Connection lost");
    if (bodies.length === 2) return Response.json({ version: 2 }, { status: 201 });
    return Response.json({}, { status: 409 });
  });
  const stored: (typeof snapshot.drafts)[] = [];
  const save = async () => { stored.push(structuredClone(snapshot.drafts)); };
  const active = () => true;
  await assert.rejects(synchronizeDrafts(snapshot, { vault: { id: randomUUID() } }, save, active),
    (error: unknown) => error instanceof Error && error instanceof OfflineRequestError && Reflect.get(error, "status") === 403);
  assert.equal(bodies.length, 0);
  await assert.rejects(synchronizeDrafts(snapshot, { vault }, save, active), OfflineRequestError);
  assert.equal(snapshot.drafts.length, 2);
  assert.equal(Reflect.get(snapshot.drafts[0]!, "submitted"), true);
  await synchronizeDrafts(snapshot, { vault }, save, active);
  assert.equal(bodies[0], bodies[1]);
  assert.equal(snapshot.drafts.length, 1);
  assert.deepEqual(snapshot.drafts[0], { ...b, submitted: true, conflict: true });
  assert.deepEqual(snapshot.rows, [{ id: a.id, version: 2, envelope: offline }]);
  assert.equal(stored.length, 5);
});
