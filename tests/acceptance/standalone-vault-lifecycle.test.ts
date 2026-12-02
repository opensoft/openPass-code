import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { Problem } from "../../src/api/problems.ts";
import { maxItemVersion, openHumanVault, trashRetentionMs } from "../../src/human-vault/store.ts";

const actor = { issuer: "https://fixture.invalid", tenant: "fixture", subject: "owner" };
const envelope = { summary: { iv: "opaque", data: "summary" }, secret: { iv: "opaque", data: "secret" } };
const attachment = { iv: "opaque", data: Buffer.from("encrypted fixture").toString("base64url") };
const request = randomUUID;
const refused = (error: unknown) => error instanceof Problem && error.status === 403;
const stale = (error: unknown) => error instanceof Problem && error.status === 409;

test("archive preserves the item and attachments while trash expires at the exact boundary", t => {
  let now = Date.UTC(2026, 11, 2);
  const db = openHumanVault(":memory:", () => now);
  t.after(db.close);
  const vault = randomUUID();
  const item = randomUUID();
  const old = randomUUID();
  db.createVault(actor, vault, { salt: "salt", wrapped: envelope.secret }, request());

  assert.equal(db.put(actor, vault, item, 0, envelope, attachment, request()), 1);
  db.setArchive(actor, vault, item, 1, true, request());
  assert.deepEqual(db.latest(actor, vault), [{ id: item, version: 1, envelope, archived: true, hasAttachment: true }]);
  assert.deepEqual(db.readAttachment(actor, vault, item, 1), attachment);
  assert.throws(() => db.setArchive(actor, vault, item, 2, false, request()), stale);

  now += 2 * trashRetentionMs;
  assert.equal(db.latest(actor, vault)[0]?.archived, true);
  assert.equal(db.put(actor, vault, item, 1, null, undefined, request()), 2);
  const expires = now + trashRetentionMs;
  assert.deepEqual(db.latest(actor, vault), [{ id: item, version: 2, envelope: null, trashExpiresAt: expires }]);
  assert.throws(() => db.setArchive(actor, vault, item, 2, false, request()), refused);
  now = expires - 1;
  assert.equal(db.history(actor, vault, item).length, 2);
  assert.equal(db.put(actor, vault, item, 2, envelope, attachment, request()), 3);
  assert.equal(db.latest(actor, vault)[0]?.archived, undefined);

  assert.equal(db.put(actor, vault, old, 0, envelope, attachment, request()), 1);
  assert.equal(db.put(actor, vault, old, 1, null, undefined, request()), 2);
  now += trashRetentionMs;
  assert.throws(() => db.readAttachment(actor, vault, old, 1), refused);
  assert.throws(() => db.history(actor, vault, old), refused);
  assert.throws(() => db.put(actor, vault, old, 2, envelope, undefined, request()), refused);
  assert.throws(() => db.put(actor, vault, old, 0, envelope, undefined, request()), refused);
  assert.deepEqual(db.latest(actor, vault), [{ id: item, version: 3, envelope, hasAttachment: true }]);
});

test("legacy trashed items get a full window and the service prunes expired storage on restart", async t => {
  const folder = await mkdtemp(join(tmpdir(), "openpass-retention-"));
  t.after(() => rm(folder, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 }));
  const path = join(folder, "vault.sqlite");
  let now = Date.UTC(2026, 11, 2);
  const vault = randomUUID();
  const item = randomUUID();

  const initial = openHumanVault(path, () => now);
  try {
    initial.createVault(actor, vault, { salt: "salt", wrapped: envelope.secret }, request());
    initial.put(actor, vault, item, 0, envelope, attachment, request());
    initial.put(actor, vault, item, 1, null, undefined, request());
  } finally {
    initial.close();
  }
  const legacy = new DatabaseSync(path);
  try {
    legacy.exec("DROP TABLE item_lifecycle");
  } finally {
    legacy.close();
  }

  now += 2 * trashRetentionMs;
  const migrated = openHumanVault(path, () => now);
  try {
    assert.equal(migrated.latest(actor, vault)[0]?.trashExpiresAt, now + trashRetentionMs);
    assert.deepEqual(migrated.readAttachment(actor, vault, item, 1), attachment);
  } finally {
    migrated.close();
  }

  now += trashRetentionMs;
  openHumanVault(path, () => now).close();
  const storage = new DatabaseSync(path, { readOnly: true });
  try {
    assert.equal(storage.prepare("SELECT COUNT(*) AS count FROM revisions").get()?.count, 0);
    assert.equal(storage.prepare("SELECT COUNT(*) AS count FROM attachments").get()?.count, 0);
    assert.equal(storage.prepare("SELECT purged FROM item_lifecycle WHERE item = ?").get(item)?.purged, 1);
    assert.equal(storage.prepare("SELECT COUNT(*) AS count FROM vault_audit").get()?.count, 3);
  } finally {
    storage.close();
  }
});

test("a trash revision at the ordinary revision limit still has a restore slot", t => {
  const db = openHumanVault(":memory:");
  t.after(db.close);
  const vault = randomUUID();
  const item = randomUUID();
  db.createVault(actor, vault, { salt: "salt", wrapped: envelope.secret }, request());
  for (let version = 0; version < maxItemVersion - 2; version++) {
    db.put(actor, vault, item, version, envelope, undefined, request());
  }
  assert.equal(db.put(actor, vault, item, maxItemVersion - 2, null, undefined, request()), maxItemVersion - 1);
  assert.equal(db.put(actor, vault, item, maxItemVersion - 1, envelope, undefined, request()), maxItemVersion);
  assert.throws(() => db.put(actor, vault, item, maxItemVersion, envelope, undefined, request()), stale);
});
