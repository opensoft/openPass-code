import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { Problem } from "../../src/api/problems.ts";
import { initializeStagedSharedRotation, stagedSharedRotation } from "../../src/human-vault/staged-shared-rotation.ts";
import type { Actor, VaultKeyWrap } from "../../src/human-vault/store.ts";
import type { SharedAudit } from "../../src/human-vault/shared-vaults.ts";

test("staged shared rotation survives restart and rolls back an interrupted final switch", async t => {
  const directory = await mkdtemp(join(tmpdir(), "openpass-staged-rotation-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, "vault.sqlite");
  const actor: Actor = { issuer: "issuer", tenant: "tenant", subject: "owner" };
  const vault = "vault";
  const previousKey: VaultKeyWrap = { salt: "previous", wrapped: { iv: "old-iv", data: "old-key" } };
  const nextKey: VaultKeyWrap = { salt: "replacement", wrapped: { iv: "new-iv", data: "new-key" } };
  const oldItem = { summary: { iv: "old", data: "summary" }, secret: { iv: "old", data: "secret" } };
  const newItem = { summary: { iv: "new", data: "summary" }, secret: { iv: "new", data: "secret" } };
  const oldCase = { iv: "old", data: "case" };
  const newCase = { iv: "new", data: "case" };
  const oldRevision = { iv: "old", data: "revision" };
  const newRevision = { iv: "new", data: "revision" };
  const oldCoverage = { iv: "old", data: "coverage" };
  const newCoverage = { iv: "new", data: "coverage" };
  const event: SharedAudit = { requestId: "request", action: "rotate", vault, item: null, target: null, role: null };

  function open(failAfterKeyWrite = false) {
    const db = new DatabaseSync(path);
    initializeStagedSharedRotation(db);
    const atomic = <T>(operation: () => T): T => {
      db.exec("BEGIN IMMEDIATE");
      try {
        const result = operation();
        db.exec("COMMIT");
        return result;
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    };
    const rotation = stagedSharedRotation(db, "shared", (requester, id) => {
      if (requester.subject !== actor.subject || id !== vault) throw new Problem(403);
      const row = db.prepare("SELECT key, generation, held, epoch FROM test_key_state WHERE vault = ?")
        .get(id) as { key: string; generation: number; held: number; epoch: number };
      return { key: row.key, keyGeneration: row.generation, rotationRequired: Boolean(row.held),
        rotationEpoch: row.epoch };
    }, (id, key, generation) => {
      db.prepare("UPDATE test_key_state SET key = ?, generation = ?, held = 0 WHERE vault = ?")
        .run(JSON.stringify(key), generation, id);
      if (failAfterKeyWrite) throw new Error("interrupted before commit");
    }, () => {}, atomic);
    return { db, rotation };
  }

  let connection = open();
  connection.db.exec(`
    CREATE TABLE test_key_state (vault TEXT PRIMARY KEY, key TEXT NOT NULL, generation INTEGER NOT NULL,
      held INTEGER NOT NULL, epoch INTEGER NOT NULL) STRICT;
    CREATE TABLE shared_vault_items (vault TEXT NOT NULL, id TEXT NOT NULL, version INTEGER NOT NULL,
      envelope TEXT NOT NULL, PRIMARY KEY (vault, id)) STRICT;
  `);
  connection.db.prepare("INSERT INTO test_key_state VALUES (?, ?, 1, 1, 2)").run(vault, JSON.stringify(previousKey));
  connection.db.prepare("INSERT INTO shared_vault_items VALUES (?, 'item', 1, ?)")
    .run(vault, JSON.stringify(oldItem));
  connection.db.prepare("INSERT INTO shared_incident_history (destination, vault, id, item, version, sealed) VALUES ('shared', ?, 'case', 'item', 2, ?)")
    .run(vault, JSON.stringify(oldCase));
  connection.db.prepare("INSERT INTO shared_incident_revisions VALUES ('shared', ?, 'case', 1, ?)")
    .run(vault, JSON.stringify(oldRevision));
  connection.db.prepare(`INSERT INTO shared_breach_coverage
    (destination, vault, id, version, sealed) VALUES ('shared', ?, ?, 1, ?)`)
    .run(vault, vault, JSON.stringify(oldCoverage));
  const { stageKeyDigest } = connection.rotation.beginRotation(actor, vault, 1, 2, nextKey, event);
  connection.rotation.stageRotation(actor, vault, 1, 2, stageKeyDigest,
    [{ kind: "item", id: "item", version: 1, sealed: newItem }], event);
  assert.throws(() => connection.rotation.resetRotation(actor, vault, 1, 1, stageKeyDigest, event), Problem);
  assert.throws(() => connection.rotation.resetRotation(actor, vault, 1, 2, "wrong", event), Problem);
  assert.deepEqual(connection.rotation.resetRotation(actor, vault, 1, 2, stageKeyDigest, event), {});
  assert.equal(connection.rotation.rotationStatus(actor, vault, event).stage, null);
  assert.equal(connection.db.prepare("SELECT COUNT(*) AS total FROM shared_rotation_rows")
    .get()?.total, 0);
  assert.equal(connection.db.prepare("SELECT envelope FROM shared_vault_items WHERE vault = ?")
    .get(vault)?.envelope, JSON.stringify(oldItem));
  assert.equal(connection.rotation.beginRotation(actor, vault, 1, 2, nextKey, event).stageKeyDigest,
    stageKeyDigest);
  connection.rotation.stageRotation(actor, vault, 1, 2, stageKeyDigest,
    [{ kind: "item", id: "item", version: 1, sealed: newItem }], event);
  connection.db.close();

  connection = open();
  assert.deepEqual(connection.rotation.rotationStatus(actor, vault, event).stage,
    { key: nextKey, stageKeyDigest });
  assert.throws(() => connection.rotation.stageRotation(actor, vault, 1, 2, "wrong",
    [{ kind: "case", id: "case", version: 2, sealed: newCase }], event), Problem);
  connection.rotation.stageRotation(actor, vault, 1, 2, stageKeyDigest,
    [{ kind: "case", id: "case", version: 2, sealed: newCase },
      { kind: "revision", id: "case", version: 1, sealed: newRevision },
      { kind: "coverage", id: vault, version: 1, sealed: newCoverage }], event);
  connection.db.close();

  connection = open(true);
  assert.throws(() => connection.rotation.finishRotation(actor, vault, 1, 2, stageKeyDigest, event),
    /interrupted before commit/);
  assert.deepEqual({ ...connection.db.prepare("SELECT generation, held FROM test_key_state WHERE vault = ?")
    .get(vault) }, { generation: 1, held: 1 });
  assert.equal(connection.db.prepare("SELECT envelope FROM shared_vault_items WHERE vault = ?")
    .get(vault)?.envelope, JSON.stringify(oldItem));
  assert.equal(connection.db.prepare("SELECT sealed FROM shared_incident_history WHERE vault = ?")
    .get(vault)?.sealed, JSON.stringify(oldCase));
  assert.equal(connection.db.prepare("SELECT sealed FROM shared_incident_revisions WHERE vault = ?")
    .get(vault)?.sealed, JSON.stringify(oldRevision));
  assert.equal(connection.db.prepare("SELECT sealed FROM shared_breach_coverage WHERE vault = ?")
    .get(vault)?.sealed, JSON.stringify(oldCoverage));
  connection.db.close();

  connection = open();
  assert.throws(() => connection.rotation.finishRotation(actor, vault, 1, 2, "wrong", event), Problem);
  assert.equal(connection.rotation.finishRotation(actor, vault, 1, 2, stageKeyDigest, event), 2);
  assert.deepEqual({ ...connection.db.prepare("SELECT generation, held FROM test_key_state WHERE vault = ?")
    .get(vault) }, { generation: 2, held: 0 });
  assert.equal(connection.db.prepare("SELECT envelope FROM shared_vault_items WHERE vault = ?")
    .get(vault)?.envelope, JSON.stringify(newItem));
  assert.equal(connection.db.prepare("SELECT sealed FROM shared_incident_history WHERE vault = ?")
    .get(vault)?.sealed, JSON.stringify(newCase));
  assert.equal(connection.db.prepare("SELECT sealed FROM shared_incident_revisions WHERE vault = ?")
    .get(vault)?.sealed, JSON.stringify(newRevision));
  assert.equal(connection.db.prepare("SELECT sealed FROM shared_breach_coverage WHERE vault = ?")
    .get(vault)?.sealed, JSON.stringify(newCoverage));
  assert.equal(connection.db.prepare("SELECT COUNT(*) AS total FROM shared_rotation_rows")
    .get()?.total, 0);
  connection.db.close();
});

test("an existing staged rotation table upgrades without losing pending rows", () => {
  const db = new DatabaseSync(":memory:");
  try {
    db.exec(`CREATE TABLE shared_rotation_rows (
      destination TEXT NOT NULL, vault TEXT NOT NULL, epoch INTEGER NOT NULL,
      kind TEXT NOT NULL CHECK (kind IN ('item', 'case', 'revision')),
      id TEXT NOT NULL, version INTEGER NOT NULL, old_digest TEXT NOT NULL,
      sealed TEXT NOT NULL, PRIMARY KEY (destination, vault, epoch, kind, id, version)
    ) STRICT;
    INSERT INTO shared_rotation_rows VALUES ('shared', 'vault', 2, 'item', 'item', 1, 'old', 'pending');
    CREATE TABLE shared_breach_coverage (
      destination TEXT NOT NULL, vault TEXT NOT NULL, id TEXT NOT NULL,
      version INTEGER NOT NULL, sealed TEXT NOT NULL,
      PRIMARY KEY (destination, vault)
    ) STRICT;
    INSERT INTO shared_breach_coverage VALUES ('shared', 'vault', 'vault', 1, 'old-ciphertext');`);
    initializeStagedSharedRotation(db);
    assert.equal(db.prepare("SELECT sealed FROM shared_rotation_rows WHERE id = 'item'").get()?.sealed, "pending");
    assert.deepEqual({ ...db.prepare("SELECT version, sealed, inventory_digest FROM shared_breach_coverage").get() },
      { version: 1, sealed: "old-ciphertext", inventory_digest: null });
    db.prepare("INSERT INTO shared_rotation_rows VALUES ('shared', 'vault', 2, 'coverage', 'vault', 1, 'old', 'pending')")
      .run();
    assert.equal(db.prepare("SELECT COUNT(*) AS total FROM shared_rotation_rows").get()?.total, 2);
    initializeStagedSharedRotation(db);
    assert.equal(db.prepare("SELECT COUNT(*) AS total FROM shared_rotation_rows").get()?.total, 2);
  } finally {
    db.close();
  }
});
