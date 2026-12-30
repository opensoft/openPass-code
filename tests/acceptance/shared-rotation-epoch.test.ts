import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { householdVaults } from "../../src/human-vault/household-vaults.ts";
import { initializeSharedVaultKeyState } from "../../src/human-vault/shared-vaults.ts";

test("older shared-vault stores acquire a monotonic removal epoch", () => {
  const db = new DatabaseSync(":memory:");
  try {
    db.exec(`
      CREATE TABLE shared_vaults (id TEXT PRIMARY KEY) STRICT;
      CREATE TABLE shared_vault_members (vault TEXT NOT NULL, subject TEXT NOT NULL) STRICT;
      CREATE TABLE shared_vault_key_state (
        vault TEXT PRIMARY KEY, generation INTEGER NOT NULL, rotation_required INTEGER NOT NULL
      ) STRICT;
      INSERT INTO shared_vaults VALUES ('shared');
      INSERT INTO shared_vault_key_state VALUES ('shared', 2, 1);
    `);
    initializeSharedVaultKeyState(db);
    const epoch = () => Number(db.prepare("SELECT epoch FROM shared_vault_key_state WHERE vault = 'shared'").get()?.epoch);
    assert.equal(epoch(), 0);
    db.prepare("UPDATE shared_vault_key_state SET rotation_required = 1 WHERE vault = 'shared'").run();
    assert.equal(epoch(), 1);
    db.prepare("UPDATE shared_vault_key_state SET rotation_required = 1 WHERE vault = 'shared'").run();
    assert.equal(epoch(), 2);
    db.prepare("UPDATE shared_vault_key_state SET rotation_required = 0 WHERE vault = 'shared'").run();
    assert.equal(epoch(), 2);
  } finally {
    db.close();
  }
});

test("older Family vault stores invalidate a prepared rotation after each removal", () => {
  const db = new DatabaseSync(":memory:");
  try {
    db.exec(`
      CREATE TABLE household_vaults (
        id TEXT PRIMARY KEY, issuer TEXT NOT NULL, tenant TEXT NOT NULL, family TEXT NOT NULL,
        group_id TEXT NOT NULL, creator TEXT NOT NULL, key TEXT NOT NULL,
        generation INTEGER NOT NULL, held INTEGER NOT NULL
      ) STRICT;
      INSERT INTO household_vaults VALUES ('family', 'issuer', 'tenant', 'household', 'shared', 'manager', '{}', 1, 1);
    `);
    householdVaults(db, () => undefined, () => {}, operation => operation());
    const epoch = () => Number(db.prepare("SELECT epoch FROM household_vaults WHERE id = 'family'").get()?.epoch);
    assert.equal(epoch(), 0);
    db.prepare("UPDATE household_vaults SET held = 1 WHERE id = 'family'").run();
    assert.equal(epoch(), 1);
    db.prepare("UPDATE household_vaults SET held = 1 WHERE id = 'family'").run();
    assert.equal(epoch(), 2);
    db.prepare("UPDATE household_vaults SET held = 0 WHERE id = 'family'").run();
    assert.equal(epoch(), 2);
  } finally {
    db.close();
  }
});
