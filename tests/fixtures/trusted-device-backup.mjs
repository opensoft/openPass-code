import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { unsealBackup } from "../../src/human-vault/backup-envelope.ts";
import { RestoreHoldError } from "../../src/human-vault/restore-hold.ts";
import { openHumanVault } from "../../src/human-vault/store.ts";
import { createVaultBackup, releaseVaultRestore, restoreVaultBackup } from "../../src/human-vault/vault-backup.ts";

function registrations(path) {
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    return db.prepare("SELECT record, used FROM vault_trusted_devices").all();
  } finally {
    db.close();
  }
}

function fieldNames(record) {
  return Object.keys(record).sort((left, right) => left.localeCompare(right, "en"));
}

// Inspect an actual, successfully used enrollment. The audit may retain the
// opaque device ID, but none of the reusable device envelope may be exported.
function enrollmentFields(record) {
  const stored = JSON.parse(record);
  assert.deepEqual(fieldNames(stored), ["pair", "signature", "wrap"]);
  const { pair, signature, wrap } = stored;
  assert.deepEqual(fieldNames(pair), ["agreement", "expires", "id", "label", "scope", "signing", "ticket"]);
  assert.deepEqual(fieldNames(wrap), ["data", "ephemeral", "iv"]);
  return [pair.label, pair.scope, pair.signing, pair.agreement, pair.ticket, signature, wrap.ephemeral, wrap.iv, wrap.data];
}

export async function restoreWithoutDeviceTrust(directory, secret, password) {
  const source = join(directory, "vault.sqlite");
  const archive = join(directory, "snapshot.opb");
  const snapshot = join(directory, "inspect.sqlite");
  const restored = join(directory, "restored.sqlite");
  const original = registrations(source);
  assert.equal(original.length, 1);
  assert.ok(Number.isFinite(original[0].used));
  const fields = enrollmentFields(original[0].record);
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072 });
  const { sha256 } = await createVaultBackup(source, archive, publicKey);
  const bytes = await readFile(archive);
  assert.equal(createHash("sha256").update(bytes).digest("hex"), sha256);
  await unsealBackup(archive, snapshot, privateKey, sha256);
  assert.equal(registrations(snapshot).length, 0);
  const receipt = await restoreVaultBackup(archive, restored, privateKey, sha256);
  assert.equal(receipt.hold, "pending");
  assert.equal(receipt.retired.travelHolds, 1);
  assert.equal(receipt.retired.rotationGenerations, 1);
  assert.throws(() => openHumanVault(restored), RestoreHoldError);
  assert.equal(registrations(restored).length, 0);

  // Search the underlying pages too, including space formerly occupied by a row.
  for (const content of [bytes, await readFile(snapshot), await readFile(restored)]) {
    for (const marker of [...fields, secret, password]) {
      assert.equal(content.includes(marker), false, "Credential material copied into backup or restore");
    }
  }
  assert.equal((await releaseVaultRestore(restored, sha256)).hold, "released");
  const live = registrations(source);
  assert.equal(live.length, 1);
  assert.ok(live[0].record === original[0].record, "Backup changed the original device registration");
  return restored;
}
