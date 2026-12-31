import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { rekeyIncidentVault } from "../../../../src/human-vault/incident-rekey.ts";
import { createVaultBackup, releaseVaultRestore, restoreVaultBackup } from "../../../../src/human-vault/vault-backup.ts";
import { openHumanVault } from "../../../../src/human-vault/store.ts";
import { beginProgress, emptyProgressLedger } from "../../../../src/human-vault/mobile/security-fixes/progress.ts";

const cryptoClient = await import(new URL("../../../../src/human-vault/web/crypto.mjs", import.meta.url).href);
const owner = { issuer: "https://issuer.example.test", tenant: "qa", subject: "owner" };
const stranger = { ...owner, subject: "stranger" };

test("T002 sealed progress survives restart and incident rekey, with owner and revision checks", async t => {
  const directory = await mkdtemp(join(tmpdir(), "openpass-security-progress-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, "vault.sqlite");
  const vault = randomUUID();
  const passphrase = "disposable original passphrase";
  const replacement = "disposable replacement passphrase";
  const { key, ...wrap } = await cryptoClient.createKey(vault, passphrase);
  const progress = beginProgress(emptyProgressLedger(), 1, "operation-a",
    { vaultId: vault, id: randomUUID(), revision: 1 });
  const store = openHumanVault(path);
  store.createVault(owner, vault, wrap, randomUUID());
  assert.equal(store.readSecurityProgress(owner, vault, randomUUID()), null);
  const sealed = await cryptoClient.sealSecurityProgress(key, vault, 1, progress);
  assert.deepEqual(store.writeSecurityProgress(owner, vault, 0, sealed, randomUUID()), { version: 1 });
  assert.throws(() => store.writeSecurityProgress(owner, vault, 0, sealed, randomUUID()), { status: 409 });
  assert.throws(() => store.readSecurityProgress(stranger, vault, randomUUID()), { status: 403 });
  assert.throws(() => store.writeSecurityProgress(stranger, vault, 1, sealed, randomUUID()), { status: 403 });
  store.close();

  const reopened = openHumanVault(path);
  const saved = reopened.readSecurityProgress(owner, vault, randomUUID());
  assert.ok(saved);
  assert.deepEqual(await cryptoClient.openSecurityProgress(key, vault, saved), progress);
  await assert.rejects(cryptoClient.openSecurityProgress(key, randomUUID(), saved));
  await assert.rejects(cryptoClient.openSecurityProgress(key, vault, { ...saved, version: 2 }));
  reopened.close();

  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072 });
  const archive = join(directory, "vault.opb");
  const restoredPath = join(directory, "restored.sqlite");
  const { sha256 } = await createVaultBackup(path, archive, publicKey);
  await restoreVaultBackup(archive, restoredPath, privateKey, sha256);
  await releaseVaultRestore(restoredPath, sha256);
  const restored = openHumanVault(restoredPath);
  try {
    const recovered = restored.readSecurityProgress(owner, vault, randomUUID());
    assert.ok(recovered);
    assert.deepEqual(await cryptoClient.openSecurityProgress(key, vault, recovered), progress);
  } finally { restored.close(); }

  const raw = new DatabaseSync(path);
  try {
    const stored = raw.prepare("SELECT sealed FROM vault_security_progress WHERE vault = ?").get(vault);
    assert.ok(stored);
    assert.equal(JSON.stringify(stored).includes("operation-a"), false);
    await rekeyIncidentVault(raw, { vault, previousPassphrase: passphrase, replacementPassphrase: replacement }, Date.now());
  } finally { raw.close(); }

  const rotated = openHumanVault(path);
  try {
    const newKey = await cryptoClient.unlockKey(vault, rotated.getVault(owner)!.key, replacement);
    const current = rotated.readSecurityProgress(owner, vault, randomUUID());
    assert.ok(current);
    assert.deepEqual(await cryptoClient.openSecurityProgress(newKey, vault, current), progress);
    await assert.rejects(cryptoClient.openSecurityProgress(key, vault, current));
  } finally { rotated.close(); }
});

test("T002 refuses sensitive or malformed progress fields before sealing", async () => {
  const vault = randomUUID();
  const { key } = await cryptoClient.createKey(vault, "disposable test passphrase");
  assert.throws(() => cryptoClient.sealSecurityProgress(key, vault, 1,
    { operations: [], retiredScopes: [], password: "must not persist" }));
  assert.throws(() => cryptoClient.sealSecurityProgress(key, vault, 1,
    { operations: [{ operationId: "x", password: "must not persist" }], retiredScopes: [] }));
});
