import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test, type TestContext } from "node:test";
import { Problem } from "../../src/api/problems.ts";
import { rekeyIncidentVault } from "../../src/human-vault/incident-rekey.ts";
import { openHumanVault } from "../../src/human-vault/store.ts";
import { createVaultBackup, releaseVaultRestore, restoreVaultBackup } from "../../src/human-vault/vault-backup.ts";

const { createKey, importVaultKey, openAttachment, openPassword, openUpgradePending,
  sealAttachment, sealLogin, sealUpgradePending, unlockKey } = await import(
  new URL("../../src/human-vault/web/crypto.mjs", import.meta.url).href);

const { bindApprovedUpgradeBatch, prepareApprovedUpgradeAttempt } = await import(
  new URL("../../src/human-vault/web/automatic-upgrades.mjs", import.meta.url).href);

const target = { id: "login-1", version: 3, account: "owner@example.test",
  origin: "https://example.test", adapterId: "synthetic-site", adapterVersion: "2" };
const passwords = { previousPassword: "old-synthetic-secret", candidatePassword: "new-synthetic-secret-123" };
const newKey = async () => importVaultKey(crypto.getRandomValues(new Uint8Array(32)));
const actor = { issuer: "https://fixture.invalid", tenant: "fixture", subject: "owner" };
const outsider = { ...actor, subject: "outsider" };
const refused = (error: unknown) => error instanceof Problem && error.status === 403;
const conflict = (error: unknown) => error instanceof Problem && error.status === 409;

async function promotionStore(t: TestContext) {
  const folder = await mkdtemp(join(tmpdir(), "openpass-upgrade-promotion-"));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const vault = randomUUID();
  const { key, ...wrap } = await createKey(vault, "fixture-passphrase-0123456789");
  const store = openHumanVault(join(folder, "vault.sqlite"));
  store.createVault(actor, vault, wrap, randomUUID());
  return { store, vault, key };
}

test("pending upgrade encrypts both passwords and its account, origin and stage across serialization", async () => {
  const key = await newKey();
  const sealed = await sealUpgradePending(key, "vault-1", target, passwords);
  const stored = JSON.stringify(sealed);
  for (const value of [...Object.values(passwords), target.account, target.origin, "prepared"]) {
    assert.equal(stored.includes(value), false);
  }
  assert.deepEqual(await openUpgradePending(key, "vault-1", target.id, JSON.parse(stored)),
    { format: "openpass-upgrade-pending-v1", target, ...passwords, stage: "prepared" });

  const uncertain = await sealUpgradePending(key, "vault-1", target,
    { ...passwords, stage: "submitted-unverified" });
  assert.equal((await openUpgradePending(key, "vault-1", target.id, uncertain)).stage, "submitted-unverified");
});

test("pending upgrade refuses the wrong vault, item, key and changed ciphertext", async () => {
  const key = await newKey();
  const sealed = await sealUpgradePending(key, "vault-1", target, passwords);
  await assert.rejects(openUpgradePending(key, "vault-2", target.id, sealed));
  await assert.rejects(openUpgradePending(key, "vault-1", "login-2", sealed));
  await assert.rejects(openUpgradePending(await newKey(), "vault-1", target.id, sealed));
  const changed = { ...sealed, data: (sealed.data.startsWith("A") ? "B" : "A") + sealed.data.slice(1) };
  await assert.rejects(openUpgradePending(key, "vault-1", target.id, changed));
});

test("pending upgrade refuses invalid target, stage and passwords before storage", async () => {
  const key = await newKey();
  for (const [bound, values] of [
    [{ ...target, origin: "https://example.test/path" }, passwords],
    [{ ...target, origin: "http://example.test" }, passwords],
    [{ ...target, version: 0 }, passwords],
    [target, { ...passwords, stage: "accepted" }],
    [target, { ...passwords, candidatePassword: passwords.previousPassword }],
  ] as const) {
    assert.throws(() => sealUpgradePending(key, "vault-1", bound, values), TypeError);
  }
});

test("sealed pending upgrade survives service restart, rejects overlap and stays owner scoped", async t => {
  const folder = await mkdtemp(join(tmpdir(), "openpass-upgrade-pending-"));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const path = join(folder, "vault.sqlite");
  const vault = randomUUID();
  const item = randomUUID();
  const bound = { ...target, id: item };
  const passphrase = "fixture-passphrase-0123456789";
  const { key, ...wrap } = await createKey(vault, passphrase);
  const stored = openHumanVault(path);
  let attempt: string;
  let sealed: { iv: string; data: string };
  try {
    stored.createVault(actor, vault, wrap, randomUUID());
    const login = await sealLogin(key, vault, item, 1, {
      title: "Synthetic", username: bound.account, website: bound.origin, password: passwords.previousPassword,
    });
    stored.put(actor, vault, item, 0, login, undefined, randomUUID());
    sealed = await sealUpgradePending(key, vault, bound, passwords);
    assert.throws(() => stored.beginUpgrade(actor, vault, item, 2, sealed, randomUUID()), conflict);
    assert.throws(() => stored.beginUpgrade(outsider, vault, item, 1, sealed, randomUUID()), refused);
    const started = stored.beginUpgrade(actor, vault, item, 1, sealed, randomUUID());
    attempt = started.attempt;
    assert.equal(started.stateVersion, 1);
    assert.throws(() => stored.beginUpgrade(actor, vault, item, 1, sealed, randomUUID()), conflict);
    assert.throws(() => stored.replaceUpgrade(actor, vault, randomUUID(), 1, sealed, randomUUID()), conflict);
    const uncertain = await sealUpgradePending(key, vault, bound, { ...passwords, stage: "submitted-unverified" });
    assert.deepEqual(stored.replaceUpgrade(actor, vault, attempt, 1, uncertain, randomUUID()), { stateVersion: 2 });
    assert.throws(() => stored.replaceUpgrade(actor, vault, attempt, 1, sealed, randomUUID()), conflict);
  } finally {
    stored.close();
  }

  const bytes = await readFile(path);
  for (const secret of Object.values(passwords)) assert.equal(bytes.includes(secret), false);
  const resumed = openHumanVault(path);
  try {
    assert.throws(() => resumed.pendingUpgrade(outsider, vault, randomUUID()), refused);
    const record = resumed.pendingUpgrade(actor, vault, randomUUID());
    assert.equal(record?.attempt, attempt!);
    assert.equal(record?.item, item);
    assert.equal(record?.expectedVersion, 1);
    assert.equal(record?.stateVersion, 2);
    assert.equal(record?.requiresVerification, false);
    assert.equal((await openUpgradePending(key, vault, item, record!.sealed)).stage, "submitted-unverified");
    assert.throws(() => resumed.retireUpgrade(actor, vault, randomUUID(), 2, randomUUID()), conflict);
    assert.throws(() => resumed.retireUpgrade(actor, vault, attempt!, 1, randomUUID()), conflict);
    resumed.retireUpgrade(actor, vault, attempt!, 2, randomUUID());
    assert.equal(resumed.pendingUpgrade(actor, vault, randomUUID()), null);
  } finally {
    resumed.close();
  }
});

test("promotion atomically replaces the client-submitted item and retires only its current pending attempt", async t => {
  const { store, vault, key } = await promotionStore(t);
  const item = randomUUID();
  try {
    const login = { title: "Synthetic", username: target.account, website: target.origin,
      password: passwords.previousPassword };
    store.put(actor, vault, item, 0, await sealLogin(key, vault, item, 1, login), undefined, randomUUID());
    const pending = store.beginUpgrade(actor, vault, item, 1,
      await sealUpgradePending(key, vault, { ...target, id: item, version: 1 }, passwords), randomUUID());
    const replacement = await sealLogin(key, vault, item, 2,
      { ...login, password: passwords.candidatePassword });
    const commit = (attempt: string, stateVersion: number, expectedVersion = 1) =>
      store.promoteUpgrade(actor, vault, attempt, stateVersion,
        { item, expectedVersion, envelope: replacement }, randomUUID());
    assert.throws(() => commit(randomUUID(), 1), conflict);
    assert.throws(() => commit(pending.attempt, 2), conflict);
    assert.throws(() => commit(pending.attempt, 1, 2), conflict);
    assert.throws(() => store.promoteUpgrade(outsider, vault, pending.attempt, 1,
      { item, expectedVersion: 1, envelope: replacement }, randomUUID()), refused);
    assert.equal(store.pendingUpgrade(actor, vault, randomUUID())?.attempt, pending.attempt);
    assert.equal(await openPassword(key, vault, item, store.history(actor, vault, item)[0]!), passwords.previousPassword);
    assert.deepEqual(commit(pending.attempt, 1), { version: 2 });
    assert.equal(store.pendingUpgrade(actor, vault, randomUUID()), null);
    assert.equal(await openPassword(key, vault, item, store.history(actor, vault, item)[0]!), passwords.candidatePassword);
    assert.throws(() => commit(pending.attempt, 1), conflict);
  } finally { store.close(); }
});

test("a concurrent item edit or archive blocks promotion and keeps pending recovery", async t => {
  const { store, vault, key } = await promotionStore(t);
  try {
    for (const change of ["edit", "archive"] as const) {
      const item = randomUUID();
      const login = { title: "Synthetic", username: target.account, website: target.origin,
        password: passwords.previousPassword };
      store.put(actor, vault, item, 0, await sealLogin(key, vault, item, 1, login), undefined, randomUUID());
      const pending = store.beginUpgrade(actor, vault, item, 1,
        await sealUpgradePending(key, vault, { ...target, id: item, version: 1 }, passwords), randomUUID());
      if (change === "edit") store.put(actor, vault, item, 1,
        await sealLogin(key, vault, item, 2, login), undefined, randomUUID());
      else store.setArchive(actor, vault, item, 1, true, randomUUID());
      const replacement = await sealLogin(key, vault, item, 2,
        { ...login, password: passwords.candidatePassword });
      assert.throws(() => store.promoteUpgrade(actor, vault, pending.attempt, 1,
        { item, expectedVersion: 1, envelope: replacement }, randomUUID()), conflict);
      assert.equal(store.pendingUpgrade(actor, vault, randomUUID())?.attempt, pending.attempt);
      store.retireUpgrade(actor, vault, pending.attempt, 1, randomUUID());
    }
  } finally { store.close(); }
});

test("promotion refuses to drop an attached file and accepts a re-encrypted next revision", async t => {
  const { store, vault, key } = await promotionStore(t);
  const item = randomUUID();
  try {
    const login = { title: "Synthetic", username: target.account, website: target.origin,
      password: passwords.previousPassword };
    const file = { name: "fixture.txt", data: new TextEncoder().encode("synthetic attachment") };
    store.put(actor, vault, item, 0, await sealLogin(key, vault, item, 1, login),
      await sealAttachment(key, vault, item, 1, file), randomUUID());
    const pending = store.beginUpgrade(actor, vault, item, 1,
      await sealUpgradePending(key, vault, { ...target, id: item, version: 1 }, passwords), randomUUID());
    const replacement = await sealLogin(key, vault, item, 2,
      { ...login, password: passwords.candidatePassword });
    assert.throws(() => store.promoteUpgrade(actor, vault, pending.attempt, 1,
      { item, expectedVersion: 1, envelope: replacement }, randomUUID()), conflict);
    assert.equal(store.pendingUpgrade(actor, vault, randomUUID())?.attempt, pending.attempt);
    const nextFile = await sealAttachment(key, vault, item, 2, file);
    assert.deepEqual(store.promoteUpgrade(actor, vault, pending.attempt, 1,
      { item, expectedVersion: 1, envelope: replacement, attachment: nextFile }, randomUUID()), { version: 2 });
    assert.deepEqual(await openAttachment(key, vault, item, 2,
      store.readAttachment(actor, vault, item, 2)), file);
  } finally { store.close(); }
});

test("incident data-key rotation keeps pending recovery decryptable only with the replacement key", async t => {
  const folder = await mkdtemp(join(tmpdir(), "openpass-upgrade-rekey-"));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const path = join(folder, "vault.sqlite");
  const vault = randomUUID();
  const item = randomUUID();
  const bound = { ...target, id: item };
  const previousPassphrase = "previous-passphrase-0123456789";
  const replacementPassphrase = "replacement-passphrase-0123456789";
  const { key, ...wrap } = await createKey(vault, previousPassphrase);
  const stored = openHumanVault(path);
  try {
    stored.createVault(actor, vault, wrap, randomUUID());
    stored.put(actor, vault, item, 0, await sealLogin(key, vault, item, 1, {
      title: "Synthetic", username: bound.account, website: bound.origin, password: passwords.previousPassword,
    }), undefined, randomUUID());
    stored.beginUpgrade(actor, vault, item, 1, await sealUpgradePending(key, vault, bound, passwords), randomUUID());
  } finally {
    stored.close();
  }
  const database = new DatabaseSync(path);
  try {
    await rekeyIncidentVault(database, { vault, previousPassphrase, replacementPassphrase }, Date.now());
  } finally {
    database.close();
  }
  const rotated = openHumanVault(path);
  try {
    const record = rotated.pendingUpgrade(actor, vault, randomUUID())!;
    assert.equal(record.requiresVerification, true);
    assert.ok(record.stateVersion > 1);
    assert.throws(() => rotated.replaceUpgrade(actor, vault, record.attempt, 1, record.sealed, randomUUID()), conflict);
    await assert.rejects(openUpgradePending(key, vault, item, record.sealed));
    const newKey = await unlockKey(vault, rotated.getVault(actor)!.key, replacementPassphrase);
    assert.deepEqual(await openUpgradePending(newKey, vault, item, record.sealed),
      { format: "openpass-upgrade-pending-v1", target: bound, ...passwords, stage: "prepared" });
  } finally {
    rotated.close();
  }
});

test("restoring a snapshot preserves pending ciphertext but requires site outcome verification", async t => {
  const folder = await mkdtemp(join(tmpdir(), "openpass-upgrade-restore-"));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const sourcePath = join(folder, "source.sqlite");
  const backupPath = join(folder, "source.opb");
  const restoredPath = join(folder, "restored.sqlite");
  const vault = randomUUID();
  const item = randomUUID();
  const bound = { ...target, id: item };
  const { key, ...wrap } = await createKey(vault, "fixture-passphrase-0123456789");
  const source = openHumanVault(sourcePath);
  try {
    source.createVault(actor, vault, wrap, randomUUID());
    source.put(actor, vault, item, 0, await sealLogin(key, vault, item, 1, {
      title: "Synthetic", username: bound.account, website: bound.origin, password: passwords.previousPassword,
    }), undefined, randomUUID());
    source.beginUpgrade(actor, vault, item, 1, await sealUpgradePending(key, vault, bound, passwords), randomUUID());
  } finally {
    source.close();
  }
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072 });
  const { sha256 } = await createVaultBackup(sourcePath, backupPath, publicKey);
  await restoreVaultBackup(backupPath, restoredPath, privateKey, sha256);
  await releaseVaultRestore(restoredPath, sha256);
  const restored = openHumanVault(restoredPath);
  try {
    const record = restored.pendingUpgrade(actor, vault, randomUUID())!;
    assert.equal(record.requiresVerification, true);
    assert.ok(record.stateVersion > 1);
    assert.throws(() => restored.replaceUpgrade(actor, vault, record.attempt, 1, record.sealed, randomUUID()), conflict);
    assert.equal((await openUpgradePending(key, vault, item, record.sealed)).candidatePassword,
      passwords.candidatePassword);
  } finally {
    restored.close();
  }
});

test("prepared approved attempt reaches the real pending store before a site callback", async t => {
  const { store, vault, key } = await promotionStore(t);
  try {
    const item = randomUUID();
    const currentPassword = "fixture-current-password";
    const account = "owner@example.test";
    const website = "https://example.test/account";
    const envelope = await sealLogin(key, vault, item, 1,
      { title: "Synthetic", username: account, website, password: currentPassword });
    store.put(actor, vault, item, 0, envelope, undefined, randomUUID());
    const entry = { id: item, version: 1, envelope, archived: false,
      summary: { type: "login", title: "Synthetic", username: account, website } };
    const adapter = { id: "synthetic-site", version: "1", origin: "https://example.test",
      passwordRules: { minimumLength: 16, maximumLength: 24,
        allowedCharacters: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        requiredGroups: ["abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"] } };
    const batch = bindApprovedUpgradeBatch(vault, [entry], [item],
      new Map([[adapter.origin, adapter]]));
    let called = false;
    const result = await prepareApprovedUpgradeAttempt({
      batch, id: item, entry, vaultId: vault, adapter,
      currentOrigin: adapter.origin, key, active: () => true,
      begin: async ({ item: selected, expectedVersion, sealed }: any) =>
        store.beginUpgrade(actor, vault, selected, expectedVersion, sealed, randomUUID()),
      proceed: async ({ attempt, candidatePassword, previousPassword }: any) => {
        called = true;
        const pending = store.pendingUpgrade(actor, vault, randomUUID());
        assert.equal(pending?.attempt, attempt);
        assert.equal(pending?.stateVersion, 1);
        assert.equal(pending?.expectedVersion, 1);
        assert.equal(previousPassword, currentPassword);
        assert.equal(candidatePassword.length, 24);
        const opened = await openUpgradePending(key, vault, item, pending!.sealed);
        assert.equal(opened.previousPassword, currentPassword);
        assert.equal(opened.candidatePassword, candidatePassword);
        assert.equal(JSON.stringify(pending).includes(candidatePassword), false);
      },
    });
    assert.equal(called, true);
    assert.equal(result.item, item);
    assert.equal(store.pendingUpgrade(actor, vault, randomUUID())?.attempt, result.attempt);
    assert.equal(store.latest(actor, vault).find(row => row.id === item)?.version, 1);

    store.retireUpgrade(actor, vault, result.attempt, result.stateVersion, randomUUID());
    called = false;
    await assert.rejects(prepareApprovedUpgradeAttempt({
      batch, id: item, entry, vaultId: vault, adapter,
      currentOrigin: adapter.origin, key, active: () => true,
      begin: async ({ item: selected, expectedVersion, sealed }: any) => {
        store.beginUpgrade(actor, vault, selected, expectedVersion, sealed, randomUUID());
        throw new Error("pending reply lost");
      },
      proceed: async () => { called = true; },
    }), /pending reply lost/);
    assert.equal(called, false);
    assert.ok(store.pendingUpgrade(actor, vault, randomUUID()));
    assert.equal(store.latest(actor, vault).find(row => row.id === item)?.version, 1);
  } finally {
    store.close();
  }
});
