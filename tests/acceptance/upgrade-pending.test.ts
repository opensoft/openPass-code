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

const { createKey, importVaultKey, openAttachment, openItemSecret, openPassword, openUpgradePending,
  sealAttachment, sealItem, sealLogin, sealUpgradePending, unlockKey } = await import(
  new URL("../../src/human-vault/web/crypto.mjs", import.meta.url).href);

const { bindApprovedUpgradeBatch, executeApprovedUpgradeAttempt, linkedUpgradeCode, prepareApprovedUpgradeAttempt,
  reviewPendingUpgrade } = await import(
  new URL("../../src/human-vault/web/automatic-upgrades.mjs", import.meta.url).href);
const { prepareExport, prepareImport, readMigrationFile } = await import(
  new URL("../../src/human-vault/web/migration.mjs", import.meta.url).href);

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

async function executionFixture(t: TestContext, withAttachment = false) {
  const { store, vault, key } = await promotionStore(t);
  const item = randomUUID();
  const account = "owner@example.test";
  const origin = "https://example.test";
  const oldPassword = "fixture-current-password";
  const website = `${origin}/account`;
  const envelope = await sealLogin(key, vault, item, 1,
    { title: "Synthetic", username: account, website, password: oldPassword });
  const file = { name: "fixture.txt", data: new TextEncoder().encode("synthetic attachment") };
  store.put(actor, vault, item, 0, envelope,
    withAttachment ? await sealAttachment(key, vault, item, 1, file) : undefined, randomUUID());
  const adapter = { id: "synthetic-site", version: "1", origin,
    passwordRules: { minimumLength: 16, maximumLength: 24,
      allowedCharacters: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
      requiredGroups: ["abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"] } };
  const entry = { id: item, version: 1, envelope, archived: false, hasAttachment: withAttachment,
    summary: { type: "login", title: "Synthetic", username: account, website } };
  const batch = bindApprovedUpgradeBatch(vault, [entry], [item], new Map([[origin, adapter]]));
  const readEntry = async () => {
    const current = store.latest(actor, vault).find(row => row.id === item);
    return current ? { ...current, summary: entry.summary } : null;
  };
  const operations = {
    batch, id: item, entry, vaultId: vault, adapter, currentOrigin: origin, key,
    active: () => true, readEntry,
    readPending: async () => store.pendingUpgrade(actor, vault, randomUUID()),
    readAttachment: async (selected: string, version: number) =>
      store.readAttachment(actor, vault, selected, version),
    begin: async ({ item: selected, expectedVersion, sealed }: any) =>
      store.beginUpgrade(actor, vault, selected, expectedVersion, sealed, randomUUID()),
    replace: async ({ attempt, expectedStateVersion, sealed }: any) =>
      store.replaceUpgrade(actor, vault, attempt, expectedStateVersion, sealed, randomUUID()),
    promote: async ({ attempt, expectedStateVersion, item: selected, expectedVersion,
      envelope: replacement, attachment }: any) =>
      store.promoteUpgrade(actor, vault, attempt, expectedStateVersion,
        { item: selected, expectedVersion, envelope: replacement, attachment }, randomUUID()),
  };
  return { store, vault, key, item, account, origin, oldPassword, entry, file, operations };
}

const otpSetup = { setupKey: "JBSWY3DPEHPK3PXP", algorithm: "SHA-1", digits: "6", period: "30" };

async function linkedCodeFixture(t: TestContext) {
  const fixture = await executionFixture(t);
  const { store, vault, key, item, account, origin } = fixture;
  const codeItemId = randomUUID();
  const link = { linkedLoginId: item, linkedAccount: account, linkedOrigin: origin };
  const envelope = await sealItem(key, vault, codeItemId, 1, {
    summary: { type: "one-time-code", title: "Explicitly linked synthetic code" },
    secret: { ...otpSetup, ...link },
  });
  store.put(actor, vault, codeItemId, 0, envelope, undefined, randomUUID());
  const readEntry = async (id: string) => store.latest(actor, vault).find(row => row.id === id) ?? null;
  const bound = { ...target, id: item, version: 1, account, origin };
  return { ...fixture, codeItemId, link, envelope, readEntry, bound };
}

test("one-time-code link is encrypted, exact, and old unlinked items remain valid", async t => {
  const { store, vault, key, codeItemId, envelope, link } = await linkedCodeFixture(t);
  try {
    const persisted = JSON.stringify(store.latest(actor, vault).find(row => row.id === codeItemId));
    for (const value of [otpSetup.setupKey, link.linkedAccount, link.linkedOrigin, link.linkedLoginId]) {
      assert.equal(persisted.includes(value), false);
    }
    assert.deepEqual(await openItemSecret(key, vault, codeItemId,
      { version: 1, envelope }, "one-time-code"), { ...otpSetup, ...link });
    const legacy = await sealItem(key, vault, randomUUID(), 1,
      { summary: { type: "one-time-code", title: "Unlinked code" }, secret: otpSetup });
    assert.ok(legacy.secret.data);
    for (const invalid of [
      { linkedLoginId: link.linkedLoginId },
      { ...link, linkedAccount: "" },
      { ...link, linkedOrigin: "http://example.test" },
      { ...link, linkedOrigin: "https://example.test/path" },
    ]) {
      await assert.rejects(sealItem(key, vault, randomUUID(), 1,
        { summary: { type: "one-time-code", title: "Invalid link" },
          secret: { ...otpSetup, ...invalid } }), TypeError);
    }
  } finally { store.close(); }
});

test("migration keeps old codes valid and requires an explicit relink after item IDs change", async () => {
  const key = await newKey();
  const vault = randomUUID();
  const link = { linkedLoginId: randomUUID(), linkedAccount: "owner@example.test",
    linkedOrigin: "https://example.test" };
  const records = [otpSetup, { ...otpSetup, ...link }].map((secret, index) =>
    ({ summary: { type: "one-time-code", title: `Portable code ${index}` }, secret }));
  const file = new File([JSON.stringify({ format: "openpass-vault-migration", version: 1, items: records })],
    "codes.json", { type: "application/json" });
  const source = await readMigrationFile(file);
  const prepared = await prepareImport(key, vault,
    { receipts: [], rows: [], capacity: 2 }, source, () => true);
  assert.deepEqual(prepared!.outcomes, ["imported", "imported"]);
  for (let index = 0; index < 2; index++) {
    const item = prepared!.items[index];
    assert.ok(item);
    const opened = await openItemSecret(key, vault, item.id,
      { version: 1, envelope: item.envelope }, "one-time-code");
    assert.deepEqual(opened, otpSetup);
  }
  const linkedId = randomUUID();
  const linkedEnvelope = await sealItem(key, vault, linkedId, 1, records[1]!);
  const exported = await prepareExport(key, vault,
    [{ id: linkedId, version: 1, envelope: linkedEnvelope, archived: false }], () => true);
  assert.deepEqual(exported!.file.items[0].secret, otpSetup);
});

test("linked code resolves only for the current exact login, account, origin and vault", async t => {
  const { store, vault, key, codeItemId, readEntry, bound } = await linkedCodeFixture(t);
  try {
    const request = { key, vaultId: vault, target: bound, codeItemId, readEntry, active: () => true };
    const code = await linkedUpgradeCode(request);
    assert.match(code!.code, /^\d{6}$/);
    assert.ok(code!.expiresAt > Date.now());
    assert.equal(code!.codeItemVersion, 1);
    for (const changed of [
      { ...bound, id: randomUUID() },
      { ...bound, account: "other@example.test" },
      { ...bound, origin: "https://other.test" },
      { ...bound, version: 2 },
    ]) await assert.rejects(linkedUpgradeCode({ ...request, target: changed }), TypeError);
    await assert.rejects(linkedUpgradeCode({ ...request, vaultId: randomUUID() }));
    await assert.rejects(linkedUpgradeCode({ ...request, active: () => false }), { name: "AbortError" });
    const reads = new Map<string, number>();
    await assert.rejects(linkedUpgradeCode({ ...request, readEntry: async (id: string) => {
      const count = (reads.get(id) ?? 0) + 1;
      reads.set(id, count);
      const row = await readEntry(id);
      return id === codeItemId && count === 2 ? { ...row, version: 2 } : row;
    } }), /changed during generation/);
    store.setArchive(actor, vault, codeItemId, 1, true, randomUUID());
    await assert.rejects(linkedUpgradeCode(request), TypeError);
  } finally { store.close(); }
});

test("a linked code continues only its chosen synthetic account and still needs outcome verification", async t => {
  const { store, vault, key, item, account, origin, oldPassword, entry,
    codeItemId, readEntry, operations } = await linkedCodeFixture(t);
  let documentUrl = `${origin}/settings/password`;
  let candidate = "";
  let sitePassword = oldPassword;
  let responseCalls = 0;
  let codeReads = 0;
  const challengeId = "linked-code-challenge";
  const site = {
    observe: async () => ({ documentUrl, account }),
    checkAccount: async () => ({ verified: true, account }),
    submitChange: async ({ candidatePassword }: any) => {
      candidate = candidatePassword;
      documentUrl = `${origin}/mfa`;
      return { account, challenge: { id: challengeId, method: "code",
        documentUrl, expiresAt: Date.now() + 60_000 } };
    },
    respondToMfa: async ({ code, account: selected, challengeId: received }: any) => {
      responseCalls++;
      assert.match(code, /^\d{6}$/);
      assert.equal(selected, account);
      assert.equal(received, challengeId);
      sitePassword = candidate;
      documentUrl = `${origin}/login`;
      return { accepted: true, account, challengeId };
    },
    verifyOutcome: async ({ candidatePassword }: any) =>
      ({ accepted: candidatePassword === sitePassword, account }),
  };
  try {
    const result = await executeApprovedUpgradeAttempt({ ...operations, site, linkedCodeItemId: codeItemId,
      readEntry: async (id: string) => {
        if (id === codeItemId) codeReads++;
        const row = await readEntry(id);
        return id === item && row ? { ...row, summary: entry.summary } : row;
      } });
    assert.deepEqual(result, { status: "updated", item, version: 2, previousVersion: 1, vaultId: vault, origin, account });
    assert.equal(responseCalls, 1);
    assert.equal(codeReads, 3);
    assert.equal(store.pendingUpgrade(actor, vault, randomUUID()), null);
    assert.equal(JSON.stringify(result).includes(otpSetup.setupKey), false);
    assert.equal(await openPassword(key, vault, item, store.history(actor, vault, item)[0]!), sitePassword);
  } finally { store.close(); }
});

test("synthetic site accepts a change, independent sign-in verifies it, and vault promotion is atomic", async t => {
  const fixture = await executionFixture(t);
  const { store, vault, key, item, account, origin, oldPassword, entry, operations } = fixture;
  let sitePassword = oldPassword;
  const steps: string[] = [];
  const site = {
    observe: async () => ({ documentUrl: `${origin}/settings/password`, account }),
    checkAccount: async ({ account: checked, password }: any) => {
      steps.push("account");
      assert.equal(checked, account);
      assert.equal(password, sitePassword);
      assert.equal((await openUpgradePending(key, vault, item,
        store.pendingUpgrade(actor, vault, randomUUID())!.sealed)).stage, "prepared");
      return { verified: true, account };
    },
    submitChange: async ({ account: checked, previousPassword, candidatePassword }: any) => {
      steps.push("submit");
      assert.equal(checked, account);
      assert.equal(previousPassword, sitePassword);
      assert.equal((await openUpgradePending(key, vault, item,
        store.pendingUpgrade(actor, vault, randomUUID())!.sealed)).stage, "submitted-unverified");
      sitePassword = candidatePassword;
      return { accepted: true, account };
    },
    verifyOutcome: async ({ account: checked, candidatePassword }: any) => {
      steps.push("verify");
      assert.equal(checked, account);
      assert.equal(candidatePassword, sitePassword);
      assert.equal(store.latest(actor, vault).find(row => row.id === item)?.version, 1);
      return { accepted: true, account };
    },
  };
  try {
    const result = await executeApprovedUpgradeAttempt({ ...operations, site });
    assert.deepEqual(steps, ["account", "submit", "verify"]);
    assert.deepEqual(result, { status: "updated", item, version: 2, previousVersion: 1, vaultId: vault, origin, account });
    assert.equal(store.pendingUpgrade(actor, vault, randomUUID()), null);
    assert.equal(await openPassword(key, vault, item, store.history(actor, vault, item)[0]!), sitePassword);
    assert.equal(await openPassword(key, vault, item, store.history(actor, vault, item)[1]!), oldPassword);
    assert.equal(JSON.stringify(result).includes(sitePassword), false);
    assert.equal(store.latest(actor, vault).find(row => row.id === item)?.version, 2);
  } finally { store.close(); }
});

test("uncertain site outcome retains the old login and encrypted pending recovery", async t => {
  const fixture = await executionFixture(t);
  const { store, vault, key, item, account, origin, oldPassword, entry, operations } = fixture;
  let sitePassword = oldPassword;
  const site = {
    observe: async () => ({ documentUrl: `${origin}/settings/password`, account }),
    checkAccount: async () => ({ verified: true, account }),
    submitChange: async ({ candidatePassword }: any) => {
      sitePassword = candidatePassword;
      return { accepted: true, account };
    },
    verifyOutcome: async () => ({ accepted: false, account }),
  };
  try {
    const result = await executeApprovedUpgradeAttempt({ ...operations, site });
    assert.deepEqual(result, { status: "pending-verification", item,
      attempt: store.pendingUpgrade(actor, vault, randomUUID())?.attempt });
    const pending = store.pendingUpgrade(actor, vault, randomUUID())!;
    assert.equal((await openUpgradePending(key, vault, item, pending.sealed)).candidatePassword, sitePassword);
    assert.equal((await openUpgradePending(key, vault, item, pending.sealed)).stage, "submitted-unverified");
    assert.equal((await reviewPendingUpgrade(key, vault, pending, [entry])).needsSiteCheck, true);
    assert.equal(await openPassword(key, vault, item, store.history(actor, vault, item)[0]!), oldPassword);
    assert.equal(store.latest(actor, vault).find(row => row.id === item)?.version, 1);
    assert.equal(JSON.stringify(result).includes(sitePassword), false);
  } finally { store.close(); }
});

test("a qualified flow carries an attached file to the new encrypted item revision", async t => {
  const { store, vault, key, item, account, origin, file, operations } =
    await executionFixture(t, true);
  const site = {
    observe: async () => ({ documentUrl: `${origin}/settings/password`, account }),
    checkAccount: async () => ({ verified: true, account }),
    submitChange: async () => ({ accepted: true, account }),
    verifyOutcome: async () => ({ accepted: true, account }),
  };
  try {
    assert.deepEqual(await executeApprovedUpgradeAttempt({ ...operations, site }),
      { status: "updated", item, version: 2, previousVersion: 1, vaultId: vault, origin, account });
    assert.deepEqual(await openAttachment(key, vault, item, 2,
      store.readAttachment(actor, vault, item, 2)), file);
    assert.equal(store.pendingUpgrade(actor, vault, randomUUID()), null);
  } finally { store.close(); }
});

test("a changed site, login or pending attempt after account check cannot submit a candidate", async t => {
  for (const change of ["origin", "revision", "retired"] as const) {
    const fixture = await executionFixture(t);
    const { store, vault, item, account, origin, oldPassword, operations } = fixture;
    let documentUrl = `${origin}/settings/password`;
    let submitted = false;
    const site = {
      observe: async () => ({ documentUrl, account }),
      checkAccount: async () => {
        if (change === "origin") documentUrl = "https://other.test/settings/password";
        else if (change === "revision") store.put(actor, vault, item, 1, await sealLogin(operations.key, vault, item, 2,
          { title: "Synthetic", username: account, website: `${origin}/account`, password: oldPassword }),
          undefined, randomUUID());
        else {
          const pending = store.pendingUpgrade(actor, vault, randomUUID())!;
          store.retireUpgrade(actor, vault, pending.attempt, pending.stateVersion, randomUUID());
        }
        return { verified: true, account };
      },
      submitChange: async () => { submitted = true; return { accepted: true, account }; },
      verifyOutcome: async () => ({ accepted: true, account }),
    };
    try {
      await assert.rejects(executeApprovedUpgradeAttempt({ ...operations, site }), TypeError);
      assert.equal(submitted, false);
      const pending = store.pendingUpgrade(actor, vault, randomUUID());
      if (change === "retired") assert.equal(pending, null);
      else assert.equal((await openUpgradePending(operations.key, vault, item, pending!.sealed)).stage,
        "prepared");
    } finally { store.close(); }
  }
});

test("a supplied current MFA code continues only the approved challenge before separate verification", async t => {
  const { store, vault, key, item, account, origin, oldPassword, operations } =
    await executionFixture(t);
  let documentUrl = `${origin}/settings/password`;
  let sitePassword = oldPassword;
  let candidate = "";
  let codeCalls = 0;
  let responseCalls = 0;
  const challengeId = "synthetic-challenge-1";
  const site = {
    observe: async () => ({ documentUrl, account }),
    checkAccount: async () => ({ verified: true, account }),
    submitChange: async ({ candidatePassword }: any) => {
      candidate = candidatePassword;
      documentUrl = `${origin}/mfa`;
      return { account, challenge: { id: challengeId, method: "code",
        documentUrl, expiresAt: Date.now() + 60_000 } };
    },
    respondToMfa: async ({ account: selected, challengeId: received, code, phase }: any) => {
      responseCalls++;
      assert.deepEqual({ selected, received, code, phase },
        { selected: account, received: challengeId, code: "123456", phase: "submit-change" });
      sitePassword = candidate;
      documentUrl = `${origin}/login`;
      return { accepted: true, account, challengeId };
    },
    verifyOutcome: async ({ candidatePassword }: any) =>
      ({ accepted: candidatePassword === sitePassword, account }),
  };
  try {
    const result = await executeApprovedUpgradeAttempt({ ...operations, site,
      provideCode: async ({ account: selected, origin: destination, challengeId: received,
        expiresAt, phase }: any) => {
        codeCalls++;
        assert.deepEqual({ selected, destination, received, phase },
          { selected: account, destination: origin, received: challengeId, phase: "submit-change" });
        assert.ok(expiresAt > Date.now());
        const pending = store.pendingUpgrade(actor, vault, randomUUID())!;
        assert.equal((await openUpgradePending(key, vault, item, pending.sealed)).stage,
          "challenge-pending");
        return "123456";
      },
    });
    assert.deepEqual(result, { status: "updated", item, version: 2, previousVersion: 1, vaultId: vault, origin, account });
    assert.equal(codeCalls, 1);
    assert.equal(responseCalls, 1);
    assert.equal(store.pendingUpgrade(actor, vault, randomUUID()), null);
    assert.equal(await openPassword(key, vault, item, store.history(actor, vault, item)[0]!), sitePassword);
    assert.equal(JSON.stringify(result).includes("123456"), false);
  } finally { store.close(); }
});

test("cancelled, expired and redirected MFA challenges send no code and do not promote", async t => {
  for (const mode of ["cancel", "expired", "redirect"] as const) {
    const { store, vault, key, item, account, origin, oldPassword, operations } =
      await executionFixture(t);
    let documentUrl = `${origin}/settings/password`;
    let codeCalls = 0;
    let responseCalls = 0;
    const site = {
      observe: async () => ({ documentUrl, account }),
      checkAccount: async () => ({ verified: true, account }),
      submitChange: async () => {
        documentUrl = mode === "redirect" ? "https://other.test/mfa" : `${origin}/mfa`;
        return { account, challenge: { id: "synthetic-challenge-2", method: "code",
          documentUrl: `${origin}/mfa`,
          expiresAt: Date.now() + (mode === "expired" ? -1 : 60_000) } };
      },
      respondToMfa: async () => { responseCalls++; return { accepted: true, account,
        challengeId: "synthetic-challenge-2" }; },
      verifyOutcome: async () => ({ accepted: true, account }),
    };
    try {
      const run = executeApprovedUpgradeAttempt({ ...operations, site,
        provideCode: async () => { codeCalls++; return null; } });
      if (mode === "cancel") assert.equal((await run).status, "pending-verification");
      else await assert.rejects(run, TypeError);
      assert.equal(responseCalls, 0);
      assert.equal(codeCalls, mode === "cancel" ? 1 : 0);
      const pending = store.pendingUpgrade(actor, vault, randomUUID())!;
      assert.equal((await openUpgradePending(key, vault, item, pending.sealed)).stage,
        "challenge-pending");
      assert.equal(store.latest(actor, vault).find(row => row.id === item)?.version, 1);
      assert.equal(await openPassword(key, vault, item, store.history(actor, vault, item)[0]!),
        oldPassword);
    } finally { store.close(); }
  }
});

test("a verification-phase MFA code still requires a fresh successful site outcome", async t => {
  const { store, vault, key, item, account, origin, operations } = await executionFixture(t);
  let documentUrl = `${origin}/settings/password`;
  let verifyCalls = 0;
  let candidate = "";
  const site = {
    observe: async () => ({ documentUrl, account }),
    checkAccount: async () => ({ verified: true, account }),
    submitChange: async ({ candidatePassword }: any) => {
      candidate = candidatePassword;
      documentUrl = `${origin}/login`;
      return { accepted: true, account };
    },
    verifyOutcome: async ({ candidatePassword }: any) => {
      verifyCalls++;
      assert.equal(candidatePassword, candidate);
      if (verifyCalls === 1) {
        documentUrl = `${origin}/mfa`;
        return { account, challenge: { id: "sign-in-challenge", method: "code",
          documentUrl, expiresAt: Date.now() + 60_000 } };
      }
      return { accepted: true, account };
    },
    respondToMfa: async ({ code, phase }: any) => {
      assert.deepEqual({ code, phase }, { code: "654321", phase: "verify-outcome" });
      documentUrl = `${origin}/login`;
      return { accepted: true, account, challengeId: "sign-in-challenge" };
    },
  };
  try {
    assert.deepEqual(await executeApprovedUpgradeAttempt({ ...operations, site,
      provideCode: async () => {
        const pending = store.pendingUpgrade(actor, vault, randomUUID())!;
        assert.equal((await openUpgradePending(key, vault, item, pending.sealed)).stage,
          "challenge-pending");
        return "654321";
      },
    }), { status: "updated", item, version: 2, previousVersion: 1, vaultId: vault, origin, account });
    assert.equal(verifyCalls, 2);
    assert.equal(store.pendingUpgrade(actor, vault, randomUUID()), null);
  } finally { store.close(); }
});

test("locking while a user supplies MFA keeps the old revision and never sends the code", async t => {
  const { store, vault, key, item, account, origin, operations } = await executionFixture(t);
  let active = true;
  let responseCalls = 0;
  let documentUrl = `${origin}/settings/password`;
  const site = {
    observe: async () => ({ documentUrl, account }),
    checkAccount: async () => ({ verified: true, account }),
    submitChange: async () => {
      documentUrl = `${origin}/mfa`;
      return { account, challenge: { id: "lock-challenge", method: "code",
        documentUrl, expiresAt: Date.now() + 60_000 } };
    },
    respondToMfa: async () => { responseCalls++; return { accepted: true, account,
      challengeId: "lock-challenge" }; },
    verifyOutcome: async () => ({ accepted: true, account }),
  };
  try {
    await assert.rejects(executeApprovedUpgradeAttempt({ ...operations,
      active: () => active, site, provideCode: async () => { active = false; return "123456"; },
    }), { name: "AbortError" });
    assert.equal(responseCalls, 0);
    assert.equal(store.latest(actor, vault).find(row => row.id === item)?.version, 1);
    const pending = store.pendingUpgrade(actor, vault, randomUUID())!;
    assert.equal((await openUpgradePending(key, vault, item, pending.sealed)).stage,
      "challenge-pending");
  } finally { store.close(); }
});
