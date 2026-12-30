import { randomInt, randomUUID } from "node:crypto";
import type { webcrypto } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { BackupFormatError } from "./backup-envelope.ts";
import type { Envelope, ItemEnvelope, VaultKey, VaultKeyWrap, VaultRotation } from "./store.ts";

type Key = webcrypto.CryptoKey;
type VersionAddress = { item: string; version: number };
export type IncidentRestore = { vault: string; previousPassphrase: string; replacementPassphrase: string };

export async function rekeyIncidentVault(db: DatabaseSync, request: IncidentRestore, now: number) {
  const { vault, previousPassphrase, replacementPassphrase } = request;
  if (replacementPassphrase.length < 16 || replacementPassphrase.length > 256 ||
      replacementPassphrase === previousPassphrase) {
    throw new BackupFormatError("Choose a different vault passphrase of 16 to 256 characters.");
  }
  const url = new URL("./web/crypto.mjs", import.meta.url);
  const crypto = await import(url.href) as {
    unlockKey(id: string, wrap: VaultKeyWrap, passphrase: string): Promise<Key>;
    createKey(id: string, passphrase: string): Promise<VaultKeyWrap & { key: Key }>;
    enrollVaultRotation(key: Key, id: string): Promise<Omit<VaultRotation, "generation">>;
    rekeyItem(key: Key, next: Key, vault: string, item: string, version: number, envelope: ItemEnvelope): Promise<ItemEnvelope>;
    rekeyAttachment(key: Key, next: Key, vault: string, item: string, version: number, sealed: Envelope): Promise<Envelope>;
    rekeyCollections(key: Key, next: Key, vault: string, version: number, sealed: Envelope): Promise<Envelope>;
    rekeyMigrationReceipt(key: Key, next: Key, vault: string, item: string, sealed: Envelope): Promise<Envelope>;
    rekeyUpgradePending(key: Key, next: Key, vault: string, item: string, sealed: Envelope): Promise<Envelope>;
  };

  db.exec("BEGIN IMMEDIATE");
  try {
    const row = db.prepare("SELECT issuer, tenant, subject, key FROM vaults WHERE id = ?").get(vault) as
      { issuer: string; tenant: string; subject: string; key: string } | undefined;
    if (!row) throw new BackupFormatError("The selected personal vault is absent from this backup.");
    const previous = await crypto.unlockKey(vault, JSON.parse(row.key) as VaultKey, previousPassphrase).catch(() => {
      throw new BackupFormatError("The previous passphrase could not unlock the selected snapshot vault.");
    });
    const { key: replacement, ...wrap } = await crypto.createKey(vault, replacementPassphrase);
    const rotation = await crypto.enrollVaultRotation(replacement, vault);

    // Read ciphertext one row at a time. The lists contain only stable row addresses.
    const revisions = db.prepare("SELECT item, version FROM revisions WHERE vault = ? AND envelope IS NOT NULL")
      .all(vault) as VersionAddress[];
    const readRevision = db.prepare("SELECT envelope FROM revisions WHERE vault = ? AND item = ? AND version = ?");
    const writeRevision = db.prepare("UPDATE revisions SET envelope = ? WHERE vault = ? AND item = ? AND version = ?");
    for (const { item, version } of revisions) {
      const { envelope } = readRevision.get(vault, item, version)!;
      const sealed = await crypto.rekeyItem(previous, replacement, vault, item, version, JSON.parse(String(envelope)));
      writeRevision.run(JSON.stringify(sealed), vault, item, version);
    }

    const attachments = db.prepare("SELECT item, version FROM attachments WHERE vault = ?").all(vault) as VersionAddress[];
    const readAttachment = db.prepare("SELECT iv, data FROM attachments WHERE vault = ? AND item = ? AND version = ?");
    const writeAttachment = db.prepare("UPDATE attachments SET iv = ?, data = ? WHERE vault = ? AND item = ? AND version = ?");
    for (const { item, version } of attachments) {
      const { iv, data } = readAttachment.get(vault, item, version) as { iv: string; data: Uint8Array };
      const sealed = await crypto.rekeyAttachment(previous, replacement, vault, item, version,
        { iv, data: Buffer.from(data).toString("base64url") });
      writeAttachment.run(sealed.iv, Buffer.from(sealed.data, "base64url"), vault, item, version);
    }

    const collections = db.prepare("SELECT version, sealed FROM collections WHERE vault = ?").get(vault) as
      { version: number; sealed: string } | undefined;
    if (collections) {
      const sealed = await crypto.rekeyCollections(previous, replacement, vault, collections.version, JSON.parse(collections.sealed));
      db.prepare("UPDATE collections SET sealed = ? WHERE vault = ?").run(JSON.stringify(sealed), vault);
    }

    const receipts = db.prepare("SELECT item FROM migration_receipts WHERE vault = ?").all(vault) as Pick<VersionAddress, "item">[];
    const readReceipt = db.prepare("SELECT sealed FROM migration_receipts WHERE vault = ? AND item = ?");
    const writeReceipt = db.prepare("UPDATE migration_receipts SET sealed = ? WHERE vault = ? AND item = ?");
    for (const { item } of receipts) {
      const { sealed } = readReceipt.get(vault, item)!;
      const next = await crypto.rekeyMigrationReceipt(previous, replacement, vault, item, JSON.parse(String(sealed)));
      writeReceipt.run(JSON.stringify(next), vault, item);
    }

    const hasPendingTable = Boolean(db.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'upgrade_pending'").get());
    const pending = hasPendingTable ? db.prepare("SELECT item, sealed FROM upgrade_pending WHERE vault = ?").get(vault) as
      { item: string; sealed: string } | undefined : undefined;
    if (pending) {
      const next = await crypto.rekeyUpgradePending(previous, replacement, vault, pending.item, JSON.parse(pending.sealed));
      db.prepare("UPDATE upgrade_pending SET sealed = ?, requires_verification = 1, state_version = ? WHERE vault = ?")
        .run(JSON.stringify(next), randomInt(2 ** 47, 2 ** 48), vault);
    }

    const nextKey: VaultKey = { ...wrap, rotation: { ...rotation, generation: randomInt(2 ** 47, 2 ** 48) } };
    db.prepare("UPDATE vaults SET key = ? WHERE id = ?").run(JSON.stringify(nextKey), vault);
    db.prepare("INSERT INTO vault_audit VALUES (?, ?, ?, ?, ?, NULL, 'incident_rekey_vault', 200)")
      .run(randomUUID(), new Date(now).toISOString(), row.issuer, row.tenant, row.subject);
    db.exec("COMMIT");
    return { vault, revisions: revisions.length, attachments: attachments.length, collections: collections ? 1 : 0,
      migrationReceipts: receipts.length };
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
}
