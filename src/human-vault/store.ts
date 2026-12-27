import { createHash, randomBytes, randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { trustedDevices } from "./trusted-devices.ts";
import { Problem } from "../api/problems.ts";
import { verifyKitUpdate, verifyRecovery } from "./recovery.ts";
import type { RecoveryKit } from "./recovery.ts";
import { initializeRecoveryRequests, recoveryRequests } from "./recovery-requests.ts";
import type { RecoveryPolicy } from "./recovery-scope.ts";
import { verifyRotation } from "./rotation.ts";
import type { RotationVerifier } from "./rotation.ts";
import { initializeTravel, travelPolicies } from "./travel.ts";
import type { TravelMembership } from "./travel.ts";
import { initializeSharedVaults, sharedVaults } from "./shared-vaults.ts";
import { initializeItemLinks, itemLinks } from "./item-links.ts";
import { initializeReporting, organizationReporting } from "./reporting.ts";
import { directoryUsers, initializeDirectory } from "./directory.ts";
import { organizations, initializeOrganizations } from "./organizations.ts";
import type { OrganizationPolicy } from "./organizations.ts";
import { initializeWalletPasskeys, walletPasskeys } from "./wallet-passkeys.ts";
import { initializePartnerAccess, partnerAccess } from "./partner-integrations.ts";
import { browserHandoffAudit, initializeBrowserHandoffAudit } from "./browser-handoff.ts";
import { familyBenefits, initializeFamilyBenefits } from "./family-benefits.ts";
import { initializePersonalRegistration, personalRegistrations } from "./personal-registration.ts";
import { householdVaults } from "./household-vaults.ts";
import { employeeVaults } from "./employee.ts";
import { initializeEmployees } from "./employee-schema.ts";
import { families, initializeFamilies } from "./families.ts";
import type { FamilyPolicy } from "./families.ts";
import { assertRestoreReleased } from "./restore-hold.ts";

export interface Actor {
  issuer: string;
  tenant: string;
  subject: string;
}

export interface Envelope {
  iv: string;
  data: string;
}

export interface VaultKeyWrap {
  salt: string;
  wrapped: Envelope;
}

export interface VaultRotation extends RotationVerifier {
  generation: number;
  signer: Envelope;
}

export interface VaultKey extends VaultKeyWrap {
  rotation?: VaultRotation;
  recovery?: RecoveryKit;
}

export interface ItemEnvelope {
  summary: Envelope;
  secret: Envelope;
}

export interface Revision {
  version: number;
  envelope: ItemEnvelope | null;
  hasAttachment?: true;
}

export const maxAttachmentCiphertext = 1024 * 1024 + 2 + 255 + 16;
export const maxRetainedAttachments = 16 * 1024 * 1024;
export const maxVaultItems = 100;
const maxMigrationReceipts = 1024;

export interface MigratedItem {
  id: string;
  envelope: ItemEnvelope;
  receipt: Envelope;
}

export const trashRetentionMs = 30 * 24 * 60 * 60 * 1000;
const normalRevisionLimit = 100;
const maxOfflineDevices = 32;

function deviceProofHash(proof: string) {
  return createHash("sha256").update(proof).digest();
}
// A tombstone at the normal limit still has one reserved restoration revision.
export const maxItemVersion = normalRevisionLimit + 1;

export function openHumanVault(path: string, clock: () => number = Date.now, policy: RecoveryPolicy = () => undefined,
  travelMembership: TravelMembership = () => undefined, sharedGuest: (actor: Actor) => boolean = () => false,
  mayShare: (actor: Actor) => boolean = () => true, familyPolicy: FamilyPolicy = () => undefined,
  organizationPolicy: OrganizationPolicy = () => undefined) {
  const db = new DatabaseSync(path);
  let requests: ReturnType<typeof recoveryRequests>;
  let travel: ReturnType<typeof travelPolicies>;
  let shared: ReturnType<typeof sharedVaults>;
  let organization: ReturnType<typeof organizations>;
  let walletLinks: ReturnType<typeof walletPasskeys>;
  let links: ReturnType<typeof itemLinks>;
  try {
    assertRestoreReleased(db);
    db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      PRAGMA busy_timeout = 2500;
      CREATE TABLE IF NOT EXISTS vaults (
        issuer TEXT NOT NULL, tenant TEXT NOT NULL, subject TEXT NOT NULL, id TEXT NOT NULL UNIQUE,
        key TEXT NOT NULL, PRIMARY KEY (issuer, tenant, subject)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS revisions (
        vault TEXT NOT NULL REFERENCES vaults(id), item TEXT NOT NULL,
        version INTEGER NOT NULL, envelope TEXT, PRIMARY KEY (vault, item, version)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS attachments (
        vault TEXT NOT NULL, item TEXT NOT NULL, version INTEGER NOT NULL, iv TEXT NOT NULL, data BLOB NOT NULL,
        PRIMARY KEY (vault, item, version),
        FOREIGN KEY (vault, item, version) REFERENCES revisions(vault, item, version)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS collections (
        vault TEXT PRIMARY KEY REFERENCES vaults(id), version INTEGER NOT NULL, sealed TEXT NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS item_lifecycle (
        vault TEXT NOT NULL REFERENCES vaults(id), item TEXT NOT NULL,
        archived INTEGER NOT NULL DEFAULT 0, expires_at INTEGER, purged INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (vault, item)
      ) STRICT;
      CREATE INDEX IF NOT EXISTS item_lifecycle_due
        ON item_lifecycle (vault, expires_at) WHERE purged = 0 AND expires_at IS NOT NULL;
      CREATE TABLE IF NOT EXISTS offline_devices (
        vault TEXT NOT NULL REFERENCES vaults(id), id TEXT NOT NULL, proof_hash BLOB NOT NULL,
        enrolled_at INTEGER NOT NULL, PRIMARY KEY (vault, id), UNIQUE (vault, proof_hash)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS migration_receipts (
        vault TEXT NOT NULL REFERENCES vaults(id), item TEXT NOT NULL, sealed TEXT NOT NULL,
        PRIMARY KEY (vault, item)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS upgrade_pending (
        vault TEXT PRIMARY KEY REFERENCES vaults(id), attempt TEXT NOT NULL UNIQUE,
        item TEXT NOT NULL, expected_version INTEGER NOT NULL, state_version INTEGER NOT NULL,
        sealed TEXT NOT NULL,
        created_at INTEGER NOT NULL, requires_verification INTEGER NOT NULL DEFAULT 0 CHECK (requires_verification IN (0, 1))
      ) STRICT;
      CREATE TABLE IF NOT EXISTS vault_audit (
        request TEXT PRIMARY KEY, at TEXT NOT NULL, issuer TEXT NOT NULL, tenant TEXT NOT NULL,
        subject TEXT NOT NULL, item TEXT, action TEXT NOT NULL, status INTEGER NOT NULL
      ) STRICT;
    `);
    initializeTrash();
    initializeRecoveryRequests(db);
    requests = recoveryRequests(db, clock, policy);
    initializeTravel(db);
    travel = travelPolicies(db, clock, travelMembership);
    initializeSharedVaults(db);
    initializeOrganizations(db);
    initializeDirectory(db);
    initializeEmployees(db);
    initializeReporting(db);
    organization = organizations(db, clock, organizationPolicy, atomic);
    shared = sharedVaults(db, clock, sharedGuest, organization, atomic);
    initializeFamilies(db);
    initializeFamilyBenefits(db);
    initializePersonalRegistration(db);
    initializeBrowserHandoffAudit(db);
    initializePartnerAccess(db);
    initializeWalletPasskeys(db);
    walletLinks = walletPasskeys(db, requireVault, atomic);
    initializeItemLinks(db);
    links = itemLinks(db, clock, atomic, ownedVault, actor => mayShare(actor) && !travel.restricted(actor), audit);
  } catch (error) {
    db.close();
    throw error;
  }

  function ownedVault({ issuer, tenant, subject }: Actor) {
    return db.prepare("SELECT id, key FROM vaults WHERE issuer = ? AND tenant = ? AND subject = ?")
      .get(issuer, tenant, subject) as { id: string; key: string } | undefined;
  }

  function requireVault(actor: Actor, vault: string) {
    if (ownedVault(actor)?.id !== vault) throw new Problem(403);
  }

  function atomic<T>(operation: () => T): T {
    db.exec("BEGIN IMMEDIATE");
    try {
      const result = operation();
      db.exec("COMMIT");
      return result;
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  }

  function audit(actor: Actor, request: string, action: string, status: number, item: string | null) {
    const deviceAction = action.startsWith("trusted_device_");
    const subject = deviceAction ? createHash("sha256")
      .update(JSON.stringify([actor.issuer, actor.tenant, actor.subject])).digest("base64url") : actor.subject;
    db.prepare("INSERT INTO vault_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
      .run(request, new Date().toISOString(), actor.issuer, actor.tenant, subject, item, action, status);
  }

  function setPersonalTravel(actor: Actor, enabled: boolean, operation: string) {
    return atomic(() => travel.setPersonal(actor, enabled, operation));
  }

  function setManagedTravel(actor: Actor, subject: string, enabled: boolean, operation: string) {
    return atomic(() => travel.setManaged(actor, subject, enabled, operation));
  }

  function retireOfflineDevices() {
    db.prepare("DELETE FROM offline_devices").run();
  }

  function listOfflineDevices(actor: Actor, vault: string) {
    requireVault(actor, vault);
    return db.prepare("SELECT id, enrolled_at AS enrolledAt FROM offline_devices WHERE vault = ? ORDER BY enrolled_at, id")
      .all(vault);
  }

  function enrollOfflineDevice(actor: Actor, vault: string, request: string) {
    return atomic(() => {
      requireVault(actor, vault);
      const count = db.prepare("SELECT COUNT(*) AS total FROM offline_devices WHERE vault = ?").get(vault);
      if (Number(count?.total) >= maxOfflineDevices) throw new Problem(409);
      const id = randomUUID();
      const proof = randomBytes(32).toString("base64url");
      const enrolledAt = clock();
      db.prepare("INSERT INTO offline_devices VALUES (?, ?, ?, ?)")
        .run(vault, id, deviceProofHash(proof), enrolledAt);
      audit(actor, request, "enroll_offline_device", 201, null);
      return { id, proof, enrolledAt };
    });
  }

  function requireOfflineDevice(vault: string, proof: string) {
    const device = db.prepare("SELECT id FROM offline_devices WHERE vault = ? AND proof_hash = ?")
      .get(vault, deviceProofHash(proof));
    if (!device) throw new Problem(403);
    return device;
  }

  function checkOfflineDevice(actor: Actor, vault: string, proof: string) {
    requireVault(actor, vault);
    return requireOfflineDevice(vault, proof);
  }

  function removeOfflineDevice(actor: Actor, vault: string, device: string, request: string) {
    atomic(() => {
      requireVault(actor, vault);
      db.prepare("DELETE FROM offline_devices WHERE vault = ? AND id = ?").run(vault, device);
      audit(actor, request, "remove_offline_device", 200, null);
    });
  }

  function getVault(actor: Actor) {
    const row = ownedVault(actor);
    if (!row) return null;
    return { id: row.id, key: JSON.parse(row.key) as VaultKey };
  }

  function createVault(actor: Actor, id: string, key: VaultKey, request: string) {
    atomic(() => {
      const written = db.prepare("INSERT OR IGNORE INTO vaults VALUES (?, ?, ?, ?, ?)")
        .run(actor.issuer, actor.tenant, actor.subject, id, JSON.stringify(key));
      if (written.changes !== 1) throw new Problem(409);
      audit(actor, request, "create_vault", 201, null);
    });
  }


  function currentKeyForUpdate(actor: Actor, vault: string, expected: number) {
    const owned = ownedVault(actor);
    if (!owned || owned.id !== vault) throw new Problem(403);
    const key = JSON.parse(owned.key) as VaultKey;
    if (!key.rotation) throw new Problem(403);
    if (key.rotation.generation !== expected) throw new Problem(409);
    return { key, rotation: key.rotation };
  }

  // The key-update trigger deletes the envelopes. Record only their opaque IDs
  // in the same transaction, with a distinct audit row per retired device.
  function recordDeviceRetirements(actor: Actor, request: string, vault: string, reason: "recovery" | "rotation" | "kit") {
    const rows = db.prepare("SELECT id FROM vault_trusted_devices WHERE vault = ? ORDER BY id").all(vault);
    rows.forEach((row, index) => {
      audit(actor, request + "." + (index + 1), "trusted_device_retired_" + reason, 200, String(row.id));
    });
  }

  function saveKeyUpdate(vault: string, { salt, wrapped }: VaultKeyWrap, rotation: VaultRotation,
    recovery: RecoveryKit | null | undefined): VaultKey {
    const key = { salt, wrapped, rotation: { ...rotation, generation: rotation.generation + 1 },
      ...(recovery && { recovery }) };
    db.prepare("UPDATE vaults SET key = ? WHERE id = ?").run(JSON.stringify(key), vault);
    return key;
  }

  function rotateVaultKey(actor: Actor, vault: string, expected: number, next: VaultKeyWrap,
    signature: string, request: string): VaultKey {
    return atomic(() => {
      const { key, rotation } = currentKeyForUpdate(actor, vault, expected);
      if (!verifyRotation(vault, expected, next, rotation, signature)) throw new Problem(403);
      recordDeviceRetirements(actor, request, vault, "rotation");
      const saved = saveKeyUpdate(vault, next, rotation, key.recovery);
      audit(actor, request, "rotate_vault_key", 200, null);
      return saved;
    });
  }

  function updateRecoveryKit(actor: Actor, vault: string, expected: number, kit: RecoveryKit | null,
    signature: string, request: string): VaultKey {
    return atomic(() => applyKit(actor, vault, expected, kit, signature, request));
  }

  // Both callers hold the write transaction. A phone renewal must commit
  // with the kit, or the prior kit and all current grants survive together.
  function applyKit(actor: Actor, vault: string, expected: number, kit: RecoveryKit | null,
    signature: string, request: string, renewal?: string): VaultKey {
    const { key, rotation } = currentKeyForUpdate(actor, vault, expected);
    if (!verifyKitUpdate(vault, expected, kit, rotation, signature, renewal)) throw new Problem(403);
    recordDeviceRetirements(actor, request, vault, "kit");
    const saved = saveKeyUpdate(vault, key, rotation, kit);
    audit(actor, request, kit ? "activate_recovery_kit" : "retire_recovery_kit", 200, null);
    return saved;
  }

  function recoveryStatus(actor: Actor) {
    return requests.status(actor, getVault(actor));
  }

  function submitRecoveryRequest(actor: Actor, operation: string) {
    return atomic(() => requests.submit(actor, getVault(actor), operation));
  }

  function approveRecoveryRequest(actor: Actor, id: string, operation: string) {
    return atomic(() => requests.approve(actor, id, operation));
  }

  function recoveryMaterial(actor: Actor, approval: string, operation: string) {
    return atomic(() => {
      const vault = getVault(actor);
      if (!vault?.key.rotation || !vault.key.recovery) throw new Problem(403);
      const authorized = requests.authorize(actor, vault, approval);
      if (!authorized) throw new Problem(403);
      requests.recordRelease(actor, authorized, operation);
      return { id: vault.id, key: { rotation: vault.key.rotation, recovery: vault.key.recovery } };
    });
  }

  function completeRecovery(actor: Actor, vault: string, expected: number, next: VaultKeyWrap,
    kitSignature: string, vaultSignature: string, request: string, approval?: string): VaultKey {
    return atomic(() => {
      const { key, rotation } = currentKeyForUpdate(actor, vault, expected);
      const authorized = requests.authorize(actor, { id: vault, key }, approval);
      if (!key.recovery || !verifyRecovery(vault, expected, next, key.recovery, rotation, kitSignature, vaultSignature, approval)) {
        throw new Problem(403);
      }
      recordDeviceRetirements(actor, request, vault, "recovery");
      const saved = saveKeyUpdate(vault, next, rotation, null);
      db.prepare("DELETE FROM offline_devices WHERE vault = ?").run(vault);
      if (authorized) requests.consume(actor, authorized, request);
      audit(actor, request, "recover_vault", 200, null);
      return saved;
    });
  }

  function readCollections(actor: Actor, vault: string, request: string) {
    requireVault(actor, vault);
    const row = db.prepare("SELECT version, sealed FROM collections WHERE vault = ?")
      .get(vault) as { version: number; sealed: string } | undefined;
    audit(actor, request, "read_collections", 200, null);
    return row ? { version: row.version, sealed: JSON.parse(row.sealed) as Envelope } : null;
  }

  function writeCollections(actor: Actor, vault: string, expectedVersion: number, sealed: Envelope, request: string) {
    return atomic(() => {
      requireVault(actor, vault);
      const row = db.prepare("SELECT version FROM collections WHERE vault = ?").get(vault);
      const current = Number(row?.version ?? 0);
      if (current !== expectedVersion) throw new Problem(409);
      const version = current + 1;
      db.prepare(`
        INSERT INTO collections (vault, version, sealed) VALUES (?, ?, ?)
        ON CONFLICT(vault) DO UPDATE SET version = excluded.version, sealed = excluded.sealed
      `).run(vault, version, JSON.stringify(sealed));
      audit(actor, request, "write_collections", 200, null);
      return { version };
    });
  }

  function initializeTrash() {
    const now = clock();
    atomic(() => {
      // Legacy trash revisions have no deletion timestamp. Start their window at migration.
      db.prepare(`
        INSERT OR IGNORE INTO item_lifecycle (vault, item, expires_at)
        SELECT vault, item, ? FROM revisions
        WHERE envelope IS NULL AND (vault, item, version) IN (
          SELECT vault, item, MAX(version) FROM revisions GROUP BY vault, item
        )
      `).run(now + trashRetentionMs);
      const due = db.prepare("SELECT DISTINCT vault FROM item_lifecycle WHERE purged = 0 AND expires_at <= ?").all(now);
      for (const { vault } of due) purgeExpired(String(vault), now);
    });
  }

  function purgeExpired(vault: string, now: number) {
    const expired = db.prepare(`
      UPDATE item_lifecycle SET purged = 1, archived = 0
      WHERE vault = ? AND purged = 0 AND expires_at <= ? RETURNING item
    `).all(vault, now);
    if (!expired.length) return;
    const attachments = db.prepare("DELETE FROM attachments WHERE vault = ? AND item = ?");
    const revisions = db.prepare("DELETE FROM revisions WHERE vault = ? AND item = ?");
    for (const row of expired) {
      const item = String(row.item);
      attachments.run(vault, item);
      revisions.run(vault, item);
    }
  }

  function prepareItems(actor: Actor, vault: string) {
    requireVault(actor, vault);
    const now = clock();
    const due = db.prepare("SELECT 1 FROM item_lifecycle WHERE vault = ? AND purged = 0 AND expires_at <= ? LIMIT 1")
      .get(vault, now);
    if (due) atomic(() => purgeExpired(vault, now));
    return now;
  }

  function currentRevision(vault: string, item: string) {
    return db.prepare(`
      SELECT version, envelope FROM revisions WHERE vault = ? AND item = ? ORDER BY version DESC LIMIT 1
    `).get(vault, item);
  }

  function pendingUpgrade(actor: Actor, vault: string, request: string) {
    prepareItems(actor, vault);
    const row = db.prepare("SELECT attempt, item, expected_version, state_version, sealed, requires_verification FROM upgrade_pending WHERE vault = ?")
      .get(vault) as { attempt: string; item: string; expected_version: number; sealed: string;
        state_version: number; requires_verification: number } | undefined;
    audit(actor, request, "read_upgrade_pending", 200, row?.item ?? null);
    return row ? { attempt: row.attempt, item: row.item, expectedVersion: row.expected_version,
      stateVersion: row.state_version,
      requiresVerification: row.requires_verification === 1,
      sealed: JSON.parse(row.sealed) as Envelope } : null;
  }

  function beginUpgrade(actor: Actor, vault: string, item: string, expectedVersion: number,
    sealed: Envelope, request: string) {
    prepareItems(actor, vault);
    return atomic(() => {
      const current = currentRevision(vault, item);
      const unavailable = db.prepare("SELECT 1 FROM item_lifecycle WHERE vault = ? AND item = ? AND (archived = 1 OR purged = 1)")
        .get(vault, item);
      if (!current || current.envelope === null || current.version !== expectedVersion || unavailable ||
          db.prepare("SELECT 1 FROM upgrade_pending WHERE vault = ?").get(vault)) throw new Problem(409);
      const attempt = randomUUID();
      db.prepare("INSERT INTO upgrade_pending (vault, attempt, item, expected_version, state_version, sealed, created_at) VALUES (?, ?, ?, ?, 1, ?, ?)")
        .run(vault, attempt, item, expectedVersion, JSON.stringify(sealed), clock());
      audit(actor, request, "begin_upgrade_pending", 201, item);
      return { attempt, stateVersion: 1 };
    });
  }

  function replaceUpgrade(actor: Actor, vault: string, attempt: string, expectedStateVersion: number,
    sealed: Envelope, request: string) {
    prepareItems(actor, vault);
    return atomic(() => {
      const row = db.prepare("SELECT item, state_version FROM upgrade_pending WHERE vault = ? AND attempt = ?")
        .get(vault, attempt) as { item: string; state_version: number } | undefined;
      if (row?.state_version !== expectedStateVersion || row.state_version === Number.MAX_SAFE_INTEGER) {
        throw new Problem(409);
      }
      db.prepare("UPDATE upgrade_pending SET sealed = ?, state_version = ? WHERE vault = ? AND attempt = ?")
        .run(JSON.stringify(sealed), row.state_version + 1, vault, attempt);
      audit(actor, request, "replace_upgrade_pending", 200, row.item);
      return { stateVersion: row.state_version + 1 };
    });
  }

  function retireUpgrade(actor: Actor, vault: string, attempt: string, expectedStateVersion: number, request: string) {
    prepareItems(actor, vault);
    return atomic(() => {
      const row = db.prepare("SELECT item, state_version FROM upgrade_pending WHERE vault = ? AND attempt = ?")
        .get(vault, attempt) as { item: string; state_version: number } | undefined;
      if (row?.state_version !== expectedStateVersion) throw new Problem(409);
      db.prepare("DELETE FROM upgrade_pending WHERE vault = ? AND attempt = ?").run(vault, attempt);
      audit(actor, request, "retire_upgrade_pending", 200, row.item);
    });
  }

  // The client verifies the bound site's outcome before requesting this write.
  // Storage cannot inspect the site or the encrypted pending state; it can
  // atomically reject a stale attempt and keep the old revision on failure.
  function promoteUpgrade(actor: Actor, vault: string, attempt: string, expectedStateVersion: number,
    promotion: { item: string; expectedVersion: number; envelope: ItemEnvelope; attachment?: Envelope }, request: string) {
    const { item, expectedVersion, envelope, attachment } = promotion;
    prepareItems(actor, vault);
    return atomic(() => {
      const pending = db.prepare("SELECT item, expected_version, state_version FROM upgrade_pending WHERE vault = ? AND attempt = ?")
        .get(vault, attempt) as { item: string; expected_version: number; state_version: number } | undefined;
      const current = currentRevision(vault, item);
      const unavailable = db.prepare("SELECT 1 FROM item_lifecycle WHERE vault = ? AND item = ? AND (archived = 1 OR purged = 1)")
        .get(vault, item);
      const priorAttachment = db.prepare("SELECT 1 FROM attachments WHERE vault = ? AND item = ? AND version = ?")
        .get(vault, item, expectedVersion);
      if (pending?.item !== item || pending.expected_version !== expectedVersion ||
          pending.state_version !== expectedStateVersion || current?.envelope == null ||
          current.version !== expectedVersion || current.version >= normalRevisionLimit || unavailable ||
          Boolean(priorAttachment) !== Boolean(attachment)) throw new Problem(409);
      const version = expectedVersion + 1;
      db.prepare("INSERT INTO revisions VALUES (?, ?, ?, ?)")
        .run(vault, item, version, JSON.stringify(envelope));
      if (attachment) insertAttachment(vault, item, version, attachment);
      db.prepare("DELETE FROM upgrade_pending WHERE vault = ? AND attempt = ?").run(vault, attempt);
      audit(actor, request, "promote_upgrade", 201, item);
      return { version };
    });
  }

  function setArchive(actor: Actor, vault: string, item: string, expectedVersion: number, archived: boolean, request: string) {
    prepareItems(actor, vault);
    return atomic(() => {
      const current = currentRevision(vault, item);
      if (!current || current.envelope === null) throw new Problem(403);
      if (current.version !== expectedVersion) throw new Problem(409);
      if (archived) {
        links.retireItem(vault, item, clock());
        db.prepare(`
          INSERT INTO item_lifecycle (vault, item, archived) VALUES (?, ?, 1)
          ON CONFLICT(vault, item) DO UPDATE SET archived = 1
        `).run(vault, item);
      } else {
        db.prepare("DELETE FROM item_lifecycle WHERE vault = ? AND item = ?").run(vault, item);
      }
      audit(actor, request, archived ? "archive_item" : "unarchive_item", 200, item);
    });
  }

  function latest(actor: Actor, vault: string) {
    prepareItems(actor, vault);
    return latestRows(vault);
  }

  function latestRows(vault: string) {
    const rows = db.prepare(`
      SELECT r.item, r.version, r.envelope, a.version IS NOT NULL AS has_attachment, l.archived, l.expires_at
      FROM revisions r
      LEFT JOIN attachments a ON a.vault = r.vault AND a.item = r.item AND a.version = r.version
      LEFT JOIN item_lifecycle l ON l.vault = r.vault AND l.item = r.item
      WHERE r.vault = ? AND (r.item, r.version) IN (
        SELECT item, MAX(version) FROM revisions WHERE vault = ? GROUP BY item
      ) ORDER BY r.item
    `).all(vault, vault);
    return rows.map(row => ({
      id: String(row.item), version: Number(row.version),
      envelope: row.envelope === null ? null : JSON.parse(String(row.envelope)) as ItemEnvelope,
      ...(row.archived === 1 && row.envelope !== null && { archived: true as const }),
      ...(typeof row.expires_at === "number" && { trashExpiresAt: row.expires_at }),
      ...(row.has_attachment && { hasAttachment: true as const }),
    }));
  }

  function migrationSnapshot(actor: Actor, vault: string) {
    const owned = ownedVault(actor);
    if (owned?.id !== vault || travel.restricted(actor)) throw new Problem(403);
    const rows = latestRows(vault);
    const receipts = db.prepare("SELECT item, sealed FROM migration_receipts WHERE vault = ? ORDER BY item").all(vault)
      .map(row => ({ id: String(row.item), sealed: JSON.parse(String(row.sealed)) as Envelope }));
    // Every item revision or receipt change invalidates the client's duplicate check.
    const marker = createHash("sha256").update(JSON.stringify([
      owned.key, rows.map(({ id, version, archived }) => [id, version, Boolean(archived)]), receipts.map(row => row.id),
    ])).digest("base64url");
    const capacity = Math.max(0, Math.min(maxVaultItems - rows.length, maxMigrationReceipts - receipts.length));
    return { rows, receipts, marker, capacity };
  }

  function readMigration(actor: Actor, vault: string, request: string) {
    prepareItems(actor, vault);
    return atomic(() => {
      const snapshot = migrationSnapshot(actor, vault);
      audit(actor, request, "read_migration", 200, null);
      return snapshot;
    });
  }

  function importMigration(actor: Actor, vault: string, marker: string, items: MigratedItem[], request: string) {
    prepareItems(actor, vault);
    return atomic(() => {
      const current = migrationSnapshot(actor, vault);
      if (marker !== current.marker || items.length > current.capacity) throw new Problem(409);
      const existing = new Set([...current.rows, ...current.receipts].map(row => row.id));
      const purged = db.prepare("SELECT 1 FROM item_lifecycle WHERE vault = ? AND item = ?");
      const itemWrite = db.prepare("INSERT INTO revisions VALUES (?, ?, 1, ?)");
      const receiptWrite = db.prepare("INSERT INTO migration_receipts VALUES (?, ?, ?)");
      for (const { id, envelope, receipt } of items) {
        if (existing.has(id) || purged.get(vault, id)) throw new Problem(409);
        existing.add(id);
        itemWrite.run(vault, id, JSON.stringify(envelope));
        receiptWrite.run(vault, id, JSON.stringify(receipt));
      }
      audit(actor, request, "import_migration", 201, null);
      return { imported: items.length };
    });
  }

  function history(actor: Actor, vault: string, item: string): Revision[] {
    prepareItems(actor, vault);
    const rows = db.prepare(`
      SELECT r.version, r.envelope, a.version IS NOT NULL AS has_attachment
      FROM revisions r LEFT JOIN attachments a ON a.vault = r.vault AND a.item = r.item AND a.version = r.version
      WHERE r.vault = ? AND r.item = ? ORDER BY r.version DESC
    `).all(vault, item);
    if (rows.length === 0) throw new Problem(403);
    return rows.map(row => ({
      version: Number(row.version),
      envelope: row.envelope === null ? null : JSON.parse(String(row.envelope)) as ItemEnvelope,
      ...(row.has_attachment && { hasAttachment: true as const }),
    }));
  }

  function storedAttachment(vault: string, item: string, version: number): Envelope | undefined {
    const row = db.prepare("SELECT iv, data FROM attachments WHERE vault = ? AND item = ? AND version = ?")
      .get(vault, item, version) as { iv: string; data: Uint8Array } | undefined;
    return row && { iv: row.iv, data: Buffer.from(row.data).toString("base64url") };
  }

  function readAttachment(actor: Actor, vault: string, item: string, version: number): Envelope {
    prepareItems(actor, vault);
    const attachment = storedAttachment(vault, item, version);
    if (!attachment) throw new Problem(403);
    return attachment;
  }

  function insertAttachment(vault: string, item: string, version: number, attachment: Envelope) {
    const data = Buffer.from(attachment.data, "base64url");
    if (data.length > maxAttachmentCiphertext) throw new Problem(400);
    const { total } = db.prepare("SELECT COALESCE(SUM(length(data)), 0) AS total FROM attachments WHERE vault = ?")
      .get(vault)!;
    if (Number(total) + data.length > maxRetainedAttachments) throw new Problem(409);
    db.prepare("INSERT INTO attachments VALUES (?, ?, ?, ?, ?)").run(vault, item, version, attachment.iv, data);
  }


  function offlineReplay(vault: string, item: string, expectedVersion: number, ciphertext: string,
    attachment: Envelope | undefined, active: boolean) {
    const prior = db.prepare("SELECT envelope FROM revisions WHERE vault = ? AND item = ? AND version = ?")
      .get(vault, item, expectedVersion + 1);
    if (prior?.envelope === ciphertext) {
      const saved = storedAttachment(vault, item, expectedVersion + 1);
      if (saved?.iv !== attachment?.iv || saved?.data !== attachment?.data) throw new Problem(409);
      return expectedVersion + 1;
    }
    if (expectedVersion === 0) return null;
    const unavailable = db.prepare(`
      SELECT 1 FROM item_lifecycle WHERE vault = ? AND item = ? AND archived = 1
    `).get(vault, item);
    if (unavailable || !active) throw new Problem(409);
    if (!attachment && db.prepare("SELECT 1 FROM attachments WHERE vault = ? AND item = ? AND version = ?")
      .get(vault, item, expectedVersion)) throw new Problem(409);
    return null;
  }

  function updateTrashState(vault: string, item: string, nextEnvelope: ItemEnvelope | null,
    previousEnvelope: unknown, now: number) {
    if (nextEnvelope === null) {
      db.prepare(`
        INSERT INTO item_lifecycle (vault, item, expires_at) VALUES (?, ?, ?)
        ON CONFLICT(vault, item) DO UPDATE SET archived = 0, expires_at = excluded.expires_at
      `).run(vault, item, now + trashRetentionMs);
    } else if (previousEnvelope === null) {
      db.prepare("DELETE FROM item_lifecycle WHERE vault = ? AND item = ?").run(vault, item);
    }
  }

  function put(actor: Actor, vault: string, item: string, expectedVersion: number,
    envelope: ItemEnvelope | null, attachment: Envelope | undefined, request: string, deviceProof?: string) {
    const offline = deviceProof !== undefined;
    if (envelope === null && attachment) throw new Problem(400);

    if (offline && envelope === null) throw new Problem(400);
    const ciphertext = envelope === null ? null : JSON.stringify(envelope);
    const now = prepareItems(actor, vault);
    return atomic(() => {
      if (offline) requireOfflineDevice(vault, deviceProof);
      const current = currentRevision(vault, item);
      const expired = db.prepare("SELECT 1 FROM item_lifecycle WHERE vault = ? AND item = ? AND purged = 1")
        .get(vault, item);
      if (expired) throw new Problem(offline ? 409 : 403);
      const replay = offline && ciphertext !== null
        ? offlineReplay(vault, item, expectedVersion, ciphertext, attachment, Boolean(current?.envelope))
        : null;
      if (replay !== null) {
        audit(actor, request, "replay_offline_version", 200, item);
        return replay;
      }
      const version = Number(current?.version ?? 0);
      const restoring = current?.envelope === null && envelope !== null;
      const limit = restoring ? maxItemVersion : normalRevisionLimit;
      if (version !== expectedVersion || version >= limit || envelope === null && (!current || current.envelope === null)) {
        throw new Problem(409);
      }
      if (version === 0 && Number(db.prepare("SELECT COUNT(DISTINCT item) AS total FROM revisions WHERE vault = ?")
        .get(vault)?.total) >= maxVaultItems) throw new Problem(409);
      db.prepare("INSERT INTO revisions VALUES (?, ?, ?, ?)")
        .run(vault, item, version + 1, ciphertext);
      if (attachment) insertAttachment(vault, item, version + 1, attachment);
      updateTrashState(vault, item, envelope, current?.envelope, now);
      if (envelope === null) {
        links.retireItem(vault, item, now);
        walletLinks.retire(vault, item);
      }
      audit(actor, request, "write_version", 201, item);
      return version + 1;
    });
  }

  const family = families(db, clock, familyPolicy, atomic);
  return {
    family, household: householdVaults(db, family.householdMembership, shared.audit, atomic),
    employees: employeeVaults(db, clock, atomic),
    devices: trustedDevices(db, clock, atomic, getVault, audit, applyKit),
    getVault, createVault, rotateVaultKey, readCollections, writeCollections, latest, history, readAttachment, setArchive, put,
    pendingUpgrade, beginUpgrade, replaceUpgrade, retireUpgrade, promoteUpgrade,
    listOfflineDevices, enrollOfflineDevice, checkOfflineDevice, removeOfflineDevice, retireOfflineDevices,
    updateRecoveryKit, completeRecovery, recoveryStatus, submitRecoveryRequest, approveRecoveryRequest, recoveryMaterial,
    travelRestricted: travel.restricted, travelStatus: travel.status, managedTravelStatus: travel.managedStatus,
    setPersonalTravel, setManagedTravel,
    shared, links, walletPasskeys: walletLinks, directory: directoryUsers(db, clock, atomic), reporting: organizationReporting(db, clock), organization,
    browserHandoffAudit: browserHandoffAudit(db), partners: partnerAccess(db, clock, atomic),
    familyBenefits: familyBenefits(db, clock, atomic), personalRegistrations: personalRegistrations(db, clock, atomic),
    readMigration, importMigration, audit, close: () => db.close(),
  };
}
