import { randomInt } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { link, lstat, mkdtemp, open, realpath, rm, rmdir, stat } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import { backup, DatabaseSync } from "node:sqlite";
import { BackupFormatError, requireBackupDigest, requireRecoveryKey, sealBackup, unsealBackup } from "./backup-envelope.ts";
import { restoredVaultId, restoreReceipt } from "./restore-hold.ts";
import { rekeyIncidentVault } from "./incident-rekey.ts";
import type { IncidentRestore } from "./incident-rekey.ts";
import { walletPasskeyTables } from "./wallet-passkeys.ts";
import { partnerTables } from "./partner-integrations.ts";
import { browserHandoffTables } from "./browser-handoff.ts";
import { familyBenefitTables, familyPairTables } from "./family-benefits.ts";
import { personalRegistrationTables } from "./personal-registration.ts";
import { reportingTables } from "./reporting.ts";
import { directoryTables } from "./directory.ts";
import { employeeIncidentTables, employeeTables } from "./employee-schema.ts";
import { organizationTables } from "./organizations.ts";
import { householdTables, hasHouseholds } from "./household-vaults.ts";
import { familyTables } from "./families.ts";
import { initializeSharedVaultKeyState, sharedVaultKeyTables } from "./shared-vaults.ts";
import { initializeStagedSharedRotation, stagedRotationTables } from "./staged-shared-rotation.ts";

const dbSidecars = ["-wal", "-shm", "-journal"];
const standaloneTables = [
  "vaults", "revisions", "attachments", "collections", "item_lifecycle", "offline_devices", "vault_audit",
  "vault_recovery_requests", "vault_recovery_audit", "vault_travel", "vault_travel_audit", "shared_vaults",
  "shared_vault_members", "shared_vault_items", "shared_vault_audit", "item_links", "migration_receipts",
];

function checkStandalone(db: DatabaseSync) {
  const tables = new Set(db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT GLOB 'sqlite_*'")
    .all().map(row => row.name));
  tables.delete("vault_restore_receipt");
  tables.delete("vault_trusted_devices");
  tables.delete("account_devices");
  // Incident history was added after older standalone backups were written.
  tables.delete("incident_history");
  // The encrypted revision archive may be absent in a pre-history backup.
  tables.delete("incident_history_revisions");
  // Older backups can be restored before this encrypted owner setting exists.
  tables.delete("breach_monitoring");
  tables.delete("shared_breach_coverage");
  tables.delete("employee_breach_coverage");
  tables.delete("employee_notice_choices");
  tables.delete("employee_notice_deliveries");
  // Older snapshots may lack an entire feature schema.
  const incomplete = [householdTables, familyTables, employeeTables, employeeIncidentTables,
    organizationTables, directoryTables, reportingTables,
    familyBenefitTables, familyPairTables, personalRegistrationTables,
    browserHandoffTables, partnerTables, walletPasskeyTables, sharedVaultKeyTables, stagedRotationTables].map(feature => {
    const present = feature.filter(table => tables.delete(table)).length;
    return present !== 0 && present !== feature.length;
  }).some(Boolean);
  if (incomplete || tables.size !== standaloneTables.length || standaloneTables.some(table => !tables.has(table))) {
    throw new BackupFormatError("Use a standalone vault database initialized by this version of openPass.");
  }
}

function checkIntegrity(db: DatabaseSync) {
  const rows = db.prepare("PRAGMA integrity_check").all();
  if (rows.length !== 1 || rows[0]?.integrity_check !== "ok" || db.prepare("PRAGMA foreign_key_check").get()) {
    throw new BackupFormatError("The vault database failed SQLite integrity validation.");
  }
}

async function requireFile(path: string) {
  if (!(await stat(path)).isFile()) throw new BackupFormatError("Choose an existing regular file.");
}

async function requireAbsent(path: string) {
  try {
    await lstat(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
    throw error;
  }
  throw new BackupFormatError("Choose a new destination without existing files or SQLite sidecars.");
}

async function requireNewDestination(path: string) {
  await requireAbsent(path);
  await Promise.all(dbSidecars.map(suffix => requireAbsent(path + suffix)));
}

async function stage<T>(target: string, operation: (snapshot: string, artifact: string, target: string) => Promise<T>) {
  const absolute = resolve(target);
  const parent = await realpath(dirname(absolute));
  const destination = join(parent, basename(absolute));
  await requireNewDestination(destination);
  const staging = await mkdtemp(join(parent, ".openpass-backup-"));
  const snapshot = join(staging, "snapshot.sqlite");
  const artifact = join(staging, "archive.opb");
  try {
    return await operation(snapshot, artifact, destination);
  } finally {
    for (const path of [snapshot, artifact, ...dbSidecars.map(suffix => snapshot + suffix)]) {
      await rm(path, { force: true });
    }
    await rmdir(staging);
  }
}

async function publish(source: string, target: string) {
  const file = await open(source, "r+");
  try {
    await file.sync();
  } finally {
    await file.close();
  }
  await requireNewDestination(target);
  // A hard link in the destination directory publishes atomically and refuses replacement.
  await link(source, target);
  if (process.platform !== "win32") {
    const directory = await open(dirname(target), "r");
    try {
      await directory.sync();
    } finally {
      await directory.close();
    }
  }
}

async function snapshotOf(source: string, target: string) {
  await requireFile(source);
  const input = new DatabaseSync(source, { readOnly: true });
  try {
    checkStandalone(input);
    // Precreate a private file in the private staging directory.
    await (await open(target, "wx", 0o600)).close();
    await backup(input, target);
  } finally {
    input.close();
  }
  const copy = new DatabaseSync(target);
  try {
    checkStandalone(copy);
    const present = copy.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?");
    if (present.get("account_devices")) copy.exec("PRAGMA secure_delete=ON; DELETE FROM account_devices;");
    if (present.get("vault_trusted_devices")) {
      // Never distribute a live device envelope, even in an encrypted backup.
      copy.exec("PRAGMA secure_delete=ON; DELETE FROM vault_trusted_devices; VACUUM;");
    }
    checkIntegrity(copy);
  } finally {
    copy.close();
  }
}

export function createVaultBackup(source: string, target: string, recipient: KeyObject) {
  requireRecoveryKey(recipient, "public");
  return stage(target, async (snapshot, artifact, destination) => {
    await snapshotOf(source, snapshot);
    const sha256 = await sealBackup(snapshot, artifact, recipient);
    await publish(artifact, destination);
    return { sha256 };
  });
}

function retireSnapshotAccess(db: DatabaseSync, digest: string, now: number) {
  db.exec("PRAGMA journal_mode = DELETE; PRAGMA synchronous = FULL; BEGIN IMMEDIATE;");
  try {
    db.exec(`
      PRAGMA application_id = ${restoredVaultId};
      CREATE TABLE IF NOT EXISTS vault_restore_receipt (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1), sha256 TEXT NOT NULL,
        restored_at INTEGER NOT NULL, released_at INTEGER
      ) STRICT;
    `);
    const offlineEnrollments = db.prepare("DELETE FROM offline_devices").run().changes;
    initializeSharedVaultKeyState(db);
    initializeStagedSharedRotation(db);
    db.exec("PRAGMA secure_delete=ON; DELETE FROM shared_rotation_rows; DELETE FROM shared_rotation_stage;");
    let sharedMemberships = Number(db.prepare("DELETE FROM shared_vault_members").run().changes);
    if (hasHouseholds(db)) {
      sharedMemberships += Number(db.prepare("DELETE FROM household_grants").run().changes);
      db.prepare("UPDATE household_vaults SET held = 1, generation = ?").run(randomInt(2 ** 47, 2 ** 48));
    }
    // A snapshot may contain a key that was distributed or retired after it was taken.
    db.prepare(`
      INSERT INTO shared_vault_key_state (vault, generation, rotation_required)
      SELECT id, ?, 1 FROM shared_vaults WHERE true
      ON CONFLICT (vault) DO UPDATE SET generation = excluded.generation, rotation_required = 1
    `).run(randomInt(2 ** 47, 2 ** 48));
    const hasTable = db.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?");
    if (hasTable.get("account_devices")) db.exec("DELETE FROM account_devices");
    if (hasTable.get("vault_trusted_devices")) db.exec("DELETE FROM vault_trusted_devices");
    const walletPasskeyLinks = hasTable.get("vault_wallet_passkeys")
      ? db.prepare("DELETE FROM vault_wallet_passkeys WHERE sealed IS NOT NULL").run().changes : 0;
    const partnerApprovals = hasTable.get("vault_partner_approvals")
      ? db.prepare("DELETE FROM vault_partner_approvals WHERE active = 1").run().changes : 0;
    const familyEntries = hasTable.get("vault_family_members") ? db.prepare("DELETE FROM vault_family_members").run().changes : 0;
    const familyBenefits = hasTable.get("vault_family_benefits") ? db.prepare("DELETE FROM vault_family_benefits").run().changes : 0;
    const familyPairs = hasTable.get("vault_family_pairs") ? db.prepare("DELETE FROM vault_family_pairs").run().changes : 0;
    if (hasTable.get("vault_family_pair_requests")) db.prepare("DELETE FROM vault_family_pair_requests").run();
    const directoryUsers = hasTable.get("vault_directory_users") ? db.prepare(
      "UPDATE vault_directory_users SET epoch = NULL WHERE epoch IS NOT NULL",
    ).run().changes : 0;
    const organizationMemberships = hasTable.get("vault_organization_members")
      ? db.prepare("DELETE FROM vault_organization_members").run().changes : 0;
    const recoveryRequests = db.prepare("DELETE FROM vault_recovery_requests").run().changes;
    const emergencyKits = db.prepare("UPDATE vaults SET key = json_remove(key, '$.recovery') WHERE json_type(key, '$.recovery') IS NOT NULL")
      .run().changes;
    // An independent generation refuses signed key updates from either side of the snapshot.
    const rotationGenerations = db.prepare(`
      UPDATE vaults SET key = json_set(key, '$.rotation.generation', ?)
      WHERE json_type(key, '$.rotation.generation') = 'integer'
    `).run(randomInt(2 ** 47, 2 ** 48)).changes;
    const links = db.prepare(`
      UPDATE item_links SET revoked_at = CASE WHEN expires_at > ? THEN ? ELSE revoked_at END, sealed = NULL
      WHERE sealed IS NOT NULL AND revoked_at IS NULL
    `).run(now, now).changes;
    const travelHolds = db.prepare(`
      INSERT INTO vault_travel (issuer, tenant, subject, personal, managed_organization, generation)
      SELECT issuer, tenant, subject, 1, NULL, ? FROM (
        SELECT issuer, tenant, subject FROM vaults
        UNION SELECT issuer, tenant, owner AS subject FROM shared_vaults
      ) WHERE true
      ON CONFLICT (issuer, tenant, subject) DO UPDATE SET personal = 1, generation = MAX(vault_travel.generation + 1, excluded.generation)
    `).run(now).changes;
    db.prepare(`
      INSERT INTO vault_restore_receipt VALUES (1, ?, ?, NULL)
      ON CONFLICT (singleton) DO UPDATE SET sha256 = excluded.sha256, restored_at = excluded.restored_at, released_at = NULL
    `).run(digest, now);
    db.exec("COMMIT");
    return { offlineEnrollments, sharedMemberships, familyEntries, familyBenefits, familyPairs, directoryUsers,
      organizationMemberships, recoveryRequests, emergencyKits,
      rotationGenerations, links, travelHolds, partnerApprovals, walletPasskeyLinks };
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
}

export function restoreVaultBackup(source: string, target: string, recipient: KeyObject, digest: string, incident?: IncidentRestore) {
  requireRecoveryKey(recipient, "private");
  requireBackupDigest(digest);
  return stage(target, async (snapshot, _artifact, destination) => {
    await requireFile(source);
    await unsealBackup(source, snapshot, recipient, digest);
    const db = new DatabaseSync(snapshot);
    let retired;
    let rekey;
    const now = Date.now();
    try {
      db.exec("PRAGMA trusted_schema = OFF");
      checkStandalone(db);
      checkIntegrity(db);
      retired = retireSnapshotAccess(db, digest, now);
      if (incident) {
        rekey = await rekeyIncidentVault(db, incident, now);
        // The staged file can still contain ciphertext from deleted or replaced rows.
        db.exec("VACUUM");
      }
      checkIntegrity(db);
    } finally {
      db.close();
    }
    await publish(snapshot, destination);
    return { sha256: digest, restoredAt: new Date(now).toISOString(), hold: "pending", retired, ...(rekey && { rekey }) };
  });
}

export async function releaseVaultRestore(path: string, digest: string) {
  requireBackupDigest(digest);
  await requireFile(path);
  const db = new DatabaseSync(path);
  try {
    db.exec("PRAGMA trusted_schema = OFF; PRAGMA busy_timeout = 2500; BEGIN IMMEDIATE;");
    checkStandalone(db);
    checkIntegrity(db);
    const receipt = restoreReceipt(db);
    if (!receipt) throw new BackupFormatError("Choose a database staged by the standalone restore command.");
    if (receipt.digest !== digest) throw new BackupFormatError("The release digest does not match the staged restore.");
    if (receipt.releasedAt === null) {
      const now = Date.now();
      if (now < receipt.restoredAt) throw new BackupFormatError("Check the recovery host clock before release.");
      db.prepare("UPDATE vault_restore_receipt SET released_at = ? WHERE singleton = 1").run(now);
      if (restoreReceipt(db)?.releasedAt !== now) throw new BackupFormatError("Could not confirm the restore release.");
    }
    db.exec("COMMIT");
    return { sha256: digest, hold: "released" };
  } catch (error) {
    if (db.isTransaction) db.exec("ROLLBACK");
    throw error;
  } finally {
    db.close();
  }
}
