import type { DatabaseSync } from "node:sqlite";
import { BackupFormatError, isBackupDigest } from "./backup-envelope.ts";

// New restores retain this SQLite file identifier even if the receipt table is lost.
export const restoredVaultId = 0x4f505253; // OPRS
export class RestoreHoldError extends BackupFormatError {}

function validTime(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

export function restoreReceipt(db: DatabaseSync) {
  const entry = db.prepare("SELECT type FROM sqlite_schema WHERE name = 'vault_restore_receipt' COLLATE NOCASE").get();
  if (!entry && db.prepare("PRAGMA application_id").get()?.application_id !== restoredVaultId) return undefined;
  const invalid = "The restore receipt is missing or invalid. Stage a fresh copy from the verified backup.";
  if (entry?.type !== "table") throw new RestoreHoldError(invalid);

  // Older restores carry the same receipt without the file identifier.
  const rows = db.prepare("SELECT * FROM vault_restore_receipt LIMIT 2").all();
  const row = rows[0];
  if (rows.length !== 1 || row?.singleton !== 1 || !isBackupDigest(row.sha256) || !validTime(row.restored_at)) {
    throw new RestoreHoldError(invalid);
  }
  if (row.released_at !== null && (!validTime(row.released_at) || row.released_at < row.restored_at)) {
    throw new RestoreHoldError(invalid);
  }
  return { digest: row.sha256, restoredAt: row.restored_at, releasedAt: row.released_at };
}

export function assertRestoreReleased(db: DatabaseSync) {
  if (restoreReceipt(db)?.releasedAt === null) {
    throw new RestoreHoldError("The restored standalone vault is held for recovery review.");
  }
}
