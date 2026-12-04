import type { DatabaseSync } from "node:sqlite";

export class RestoreHoldError extends Error {}

export function assertRestoreReleased(db: DatabaseSync) {
  const present = db.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'vault_restore_receipt'").get();
  if (present && db.prepare("SELECT 1 FROM vault_restore_receipt WHERE released_at IS NULL").get()) {
    throw new RestoreHoldError("The restored standalone vault is held for recovery review.");
  }
}
