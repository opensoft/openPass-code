import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import type { Actor } from "./store.ts";

// The client decrypts and checks opt-in while Personal is unlocked. A scoped
// scheduled write then binds to that exact encrypted policy version. The
// comparison runs inside the scoped write transaction, so an opt-out or any
// other policy change cannot race past it. Manual writes omit the guard.
export function requireScheduledBreachPolicy(db: DatabaseSync, actor: Actor,
  expectedVersion: number | undefined) {
  if (expectedVersion === undefined) return;
  if (!Number.isSafeInteger(expectedVersion) || expectedVersion < 1 || expectedVersion >= 1_000_000) {
    throw new Problem(400);
  }
  const row = db.prepare(`SELECT monitoring.version FROM vaults
    JOIN breach_monitoring AS monitoring ON monitoring.vault = vaults.id
    WHERE vaults.issuer = ? AND vaults.tenant = ? AND vaults.subject = ?`)
    .get(actor.issuer, actor.tenant, actor.subject) as { version: number } | undefined;
  if (row?.version !== expectedVersion) throw new Problem(409);
}
