import type { DatabaseSync } from "node:sqlite";
import { createHash } from "node:crypto";
import { Problem } from "../api/problems.ts";
import type { Actor, Envelope } from "./store.ts";
import type { SharedAudit } from "./shared-vaults.ts";
import { requireScheduledBreachPolicy } from "./scheduled-breach-guard.ts";

type Destination = "shared" | "household";
type Authority = { keyGeneration: number; rotationRequired: boolean; role?: string;
  audience?: { version: string } };
type Inventory = { id: string; version: number }[];

// The service sees only ciphertext and item revisions. Covered domains and
// audit times remain encrypted under the selected vault's data key.
export function sharedBreachCoverage(db: DatabaseSync, destination: Destination,
  authorized: (actor: Actor, vault: string, scope?: "manage" | "editor") => Authority,
  audit: (actor: Actor, event: SharedAudit, status: number) => void,
  atomic: <T>(operation: () => T) => T) {
  const items = destination === "shared" ? "shared_vault_items" : "household_items";
  const currentItems = (vault: string) => db.prepare(`SELECT id, version FROM ${items} WHERE vault = ? ORDER BY id`)
    .all(vault) as Inventory;
  const digest = (vault: string, state: Authority, rows: Inventory) => createHash("sha256")
    .update(JSON.stringify(["openpass-shared-coverage-scope-v1", destination, vault,
      state.keyGeneration, state.rotationRequired, state.audience?.version ?? null, rows]))
    .digest("base64url");

  // This is navigation metadata. It says whether a prior ciphertext still
  // addresses the current scope, never whether its encrypted result was complete.
  function head(actor: Actor, vault: string, event: SharedAudit) {
    return atomic(() => {
      const state = authorized(actor, vault);
      const writable = ["owner", "editor", "manager"].includes(state.role ?? "");
      const row = db.prepare(`SELECT version, inventory_digest FROM shared_breach_coverage
        WHERE destination = ? AND vault = ?`).get(destination, vault) as
        { version: number; inventory_digest: string | null } | undefined;
      const currentDigest = writable ? digest(vault, state, currentItems(vault)) : null;
      audit(actor, event, 200);
      return { present: Boolean(row), current: Boolean(writable && !state.rotationRequired &&
        row?.inventory_digest && row.inventory_digest === currentDigest), writable,
        version: row?.version ?? 0, digest: currentDigest };
    });
  }

  function read(actor: Actor, vault: string, event: SharedAudit) {
    return atomic(() => {
      authorized(actor, vault);
      const row = db.prepare(`SELECT version, sealed FROM shared_breach_coverage
        WHERE destination = ? AND vault = ?`).get(destination, vault) as
        { version: number; sealed: string } | undefined;
      audit(actor, event, 200);
      return row ? { version: row.version, sealed: JSON.parse(row.sealed) as Envelope } : null;
    });
  }

  function write(actor: Actor, vault: string, expectedVersion: number,
    expectedKeyGeneration: number, expectedAudience: string | undefined,
    inventory: Inventory | undefined, sealed: Envelope, event: SharedAudit,
    expectedMonitoringVersion?: number) {
    return atomic(() => {
      // A settings-only write cannot certify a full item audit. Reserve those
      // writes for custodians and clear the coverage proof until the next run.
      const state = authorized(actor, vault, inventory ? "editor" : "manage");
      requireScheduledBreachPolicy(db, actor, expectedMonitoringVersion);
      if (state.rotationRequired || state.keyGeneration !== expectedKeyGeneration ||
          state.audience?.version !== expectedAudience) throw new Problem(409);
      const rows = inventory ? currentItems(vault) : undefined;
      if (inventory && (rows!.length !== inventory.length || rows!.some((row, index) =>
        row.id !== inventory[index]?.id || row.version !== inventory[index]?.version))) {
        throw new Problem(409);
      }
      const prior = db.prepare(`SELECT version FROM shared_breach_coverage
        WHERE destination = ? AND vault = ?`).get(destination, vault) as
        { version: number } | undefined;
      if ((prior?.version ?? 0) !== expectedVersion) throw new Problem(409);
      const version = expectedVersion + 1;
      db.prepare(`INSERT INTO shared_breach_coverage
        (destination, vault, id, version, sealed, inventory_digest)
        VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(destination, vault)
        DO UPDATE SET version = excluded.version, sealed = excluded.sealed,
          inventory_digest = excluded.inventory_digest`)
        .run(destination, vault, vault, version, JSON.stringify(sealed),
          rows ? digest(vault, state, rows) : null);
      audit(actor, event, 200);
      return { version };
    });
  }

  return { read, head, write };
}
