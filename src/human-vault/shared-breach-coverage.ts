import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import type { Actor, Envelope } from "./store.ts";
import type { SharedAudit } from "./shared-vaults.ts";

type Destination = "shared" | "household";
type Authority = { keyGeneration: number; rotationRequired: boolean; audience?: { version: string } };
type Inventory = { id: string; version: number }[];

// The service sees only ciphertext and item revisions. Covered domains and
// audit times remain encrypted under the selected vault's data key.
export function sharedBreachCoverage(db: DatabaseSync, destination: Destination,
  authorized: (actor: Actor, vault: string, scope?: "manage" | "editor") => Authority,
  audit: (actor: Actor, event: SharedAudit, status: number) => void,
  atomic: <T>(operation: () => T) => T) {
  const items = destination === "shared" ? "shared_vault_items" : "household_items";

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
    inventory: Inventory, sealed: Envelope, event: SharedAudit) {
    return atomic(() => {
      const state = authorized(actor, vault, "editor");
      if (state.rotationRequired || state.keyGeneration !== expectedKeyGeneration ||
          state.audience?.version !== expectedAudience) throw new Problem(409);
      const rows = db.prepare(`SELECT id, version FROM ${items} WHERE vault = ? ORDER BY id`)
        .all(vault) as Inventory;
      if (rows.length !== inventory.length || rows.some((row, index) =>
        row.id !== inventory[index]?.id || row.version !== inventory[index]?.version)) {
        throw new Problem(409);
      }
      const prior = db.prepare(`SELECT version FROM shared_breach_coverage
        WHERE destination = ? AND vault = ?`).get(destination, vault) as
        { version: number } | undefined;
      if ((prior?.version ?? 0) !== expectedVersion) throw new Problem(409);
      const version = expectedVersion + 1;
      db.prepare(`INSERT INTO shared_breach_coverage (destination, vault, id, version, sealed)
        VALUES (?, ?, ?, ?, ?) ON CONFLICT(destination, vault)
        DO UPDATE SET version = excluded.version, sealed = excluded.sealed`)
        .run(destination, vault, vault, version, JSON.stringify(sealed));
      audit(actor, event, 200);
      return { version };
    });
  }

  return { read, write };
}
