import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import type { Actor, Envelope } from "./store.ts";
import type { SharedAudit } from "./shared-vaults.ts";
import { requireScheduledBreachPolicy } from "./scheduled-breach-guard.ts";

type Destination = "shared" | "household";
type Authority = {
  role?: string; keyGeneration: number; rotationRequired: boolean; audience?: { version: string };
};
type CaseRow = { item: string; version: number; sealed: string };
const maxCases = 128;

// Incident ciphertext is kept under the selected vault's key, and an item ID
// binds every case to the vault content whose permission is checked on access.
export function sharedIncidents(db: DatabaseSync, destination: Destination,
  authorized: (actor: Actor, vault: string, scope?: "manage" | "editor") => Authority,
  audit: (actor: Actor, event: SharedAudit, status: number) => void,
  atomic: <T>(operation: () => T) => T) {
  const items = destination === "shared" ? "shared_vault_items" : "household_items";
  const current = db.prepare(`
    SELECT item, version, sealed FROM shared_incident_history
    WHERE destination = ? AND vault = ? AND id = ?
  `);
  // Household tables are initialized on the first eligible Family request.
  const activeItem = (vault: string, item: string) =>
    db.prepare(`SELECT version FROM ${items} WHERE vault = ? AND id = ?`)
      .get(vault, item) as { version: number } | undefined;

  function readable(vault: string, id: string, custodian: boolean) {
    const row = current.get(destination, vault, id) as CaseRow | undefined;
    if (!row || !row.item || (!custodian && !activeItem(vault, row.item))) throw new Problem(403);
    return row;
  }

  function list(actor: Actor, vault: string, event: SharedAudit) {
    return atomic(() => {
      const { role } = authorized(actor, vault);
      const custodian = role === "owner" || role === "manager";
      const rows = db.prepare(`
        SELECT h.id, h.item, h.version, h.sealed FROM shared_incident_history h
        LEFT JOIN ${items} i ON i.vault = h.vault AND i.id = h.item
        WHERE h.destination = ? AND h.vault = ? AND h.item <> ''
          AND (? = 1 OR i.id IS NOT NULL) ORDER BY h.id
      `).all(destination, vault, Number(custodian)) as Array<{ id: string } & CaseRow>;
      audit(actor, event, 200);
      return rows.map(row => ({ id: row.id, item: row.item, version: row.version,
        sealed: JSON.parse(row.sealed) as Envelope }));
    });
  }

  function revisions(actor: Actor, vault: string, id: string, after: number, event: SharedAudit) {
    return atomic(() => {
      const { role } = authorized(actor, vault);
      readable(vault, id, role === "owner" || role === "manager");
      const rows = db.prepare(`
        SELECT version, sealed FROM shared_incident_revisions
        WHERE destination = ? AND vault = ? AND id = ? AND version > ?
        ORDER BY version LIMIT 51
      `).all(destination, vault, id, after) as Array<{ version: number; sealed: string }>;
      audit(actor, event, 200);
      return { revisions: rows.slice(0, 50).map(row => ({ version: row.version,
        sealed: JSON.parse(row.sealed) as Envelope })), hasMore: rows.length > 50 };
    });
  }

  function write(actor: Actor, vault: string, id: string, item: string, expectedVersion: number,
    expectedItemVersion: number, expectedKeyGeneration: number, expectedAudience: string | undefined,
    sealed: Envelope, event: SharedAudit, expectedMonitoringVersion?: number) {
    return atomic(() => {
      const state = authorized(actor, vault, "editor");
      requireScheduledBreachPolicy(db, actor, expectedMonitoringVersion);
      if (state.rotationRequired || state.keyGeneration !== expectedKeyGeneration ||
          state.audience?.version !== expectedAudience) throw new Problem(409);
      const itemRow = activeItem(vault, item);
      if (!itemRow || itemRow.version !== expectedItemVersion) throw new Problem(409);
      const row = current.get(destination, vault, id) as CaseRow | undefined;
      if ((row?.version ?? 0) !== expectedVersion || (row && row.item !== item)) throw new Problem(409);
      if (!row && Number(db.prepare(`
        SELECT COUNT(*) AS total FROM shared_incident_history WHERE destination = ? AND vault = ?
      `).get(destination, vault)?.total) >= maxCases) throw new Problem(409);
      if (row) db.prepare(`
        INSERT INTO shared_incident_revisions (destination, vault, id, version, sealed)
        VALUES (?, ?, ?, ?, ?)
      `).run(destination, vault, id, row.version, row.sealed);
      const version = expectedVersion + 1;
      db.prepare(`
        INSERT INTO shared_incident_history (destination, vault, id, item, version, sealed)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(destination, vault, id) DO UPDATE SET version = excluded.version, sealed = excluded.sealed
      `).run(destination, vault, id, item, version, JSON.stringify(sealed));
      audit(actor, event, 200);
      return { version };
    });
  }

  return { list, revisions, write };
}
