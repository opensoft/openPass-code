import { createHash } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import type { SharedAudit } from "./shared-vaults.ts";
import type { Actor, Envelope, ItemEnvelope, VaultKeyWrap } from "./store.ts";

type Destination = "shared" | "household";
export type RotationRow = { kind: "item"; id: string; version: number; sealed: ItemEnvelope } |
  { kind: "case" | "revision" | "coverage"; id: string; version: number; sealed: Envelope };
type StagedRow = { kind: RotationRow["kind"]; id: string; version: number; old_digest: string; sealed: string };
type Rotation = { epoch: number; generation: number; key: string };

export const rotationPageLimit = 32;
export const stagedRotationTables = ["shared_incident_history", "shared_incident_revisions",
  "shared_rotation_stage", "shared_rotation_rows"] as const;

// The two shared destinations use separate row keys. These tables do not
// expose incident reads or writes; those require their own authorization API.
export function initializeStagedSharedRotation(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS shared_incident_history (
      destination TEXT NOT NULL CHECK (destination IN ('shared', 'household')),
      vault TEXT NOT NULL, id TEXT NOT NULL, item TEXT NOT NULL DEFAULT '',
      version INTEGER NOT NULL CHECK (version >= 1),
      sealed TEXT NOT NULL, PRIMARY KEY (destination, vault, id)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS shared_incident_revisions (
      destination TEXT NOT NULL CHECK (destination IN ('shared', 'household')),
      vault TEXT NOT NULL, id TEXT NOT NULL, version INTEGER NOT NULL CHECK (version >= 1),
      sealed TEXT NOT NULL, PRIMARY KEY (destination, vault, id, version)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS shared_breach_coverage (
      destination TEXT NOT NULL CHECK (destination IN ('shared', 'household')),
      vault TEXT NOT NULL, id TEXT NOT NULL,
      version INTEGER NOT NULL CHECK (version >= 1), sealed TEXT NOT NULL,
      inventory_digest TEXT,
      PRIMARY KEY (destination, vault)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS shared_rotation_stage (
      destination TEXT NOT NULL CHECK (destination IN ('shared', 'household')),
      vault TEXT NOT NULL, epoch INTEGER NOT NULL, generation INTEGER NOT NULL,
      key TEXT NOT NULL, PRIMARY KEY (destination, vault)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS shared_rotation_rows (
      destination TEXT NOT NULL CHECK (destination IN ('shared', 'household')),
      vault TEXT NOT NULL, epoch INTEGER NOT NULL,
      kind TEXT NOT NULL CHECK (kind IN ('item', 'case', 'revision', 'coverage')),
      id TEXT NOT NULL, version INTEGER NOT NULL, old_digest TEXT NOT NULL,
      sealed TEXT NOT NULL, PRIMARY KEY (destination, vault, epoch, kind, id, version)
    ) STRICT;
  `);
  const columns = db.prepare("PRAGMA table_info(shared_incident_history)").all() as Array<{ name: string }>;
  if (!columns.some(column => column.name === "item")) {
    db.exec("ALTER TABLE shared_incident_history ADD COLUMN item TEXT NOT NULL DEFAULT ''");
  }
  const coverageColumns = db.prepare("PRAGMA table_info(shared_breach_coverage)").all() as Array<{ name: string }>;
  if (!coverageColumns.some(column => column.name === "inventory_digest")) {
    // Legacy ciphertext is retained, but cannot be credited to a current
    // inventory until an authorized writer performs a fresh audit.
    db.exec("ALTER TABLE shared_breach_coverage ADD COLUMN inventory_digest TEXT");
  }
  const stageSchema = db.prepare("SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = 'shared_rotation_rows'")
    .get() as { sql: string };
  if (!stageSchema.sql.includes("'coverage'")) {
    // Existing installs can have an unfinished stage. Preserve its rows while
    // allowing the new encrypted coverage row to join the same atomic switch.
    db.exec(`BEGIN IMMEDIATE;
      CREATE TABLE shared_rotation_rows_next (
        destination TEXT NOT NULL CHECK (destination IN ('shared', 'household')),
        vault TEXT NOT NULL, epoch INTEGER NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('item', 'case', 'revision', 'coverage')),
        id TEXT NOT NULL, version INTEGER NOT NULL, old_digest TEXT NOT NULL,
        sealed TEXT NOT NULL, PRIMARY KEY (destination, vault, epoch, kind, id, version)
      ) STRICT;
      INSERT INTO shared_rotation_rows_next SELECT * FROM shared_rotation_rows;
      DROP TABLE shared_rotation_rows;
      ALTER TABLE shared_rotation_rows_next RENAME TO shared_rotation_rows;
      COMMIT;`);
  }
}

export function stagedSharedRotation(db: DatabaseSync, destination: Destination,
  authorized: (actor: Actor, vault: string, scope?: "manage" | "editor") =>
    { key: string; keyGeneration: number; rotationRequired: boolean; rotationEpoch: number },
  replaceKey: (vault: string, key: VaultKeyWrap, generation: number) => void,
  audit: (actor: Actor, event: SharedAudit, status: number) => void,
  atomic: <T>(operation: () => T) => T) {
  const itemTable = destination === "shared" ? "shared_vault_items" : "household_items";
  const activeTables = [
    { kind: "item", table: itemTable, column: "envelope" },
    { kind: "case", table: "shared_incident_history", column: "sealed" },
    { kind: "revision", table: "shared_incident_revisions", column: "sealed" },
    { kind: "coverage", table: "shared_breach_coverage", column: "sealed" },
  ] as const;
  const hash = (value: string) => createHash("sha256").update(value).digest("base64url");
  const keyOf = (row: Pick<RotationRow, "kind" | "id" | "version">) =>
    JSON.stringify([row.kind, row.id, row.version]);
  const readStage = (vault: string) => db.prepare(`
    SELECT epoch, generation, key FROM shared_rotation_stage WHERE destination = ? AND vault = ?
  `).get(destination, vault) as Rotation | undefined;

  function requireRotation(actor: Actor, vault: string, generation: number, epoch: number) {
    const current = authorized(actor, vault, "manage");
    if (!current.rotationRequired || current.keyGeneration !== generation ||
        current.rotationEpoch !== epoch) throw new Problem(409);
    return current;
  }

  function activeRowCount(vault: string) {
    return activeTables.reduce((total, { table }) => {
      const source = table === itemTable ? "WHERE vault = ?" : "WHERE destination = ? AND vault = ?";
      const args = table === itemTable ? [vault] : [destination, vault];
      const row = db.prepare(`SELECT COUNT(*) AS total FROM ${table} ${source}`).get(...args) as { total: number };
      return total + row.total;
    }, 0);
  }

  function rowAddress(vault: string, row: Pick<RotationRow, "kind" | "id" | "version">,
    exactVersion = false) {
    const source = activeTables.find(entry => entry.kind === row.kind)!;
    const args: Array<string | number> = source.kind === "item" ? [vault, row.id] : [destination, vault, row.id];
    let where = source.kind === "item" ? "vault = ? AND id = ?" : "destination = ? AND vault = ? AND id = ?";
    if (row.kind === "revision" || exactVersion) {
      where += " AND version = ?";
      args.push(row.version);
    }
    return { source, where, args };
  }

  function currentRow(vault: string, row: Pick<RotationRow, "kind" | "id" | "version">) {
    const { source, where, args } = rowAddress(vault, row);
    const found = db.prepare(`SELECT id, version, ${source.column} AS sealed FROM ${source.table} WHERE ${where}`)
      .get(...args) as { id: string; version: number; sealed: string } | undefined;
    return found && { ...found, kind: row.kind };
  }

  function rotationStatus(actor: Actor, vault: string, event: SharedAudit) {
    return atomic(() => {
      const current = authorized(actor, vault, "manage");
      const stage = readStage(vault);
      audit(actor, event, 200);
      return { keyGeneration: current.keyGeneration, rotationEpoch: current.rotationEpoch,
        rotationRequired: current.rotationRequired,
        stage: stage?.epoch === current.rotationEpoch && stage.generation === current.keyGeneration
          ? { key: JSON.parse(stage.key) as VaultKeyWrap, stageKeyDigest: hash(stage.key) } : null };
    });
  }

  function beginRotation(actor: Actor, vault: string, generation: number, epoch: number,
    key: VaultKeyWrap, event: SharedAudit) {
    return atomic(() => {
      const current = requireRotation(actor, vault, generation, epoch);
      const previous = JSON.parse(current.key) as VaultKeyWrap;
      if (previous.salt === key.salt || previous.wrapped.data === key.wrapped.data) throw new Problem(409);
      const encoded = JSON.stringify(key);
      const existing = readStage(vault);
      if (existing?.epoch === epoch && existing.generation === generation) {
        if (existing.key !== encoded) throw new Problem(409);
      } else {
        db.prepare("DELETE FROM shared_rotation_rows WHERE destination = ? AND vault = ?").run(destination, vault);
        db.prepare("DELETE FROM shared_rotation_stage WHERE destination = ? AND vault = ?").run(destination, vault);
        db.prepare(`INSERT INTO shared_rotation_stage VALUES (?, ?, ?, ?, ?)`).run(destination, vault, epoch, generation, encoded);
      }
      audit(actor, event, 200);
      return { key, stageKeyDigest: hash(encoded) };
    });
  }

  function stageRotation(actor: Actor, vault: string, generation: number, epoch: number,
    stageKeyDigest: string, rows: readonly RotationRow[], event: SharedAudit) {
    return atomic(() => {
      requireRotation(actor, vault, generation, epoch);
      const stage = readStage(vault);
      if (stage?.epoch !== epoch || stage?.generation !== generation || hash(stage.key) !== stageKeyDigest ||
          !rows.length || rows.length > rotationPageLimit) throw new Problem(409);
      const seen = new Set<string>();
      for (const row of rows) {
        const identity = keyOf(row);
        if (seen.has(identity)) throw new Problem(409);
        seen.add(identity);
        const active = currentRow(vault, row);
        const sealed = JSON.stringify(row.sealed);
        if (active?.version !== row.version || active?.sealed === sealed) throw new Problem(409);
        const digest = hash(active.sealed);
        const previous = db.prepare(`
          SELECT old_digest, sealed FROM shared_rotation_rows
          WHERE destination = ? AND vault = ? AND epoch = ? AND kind = ? AND id = ? AND version = ?
        `).get(destination, vault, epoch, row.kind, row.id, row.version) as
          { old_digest: string; sealed: string } | undefined;
        if (previous) {
          if (previous.old_digest !== digest || previous.sealed !== sealed) throw new Problem(409);
        } else {
          db.prepare("INSERT INTO shared_rotation_rows VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
            .run(destination, vault, epoch, row.kind, row.id, row.version, digest, sealed);
        }
      }
      audit(actor, event, 200);
      return { accepted: rows.length };
    });
  }

  // A browser may lose an accepted page reply and its randomized replacement
  // ciphertext. Resetting only the staged copy lets the current manager start
  // again with the saved replacement code; active ciphertext and the write
  // hold remain untouched.
  function resetRotation(actor: Actor, vault: string, generation: number, epoch: number,
    stageKeyDigest: string, event: SharedAudit) {
    return atomic(() => {
      requireRotation(actor, vault, generation, epoch);
      const stage = readStage(vault);
      if (stage?.epoch !== epoch || stage?.generation !== generation ||
          hash(stage.key) !== stageKeyDigest) throw new Problem(409);
      discardStage(vault);
      audit(actor, event, 200);
      return {};
    });
  }

  function replaceStagedRow(vault: string, next: StagedRow) {
    const current = currentRow(vault, next);
    if (!current || next.old_digest !== hash(current.sealed) || next.sealed === current.sealed) {
      throw new Problem(409);
    }
    const { source, where, args } = rowAddress(vault, next, true);
    const changed = db.prepare(`UPDATE ${source.table} SET ${source.column} = ?
      WHERE ${where} AND ${source.column} = ?`).run(next.sealed, ...args, current.sealed).changes;
    if (changed !== 1) throw new Problem(409);
  }

  function finishRotation(actor: Actor, vault: string, generation: number, epoch: number,
    stageKeyDigest: string, event: SharedAudit) {
    return atomic(() => {
      requireRotation(actor, vault, generation, epoch);
      const stage = readStage(vault);
      if (stage?.epoch !== epoch || stage?.generation !== generation ||
          hash(stage.key) !== stageKeyDigest) throw new Problem(409);
      const stagedCount = db.prepare(`
        SELECT COUNT(*) AS total FROM shared_rotation_rows WHERE destination = ? AND vault = ? AND epoch = ?
      `).get(destination, vault, epoch) as { total: number };
      if (activeRowCount(vault) !== stagedCount.total) throw new Problem(409);
      const rows = db.prepare(`
        SELECT kind, id, version, old_digest, sealed FROM shared_rotation_rows
        WHERE destination = ? AND vault = ? AND epoch = ?
      `).iterate(destination, vault, epoch) as IterableIterator<StagedRow>;
      for (const next of rows) replaceStagedRow(vault, next);
      const keyGeneration = generation + 1;
      replaceKey(vault, JSON.parse(stage.key) as VaultKeyWrap, keyGeneration);
      db.prepare("DELETE FROM shared_rotation_rows WHERE destination = ? AND vault = ?").run(destination, vault);
      db.prepare("DELETE FROM shared_rotation_stage WHERE destination = ? AND vault = ?").run(destination, vault);
      audit(actor, event, 200);
      return keyGeneration;
    });
  }

  function hasIncidentHistory(vault: string) {
    return Boolean(db.prepare(`
      SELECT 1 FROM shared_incident_history WHERE destination = ? AND vault = ?
      UNION ALL SELECT 1 FROM shared_incident_revisions WHERE destination = ? AND vault = ?
      UNION ALL SELECT 1 FROM shared_breach_coverage WHERE destination = ? AND vault = ? LIMIT 1
    `).get(destination, vault, destination, vault, destination, vault));
  }

  function discardStage(vault: string) {
    db.prepare("DELETE FROM shared_rotation_rows WHERE destination = ? AND vault = ?").run(destination, vault);
    db.prepare("DELETE FROM shared_rotation_stage WHERE destination = ? AND vault = ?").run(destination, vault);
  }

  return { rotationStatus, beginRotation, stageRotation, resetRotation, finishRotation,
    hasIncidentHistory, discardStage };
}
