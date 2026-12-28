import { createHash } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import type { SharedAudit } from "./shared-vaults.ts";
import type { Actor, Envelope, ItemEnvelope, VaultKeyWrap } from "./store.ts";

type Destination = "shared" | "household";
export type RotationRow = { kind: "item"; id: string; version: number; sealed: ItemEnvelope } |
  { kind: "case" | "revision"; id: string; version: number; sealed: Envelope };
type StoredRow = { kind: RotationRow["kind"]; id: string; version: number; sealed: string };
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
      vault TEXT NOT NULL, id TEXT NOT NULL, version INTEGER NOT NULL CHECK (version >= 1),
      sealed TEXT NOT NULL, PRIMARY KEY (destination, vault, id)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS shared_incident_revisions (
      destination TEXT NOT NULL CHECK (destination IN ('shared', 'household')),
      vault TEXT NOT NULL, id TEXT NOT NULL, version INTEGER NOT NULL CHECK (version >= 1),
      sealed TEXT NOT NULL, PRIMARY KEY (destination, vault, id, version)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS shared_rotation_stage (
      destination TEXT NOT NULL CHECK (destination IN ('shared', 'household')),
      vault TEXT NOT NULL, epoch INTEGER NOT NULL, generation INTEGER NOT NULL,
      key TEXT NOT NULL, PRIMARY KEY (destination, vault)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS shared_rotation_rows (
      destination TEXT NOT NULL CHECK (destination IN ('shared', 'household')),
      vault TEXT NOT NULL, epoch INTEGER NOT NULL,
      kind TEXT NOT NULL CHECK (kind IN ('item', 'case', 'revision')),
      id TEXT NOT NULL, version INTEGER NOT NULL, old_digest TEXT NOT NULL,
      sealed TEXT NOT NULL, PRIMARY KEY (destination, vault, epoch, kind, id, version)
    ) STRICT;
  `);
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
  ] as const;
  const hash = (value: string) => createHash("sha256").update(value).digest("base64url");
  const keyOf = (row: Pick<StoredRow, "kind" | "id" | "version">) =>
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

  function activeRows(vault: string) {
    return activeTables.flatMap(({ kind, table, column }) => {
      const source = table === itemTable ? "WHERE vault = ?" : "WHERE destination = ? AND vault = ?";
      const args = table === itemTable ? [vault] : [destination, vault];
      return (db.prepare(`SELECT id, version, ${column} AS sealed FROM ${table} ${source}`).all(...args) as
        Array<{ id: string; version: number; sealed: string }>).map(row => ({ ...row, kind }));
    });
  }

  function currentRow(vault: string, row: RotationRow): StoredRow | undefined {
    const source = activeTables.find(entry => entry.kind === row.kind)!;
    const where = row.kind === "revision"
      ? "destination = ? AND vault = ? AND id = ? AND version = ?"
      : source.kind === "item" ? "vault = ? AND id = ?" : "destination = ? AND vault = ? AND id = ?";
    const args = source.kind === "item" ? [vault, row.id]
      : row.kind === "revision" ? [destination, vault, row.id, row.version]
        : [destination, vault, row.id];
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
          ? { key: JSON.parse(stage.key) as VaultKeyWrap } : null };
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
      return { key };
    });
  }

  function stageRotation(actor: Actor, vault: string, generation: number, epoch: number,
    rows: readonly RotationRow[], event: SharedAudit) {
    return atomic(() => {
      requireRotation(actor, vault, generation, epoch);
      const stage = readStage(vault);
      if (!stage || stage.epoch !== epoch || stage.generation !== generation ||
          !rows.length || rows.length > rotationPageLimit) throw new Problem(409);
      const seen = new Set<string>();
      for (const row of rows) {
        const identity = keyOf(row);
        if (seen.has(identity)) throw new Problem(409);
        seen.add(identity);
        const active = currentRow(vault, row);
        const sealed = JSON.stringify(row.sealed);
        if (!active || active.version !== row.version || active.sealed === sealed) throw new Problem(409);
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

  function finishRotation(actor: Actor, vault: string, generation: number, epoch: number, event: SharedAudit) {
    return atomic(() => {
      requireRotation(actor, vault, generation, epoch);
      const stage = readStage(vault);
      if (!stage || stage.epoch !== epoch || stage.generation !== generation) throw new Problem(409);
      const active = activeRows(vault);
      const staged = db.prepare(`
        SELECT kind, id, version, old_digest, sealed FROM shared_rotation_rows
        WHERE destination = ? AND vault = ? AND epoch = ?
      `).all(destination, vault, epoch) as StagedRow[];
      if (active.length !== staged.length) throw new Problem(409);
      const replacements = new Map(staged.map(row => [keyOf(row), row]));
      if (replacements.size !== staged.length) throw new Problem(409);
      for (const row of active) {
        const next = replacements.get(keyOf(row));
        if (!next || next.old_digest !== hash(row.sealed) || next.sealed === row.sealed) throw new Problem(409);
      }
      for (const row of active) {
        const next = replacements.get(keyOf(row))!;
        const source = activeTables.find(entry => entry.kind === row.kind)!;
        const where = row.kind === "revision"
          ? "destination = ? AND vault = ? AND id = ? AND version = ? AND sealed = ?"
          : source.kind === "item" ? "vault = ? AND id = ? AND version = ? AND envelope = ?"
            : "destination = ? AND vault = ? AND id = ? AND version = ? AND sealed = ?";
        const args = source.kind === "item" ? [vault, row.id, row.version, row.sealed]
          : [destination, vault, row.id, row.version, row.sealed];
        const changed = db.prepare(`UPDATE ${source.table} SET ${source.column} = ? WHERE ${where}`)
          .run(next.sealed, ...args).changes;
        if (changed !== 1) throw new Problem(409);
      }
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
      UNION ALL SELECT 1 FROM shared_incident_revisions WHERE destination = ? AND vault = ? LIMIT 1
    `).get(destination, vault, destination, vault));
  }

  function discardStage(vault: string) {
    db.prepare("DELETE FROM shared_rotation_rows WHERE destination = ? AND vault = ?").run(destination, vault);
    db.prepare("DELETE FROM shared_rotation_stage WHERE destination = ? AND vault = ?").run(destination, vault);
  }

  return { rotationStatus, beginRotation, stageRotation, finishRotation, hasIncidentHistory, discardStage };
}
