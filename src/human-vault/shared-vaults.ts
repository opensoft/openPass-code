import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import type { organizations } from "./organizations.ts";
import type { Actor, ItemEnvelope, VaultKeyWrap } from "./store.ts";
import { initializeStagedSharedRotation, stagedSharedRotation } from "./staged-shared-rotation.ts";
import { sharedIncidents } from "./shared-incidents.ts";
import { sharedBreachCoverage } from "./shared-breach-coverage.ts";

export type MemberRole = "editor" | "viewer" | "guest";
export type SharedVaultRole = MemberRole | "owner";
export const maxSharedItems = 100;
export const sharedVaultKeyTables = ["shared_vault_key_state"] as const;
type GuestPolicy = (actor: Actor) => boolean;
type VaultRow = {
  id: string; owner: string; key: string; membership: MemberRole | null; generation: number;
  rotationRequired: number; epoch: number;
};
type SharedItem = { id: string; version: number; envelope: ItemEnvelope };
export type SharedAudit = {
  requestId: string; action: string; vault: string | null; item: string | null; target: string | null;
  role: MemberRole | "manager" | null;
};

export function isMemberRole(value: unknown): value is MemberRole {
  return value === "editor" || value === "viewer" || value === "guest";
}

export function initializeSharedVaultKeyState(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS shared_vault_key_state (
      vault TEXT PRIMARY KEY REFERENCES shared_vaults(id), generation INTEGER NOT NULL CHECK (generation >= 1),
      rotation_required INTEGER NOT NULL CHECK (rotation_required IN (0, 1)),
      epoch INTEGER NOT NULL DEFAULT 0 CHECK (epoch >= 0)
    ) STRICT;
    CREATE TRIGGER IF NOT EXISTS shared_vault_member_removed AFTER DELETE ON shared_vault_members BEGIN
      INSERT INTO shared_vault_key_state (vault, generation, rotation_required) VALUES (OLD.vault, 1, 1)
      ON CONFLICT (vault) DO UPDATE SET rotation_required = 1;
    END;
  `);
  const columns = db.prepare("PRAGMA table_info(shared_vault_key_state)").all() as Array<{ name: string }>;
  if (!columns.some(column => column.name === "epoch")) {
    db.exec("ALTER TABLE shared_vault_key_state ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0 CHECK (epoch >= 0)");
  }
  db.exec(`
    CREATE TRIGGER IF NOT EXISTS shared_rotation_insert AFTER INSERT ON shared_vault_key_state
    WHEN NEW.rotation_required = 1 BEGIN
      UPDATE shared_vault_key_state SET epoch = epoch + 1 WHERE vault = NEW.vault;
    END;
    CREATE TRIGGER IF NOT EXISTS shared_rotation_repeat AFTER UPDATE OF rotation_required ON shared_vault_key_state
    WHEN NEW.rotation_required = 1 BEGIN
      UPDATE shared_vault_key_state SET epoch = epoch + 1 WHERE vault = NEW.vault;
    END;
  `);
}

export function initializeSharedVaults(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS shared_vaults (
      id TEXT PRIMARY KEY, issuer TEXT NOT NULL, tenant TEXT NOT NULL, owner TEXT NOT NULL, key TEXT NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS shared_vault_members (
      vault TEXT NOT NULL REFERENCES shared_vaults(id), subject TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('editor', 'viewer', 'guest')), PRIMARY KEY (vault, subject)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS shared_vault_items (
      vault TEXT NOT NULL REFERENCES shared_vaults(id), id TEXT NOT NULL, version INTEGER NOT NULL,
      envelope TEXT NOT NULL, PRIMARY KEY (vault, id)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS shared_vault_audit (
      request TEXT PRIMARY KEY, at TEXT NOT NULL, issuer TEXT NOT NULL, tenant TEXT NOT NULL,
      actor TEXT NOT NULL, action TEXT NOT NULL, vault TEXT, item TEXT, target TEXT, role TEXT, status INTEGER NOT NULL
    ) STRICT;
  `);
  initializeSharedVaultKeyState(db);
  initializeStagedSharedRotation(db);
}

export function sharedVaults(db: DatabaseSync, clock: () => number, guest: GuestPolicy,
  organization: Pick<ReturnType<typeof organizations>, "effectiveRole" | "canGrant" | "directory">,
  atomic: <T>(operation: () => T) => T) {
  const readVault = db.prepare(`
    SELECT v.id, v.owner, v.key, m.role AS membership, COALESCE(k.generation, 1) AS generation,
      COALESCE(k.rotation_required, 0) AS rotationRequired, COALESCE(k.epoch, 0) AS epoch FROM shared_vaults v
    LEFT JOIN shared_vault_members m ON m.vault = v.id AND m.subject = ?
    LEFT JOIN shared_vault_key_state k ON k.vault = v.id
    WHERE v.issuer = ? AND v.tenant = ? AND v.id = ?
  `);
  const scanVaults = db.prepare(`
    SELECT v.id, CASE WHEN v.owner = ? THEN 'owner' ELSE m.role END AS role FROM shared_vaults v
    LEFT JOIN shared_vault_members m ON v.id = m.vault AND m.subject = ?
    WHERE v.issuer = ? AND v.tenant = ? AND (v.owner = ? OR m.role IS NOT NULL) ORDER BY v.id
  `);

  function roleAllowed(actor: Actor, role: SharedVaultRole) {
    return guest(actor) === (role === "guest");
  }

  function authorized(actor: Actor, id: string, scope?: "manage" | "editor") {
    const row = readVault.get(actor.subject, actor.issuer, actor.tenant, id) as VaultRow | undefined;
    const granted = row?.owner === actor.subject ? "owner" : row?.membership;
    const role = granted && organization.effectiveRole(actor, id, granted);
    if (!row || !role || !roleAllowed(actor, role) ||
        (scope === "manage" && role !== "owner") || (scope === "editor" && role !== "owner" && role !== "editor")) {
      throw new Problem(403);
    }
    return { id, role, key: row.key, keyGeneration: row.generation,
      rotationRequired: Boolean(row.rotationRequired), rotationEpoch: row.epoch };
  }

  function audit(actor: Actor, event: SharedAudit, status: number) {
    db.prepare("INSERT INTO shared_vault_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .run(event.requestId, new Date(clock()).toISOString(), actor.issuer, actor.tenant, actor.subject,
        event.action, event.vault, event.item, event.target, event.role, status);
  }

  function visible(actor: Actor) {
    const { issuer, tenant, subject } = actor;
    const rows = scanVaults.all(subject, subject, issuer, tenant, subject) as Array<{ id: string; role: SharedVaultRole }>;
    return rows.flatMap(({ id, role }) => {
      const effective = organization.effectiveRole(actor, id, role);
      return effective && roleAllowed(actor, effective) ? [{ id, role: effective }] : [];
    });
  }

  function list(actor: Actor) {
    return atomic(() => visible(actor));
  }

  function directory(actor: Actor, family: () => string | null, household?: () => object) {
    return atomic(() => ({ family: family(), ...household?.(), ...organization.directory(actor, visible(actor)) }));
  }

  function create(actor: Actor, id: string, key: VaultKeyWrap, event: SharedAudit) {
    if (guest(actor)) throw new Problem(403);
    return atomic(() => {
      const { issuer, tenant, subject } = actor;
      const { changes } = db.prepare("INSERT OR IGNORE INTO shared_vaults VALUES (?, ?, ?, ?, ?)")
        .run(id, issuer, tenant, subject, JSON.stringify(key));
      if (!changes) throw new Problem(409);
      audit(actor, event, 201);
    });
  }

  function open(actor: Actor, id: string, event?: SharedAudit) {
    return atomic(() => {
      const { role, key, keyGeneration, rotationRequired, rotationEpoch } = authorized(actor, id);
      const wrap = JSON.parse(key) as VaultKeyWrap;
      if (event) audit(actor, event, 200);
      return { id, role, key: wrap, keyGeneration, rotationRequired, rotationEpoch };
    });
  }

  function members(actor: Actor, id: string, event?: SharedAudit) {
    return atomic(() => {
      authorized(actor, id, "manage");
      const rows = db.prepare("SELECT subject, role FROM shared_vault_members WHERE vault = ? ORDER BY subject").all(id);
      if (event) audit(actor, event, 200);
      return rows;
    });
  }

  function setMember(actor: Actor, id: string, subject: string, role: MemberRole | null, event: SharedAudit) {
    return atomic(() => {
      authorized(actor, id, "manage");
      if (subject === actor.subject) throw new Problem(403);
      const target = { ...actor, subject };
      if (role !== null && (!roleAllowed(target, role) || !organization.canGrant(target, id, role))) throw new Problem(403);
      if (role === "guest" && db.prepare(`
        SELECT 1 FROM shared_vault_members m JOIN shared_vaults v ON v.id = m.vault
        WHERE v.issuer = ? AND v.tenant = ? AND m.subject = ? AND v.id <> ? AND m.role = 'guest'
      `).get(actor.issuer, actor.tenant, subject, id)) throw new Problem(409);
      if (role === null) {
        const removed = db.prepare("DELETE FROM shared_vault_members WHERE vault = ? AND subject = ?").run(id, subject);
        audit(actor, { ...event, target: removed.changes ? subject : event.target }, 200);
      } else {
        db.prepare(`
          INSERT INTO shared_vault_members VALUES (?, ?, ?)
          ON CONFLICT (vault, subject) DO UPDATE SET role = excluded.role
        `).run(id, subject, role);
        audit(actor, event, 200);
      }
    });
  }

  function replaceKey(vault: string, key: VaultKeyWrap, generation: number) {
    db.prepare("UPDATE shared_vaults SET key = ? WHERE id = ?").run(JSON.stringify(key), vault);
    db.prepare("UPDATE shared_vault_key_state SET generation = ?, rotation_required = 0 WHERE vault = ?")
      .run(generation, vault);
  }

  const contents = encryptedVaultContents(db, "shared", authorized, replaceKey, audit, atomic);
  return { audit, list, directory, create, open, members, setMember, ...contents };
}

// The two destinations share the encrypted item and rotation protocol, never their authority or rows.
export function encryptedVaultContents(db: DatabaseSync, destination: "shared" | "household",
  authorized: (actor: Actor, id: string, scope?: "manage" | "editor") =>
    { key: string; keyGeneration: number; rotationRequired: boolean; rotationEpoch: number;
      audience?: { version: string } },
  replaceKey: (vault: string, key: VaultKeyWrap, generation: number) => void,
  audit: (actor: Actor, event: SharedAudit, status: number) => void, atomic: <T>(operation: () => T) => T) {
  const table = destination === "household" ? "household_items" : "shared_vault_items";
  const staged = stagedSharedRotation(db, destination, authorized, replaceKey, audit, atomic);
  const incidents = sharedIncidents(db, destination, authorized, audit, atomic);
  const breachCoverage = sharedBreachCoverage(db, destination, authorized, audit, atomic);

  function items(actor: Actor, id: string, event: SharedAudit) {
    return atomic(() => {
      authorized(actor, id);
      const rows = db.prepare(`SELECT id, version, envelope FROM ${table} WHERE vault = ? ORDER BY id`).all(id);
      audit(actor, event, 200);
      return rows.map(row => ({ id: row.id, version: row.version, envelope: JSON.parse(String(row.envelope)) as ItemEnvelope }));
    });
  }

  function write(actor: Actor, vault: string, item: string, expected: number, envelope: ItemEnvelope, event: SharedAudit,
    expectedKeyGeneration = 1, expectedAudience?: string) {
    return atomic(() => {
      const { keyGeneration, rotationRequired, audience } = authorized(actor, vault, "editor");
      if (rotationRequired || keyGeneration !== expectedKeyGeneration || audience?.version !== expectedAudience) {
        throw new Problem(409);
      }
      const version = expected + 1;
      const sealed = JSON.stringify(envelope);
      if (expected === 0) {
        const creator = destination === "household" ? [actor.subject] : [];
        const created = db.prepare(`
          INSERT OR IGNORE INTO ${table}
          SELECT ?, ?, 1, ?${creator.length ? ", ?" : ""} WHERE (SELECT COUNT(*) FROM ${table} WHERE vault = ?) < ?
        `).run(vault, item, sealed, ...creator, vault, maxSharedItems);
        if (!created.changes) throw new Problem(409);
      } else {
        const updated = db.prepare(`UPDATE ${table} SET version = ?, envelope = ? WHERE vault = ? AND id = ? AND version = ?`)
          .run(version, sealed, vault, item, expected);
        if (!updated.changes) throw new Problem(409);
      }
      audit(actor, event, 201);
      return version;
    });
  }

  function rotate(actor: Actor, vault: string, expectedKeyGeneration: number, expectedRotationEpoch: number,
    key: VaultKeyWrap,
    replacements: readonly SharedItem[], event: SharedAudit) {
    return atomic(() => {
      const current = authorized(actor, vault, "manage");
      const previous = JSON.parse(current.key) as VaultKeyWrap;
      if (!current.rotationRequired || current.keyGeneration !== expectedKeyGeneration ||
          current.rotationEpoch !== expectedRotationEpoch ||
          staged.hasIncidentHistory(vault) ||
          previous.salt === key.salt || previous.wrapped.data === key.wrapped.data) throw new Problem(409);
      const rows = db.prepare(`SELECT id, version, envelope FROM ${table} WHERE vault = ?`).all(vault);
      const updates = new Map(replacements.map(row => [row.id, row]));
      if (updates.size !== replacements.length || updates.size !== rows.length) throw new Problem(409);
      const replace = db.prepare(`UPDATE ${table} SET envelope = ? WHERE vault = ? AND id = ?`);
      for (const row of rows) {
        const next = updates.get(String(row.id));
        const old = JSON.parse(String(row.envelope)) as ItemEnvelope;
        if (!next || next.version !== row.version || next.envelope.summary.data === old.summary.data ||
            next.envelope.secret.data === old.secret.data) throw new Problem(409);
        replace.run(JSON.stringify(next.envelope), vault, next.id);
      }
      const keyGeneration = current.keyGeneration + 1;
      staged.discardStage(vault);
      replaceKey(vault, key, keyGeneration);
      audit(actor, event, 200);
      return keyGeneration;
    });
  }

  return { items, write, rotate, incidents, breachCoverage,
    rotationStatus: staged.rotationStatus, beginRotation: staged.beginRotation,
    stageRotation: staged.stageRotation, resetRotation: staged.resetRotation,
    finishRotation: staged.finishRotation };
}
