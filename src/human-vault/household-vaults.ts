import { createHash } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import type { families } from "./families.ts";
import { encryptedVaultContents } from "./shared-vaults.ts";
import type { SharedAudit } from "./shared-vaults.ts";
import type { Actor, VaultKeyWrap } from "./store.ts";
import { initializeStagedSharedRotation } from "./staged-shared-rotation.ts";

type Membership = ReturnType<typeof families>["householdMembership"];
type Role = "manager" | "editor" | "viewer";
type Destination = { family: string; group: string };
type Row = Destination & {
  id: string; key: string; role: Role; generation: number; held: number; epoch: number;
};

export const householdTables = ["household_vaults", "household_grants", "household_items"] as const;

export function hasHouseholds(db: DatabaseSync) {
  return Boolean(db.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'household_vaults'").get());
}

// Install on first explicit creation only. Older services cannot expose these rows as ordinary shared vaults.
function initialize(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE household_vaults (
      id TEXT PRIMARY KEY, issuer TEXT NOT NULL, tenant TEXT NOT NULL, family TEXT NOT NULL,
      group_id TEXT NOT NULL, creator TEXT NOT NULL, key TEXT NOT NULL,
      generation INTEGER NOT NULL DEFAULT 1 CHECK (generation > 0),
      held INTEGER NOT NULL DEFAULT 0 CHECK (held IN (0,1)),
      epoch INTEGER NOT NULL DEFAULT 0 CHECK (epoch >= 0)
    ) STRICT;
    CREATE TABLE household_grants (
      vault TEXT NOT NULL REFERENCES household_vaults(id), subject TEXT NOT NULL, membership TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('manager','editor','viewer')), PRIMARY KEY (vault, subject)
    ) STRICT;
    CREATE INDEX household_memberships ON household_grants(membership);
    CREATE TABLE household_items (
      vault TEXT NOT NULL REFERENCES household_vaults(id), id TEXT NOT NULL, version INTEGER NOT NULL,
      envelope TEXT NOT NULL, creator TEXT NOT NULL, PRIMARY KEY (vault, id)
    ) STRICT;
    CREATE TRIGGER household_id_reserved BEFORE INSERT ON shared_vaults
    WHEN EXISTS (SELECT 1 FROM household_vaults WHERE id = NEW.id) BEGIN
      SELECT RAISE(IGNORE);
    END;
    CREATE TRIGGER household_departure AFTER DELETE ON vault_family_members BEGIN
      DELETE FROM household_grants WHERE membership = OLD.id;
    END;
    CREATE TRIGGER household_removal AFTER DELETE ON household_grants BEGIN
      UPDATE household_vaults SET held = 1 WHERE id = OLD.vault;
    END;
  `);
  ensureRotationEpoch(db);
  initializeStagedSharedRotation(db);
}

function ensureRotationEpoch(db: DatabaseSync) {
  const columns = db.prepare("PRAGMA table_info(household_vaults)").all() as Array<{ name: string }>;
  if (!columns.some(column => column.name === "epoch")) {
    db.exec("ALTER TABLE household_vaults ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0 CHECK (epoch >= 0)");
  }
  db.exec(`
    CREATE TRIGGER IF NOT EXISTS household_rotation_repeat AFTER UPDATE OF held ON household_vaults
    WHEN NEW.held = 1 BEGIN
      UPDATE household_vaults SET epoch = epoch + 1 WHERE id = NEW.id;
    END;
  `);
}

export function revokeHouseholdAccess(db: DatabaseSync, actor: Actor) {
  if (hasHouseholds(db)) {
    db.prepare(`DELETE FROM household_grants WHERE subject = ? AND vault IN (
      SELECT id FROM household_vaults WHERE issuer = ? AND tenant = ?
    )`).run(actor.subject, actor.issuer, actor.tenant);
  }
}

export function householdVaults(db: DatabaseSync, membership: Membership,
  audit: (actor: Actor, event: SharedAudit, status: number) => void, atomic: <T>(operation: () => T) => T) {
  if (hasHouseholds(db)) {
    ensureRotationEpoch(db);
    initializeStagedSharedRotation(db);
  }
  function eligible(actor: Actor, destination: Destination) {
    const current = membership(actor);
    if (current?.family === destination.family && current.groups.includes(destination.group)) return current.membership;
  }

  // Configuration is fixed for a service lifetime. Retire stale grants before accepting traffic.
  function reconcile() {
    if (!hasHouseholds(db)) return;
    atomic(() => {
      const rows = db.prepare(`
        SELECT v.id, v.issuer, v.tenant, v.family, v.group_id AS "group", g.subject, g.membership
        FROM household_vaults v JOIN household_grants g ON g.vault = v.id
      `).all();
      const remove = db.prepare("DELETE FROM household_grants WHERE vault = ? AND subject = ?");
      for (const row of rows) {
        const actor = { issuer: String(row.issuer), tenant: String(row.tenant), subject: String(row.subject) };
        const target = { family: String(row.family), group: String(row.group) };
        if (eligible(actor, target) !== row.membership) remove.run(String(row.id), actor.subject);
      }
    });
  }

  function directory(actor: Actor) {
    const current = membership(actor);
    if (!current) return {};
    const rows = hasHouseholds(db) ? db.prepare(`
      SELECT v.id, v.family, v.group_id AS "group", g.role
      FROM household_vaults v JOIN household_grants g ON g.vault = v.id
      WHERE v.issuer = ? AND v.tenant = ? AND v.family = ? AND g.subject = ? AND g.membership = ?
      ORDER BY v.group_id, v.id
    `).all(actor.issuer, actor.tenant, current.family, actor.subject, current.membership) : [];
    const vaults = rows.filter(row => current.groups.includes(String(row.group)));
    return { household: { groups: current.groups, vaults } };
  }

  // Use the same transaction for the permission check, recipient snapshot
  // and item write. Editors need the group's audience, not a roster export.
  function audience(id: string) {
    const grants = db.prepare(`
      SELECT subject, membership, role FROM household_grants WHERE vault = ? ORDER BY subject
    `).all(id);
    const version = createHash("sha256").update(JSON.stringify([id, grants])).digest("base64url");
    return { count: grants.length, version };
  }

  function authorized(actor: Actor, id: string, scope?: "manage" | "editor") {
    const current = membership(actor);
    if (!current || !hasHouseholds(db)) throw new Problem(403);
    const row = db.prepare(`
      SELECT v.id, v.family, v.group_id AS "group", v.key, v.generation, v.held, v.epoch, g.role
      FROM household_vaults v JOIN household_grants g ON g.vault = v.id
      WHERE v.issuer = ? AND v.tenant = ? AND v.family = ? AND g.subject = ? AND g.membership = ? AND v.id = ?
    `).get(actor.issuer, actor.tenant, current.family, actor.subject, current.membership, id) as Row | undefined;
    if (!row || !current.groups.includes(row.group) || (scope === "manage" && row.role !== "manager") ||
        (scope === "editor" && row.role === "viewer")) throw new Problem(403);
    return { id, family: row.family, group: row.group, role: row.role, key: row.key,
      ...(row.role !== "viewer" && { audience: audience(id) }),
      keyGeneration: row.generation, rotationRequired: Boolean(row.held), rotationEpoch: row.epoch };
  }

  function create(actor: Actor, id: string, key: VaultKeyWrap, event: SharedAudit, destination: Destination) {
    atomic(() => {
      const entry = eligible(actor, destination);
      if (!entry) throw new Problem(403);
      if (!hasHouseholds(db)) initialize(db);
      const created = db.prepare(`
        INSERT OR IGNORE INTO household_vaults (id, issuer, tenant, family, group_id, creator, key)
        SELECT ?, ?, ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM shared_vaults WHERE id = ?)
      `).run(id, actor.issuer, actor.tenant, destination.family, destination.group, actor.subject, JSON.stringify(key), id);
      if (!created.changes) throw new Problem(409);
      db.prepare("INSERT INTO household_grants VALUES (?, ?, ?, 'manager')").run(id, actor.subject, entry);
      audit(actor, event, 201);
    });
  }

  function open(actor: Actor, id: string, event?: SharedAudit) {
    return atomic(() => {
      const row = authorized(actor, id);
      if (event) audit(actor, event, 200);
      return { ...row, key: JSON.parse(row.key) as VaultKeyWrap };
    });
  }

  function members(actor: Actor, id: string, event: SharedAudit) {
    return atomic(() => {
      authorized(actor, id, "manage");
      const rows = db.prepare("SELECT subject, role FROM household_grants WHERE vault = ? AND subject <> ? ORDER BY subject")
        .all(id, actor.subject);
      audit(actor, event, 200);
      return rows;
    });
  }

  function setMember(actor: Actor, id: string, subject: string, role: Role | null, event: SharedAudit) {
    atomic(() => {
      const vault = authorized(actor, id, "manage");
      if (subject === actor.subject) throw new Problem(403);
      if (role === null) {
        db.prepare("DELETE FROM household_grants WHERE vault = ? AND subject = ?").run(id, subject);
      } else {
        const entry = eligible({ ...actor, subject }, vault);
        if (!entry) throw new Problem(403);
        if (vault.rotationRequired) throw new Problem(409);
        const grant = db.prepare(`
          INSERT INTO household_grants VALUES (?, ?, ?, ?)
          ON CONFLICT (vault, subject) DO UPDATE SET role = excluded.role WHERE membership = excluded.membership
        `).run(id, subject, entry, role);
        if (!grant.changes) throw new Problem(409);
      }
      audit(actor, event, 200);
    });
  }

  function replaceKey(vault: string, key: VaultKeyWrap, generation: number) {
    db.prepare("UPDATE household_vaults SET key = ?, generation = ?, held = 0 WHERE id = ?")
      .run(JSON.stringify(key), generation, vault);
  }

  const contents = encryptedVaultContents(db, "household", authorized, replaceKey, audit, atomic);
  return { directory, reconcile, create, open, members, setMember, ...contents };
}
