import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import type { organizations } from "./organizations.ts";
import type { Actor, ItemEnvelope, VaultKeyWrap } from "./store.ts";

export type MemberRole = "editor" | "viewer" | "guest";
export type SharedVaultRole = MemberRole | "owner";
type GuestPolicy = (actor: Actor) => boolean;
type VaultRow = { id: string; owner: string; key: string; membership: MemberRole | null };
type Audit = {
  requestId: string; action: string; vault: string | null; item: string | null; target: string | null;
  role: MemberRole | null;
};

export function isMemberRole(value: unknown): value is MemberRole {
  return value === "editor" || value === "viewer" || value === "guest";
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
}

export function sharedVaults(db: DatabaseSync, clock: () => number, guest: GuestPolicy,
  organization: Pick<ReturnType<typeof organizations>, "effectiveRole" | "canGrant">,
  atomic: <T>(operation: () => T) => T) {
  const readVault = db.prepare(`
    SELECT v.id, v.owner, v.key, m.role AS membership FROM shared_vaults v
    LEFT JOIN shared_vault_members m ON m.vault = v.id AND m.subject = ?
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

  function authorized(actor: Actor, id: string, scope?: "owner" | "editor") {
    const row = readVault.get(actor.subject, actor.issuer, actor.tenant, id) as VaultRow | undefined;
    const granted = row?.owner === actor.subject ? "owner" : row?.membership;
    const role = granted && organization.effectiveRole(actor, id, granted);
    if (!row || !role || !roleAllowed(actor, role) ||
        (scope === "owner" && role !== "owner") || (scope === "editor" && role !== "owner" && role !== "editor")) {
      throw new Problem(403);
    }
    return { id, role, key: row.key };
  }

  function audit(actor: Actor, event: Audit, status: number) {
    db.prepare("INSERT INTO shared_vault_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .run(event.requestId, new Date(clock()).toISOString(), actor.issuer, actor.tenant, actor.subject,
        event.action, event.vault, event.item, event.target, event.role, status);
  }

  function list(actor: Actor) {
    return atomic(() => {
      const { issuer, tenant, subject } = actor;
      const rows = scanVaults.all(subject, subject, issuer, tenant, subject) as Array<{ id: string; role: SharedVaultRole }>;
      return rows.flatMap(({ id, role }) => {
        const effective = organization.effectiveRole(actor, id, role);
        return effective && roleAllowed(actor, effective) ? [{ id, role: effective }] : [];
      });
    });
  }

  function create(actor: Actor, id: string, key: VaultKeyWrap, event: Audit) {
    if (guest(actor)) throw new Problem(403);
    return atomic(() => {
      const { issuer, tenant, subject } = actor;
      const { changes } = db.prepare("INSERT OR IGNORE INTO shared_vaults VALUES (?, ?, ?, ?, ?)")
        .run(id, issuer, tenant, subject, JSON.stringify(key));
      if (!changes) throw new Problem(409);
      audit(actor, event, 201);
    });
  }

  function open(actor: Actor, id: string, event?: Audit) {
    return atomic(() => {
      const { role, key } = authorized(actor, id);
      const wrap = JSON.parse(key) as VaultKeyWrap;
      if (event) audit(actor, event, 200);
      return { id, role, key: wrap };
    });
  }

  function members(actor: Actor, id: string, event?: Audit) {
    return atomic(() => {
      authorized(actor, id, "owner");
      const rows = db.prepare("SELECT subject, role FROM shared_vault_members WHERE vault = ? ORDER BY subject").all(id);
      if (event) audit(actor, event, 200);
      return rows;
    });
  }

  function setMember(actor: Actor, id: string, subject: string, role: MemberRole | null, event: Audit) {
    return atomic(() => {
      authorized(actor, id, "owner");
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

  function items(actor: Actor, id: string, event: Audit) {
    return atomic(() => {
      authorized(actor, id);
      const rows = db.prepare("SELECT id, version, envelope FROM shared_vault_items WHERE vault = ? ORDER BY id").all(id);
      audit(actor, event, 200);
      return rows.map(row => ({ id: row.id, version: row.version, envelope: JSON.parse(String(row.envelope)) as ItemEnvelope }));
    });
  }

  function write(actor: Actor, vault: string, item: string, expected: number, envelope: ItemEnvelope, event: Audit) {
    return atomic(() => {
      authorized(actor, vault, "editor");
      const version = expected + 1;
      const sealed = JSON.stringify(envelope);
      if (expected === 0) {
        const created = db.prepare(`
          INSERT OR IGNORE INTO shared_vault_items
          SELECT ?, ?, 1, ? WHERE (SELECT COUNT(*) FROM shared_vault_items WHERE vault = ?) < 100
        `).run(vault, item, sealed, vault);
        if (!created.changes) throw new Problem(409);
      } else {
        const updated = db.prepare("UPDATE shared_vault_items SET version = ?, envelope = ? WHERE vault = ? AND id = ? AND version = ?")
          .run(version, sealed, vault, item, expected);
        if (!updated.changes) throw new Problem(409);
      }
      audit(actor, event, 201);
      return version;
    });
  }

  return { audit, list, create, open, members, setMember, items, write };
}
