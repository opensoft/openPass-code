import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import { exact, record } from "../config/protected-file.ts";
import type { MemberRole, SharedVaultRole } from "./shared-vaults.ts";
import type { Actor } from "./store.ts";

// The primary role applies only to id. Extra memberships never grant administration.
export type OrganizationScope = { id: string; role: "administrator" | "member"; memberOf?: string[] };

function belongsTo(scope: OrganizationScope | undefined, id: string) {
  return scope?.id === id || scope?.memberOf?.includes(id) === true;
}
export type OrganizationPolicy = (actor: Actor) => OrganizationScope | undefined;
export type AccessLimit = "viewer" | "editor";
type VaultPolicy = { organization: string; group: string; limit: AccessLimit };

export function isOrganizationId(value: unknown): value is string {
  return typeof value === "string" && value.length <= 64 && /^[a-z0-9]/.test(value) && !/[^a-z0-9_-]/.test(value);
}

export function organizationScope(value: unknown): OrganizationScope | undefined {
  if (value === undefined) return undefined;
  const scope = record(value);
  const extra = Object.hasOwn(scope, "memberOf");
  exact(scope, extra ? ["id", "role", "memberOf"] : ["id", "role"]);
  if (!isOrganizationId(scope.id) || (scope.role !== "administrator" && scope.role !== "member")) {
    throw new TypeError("Invalid vault organization scope");
  }
  const primary: OrganizationScope = { id: scope.id, role: scope.role };
  if (!extra) return primary;
  const ids = scope.memberOf;
  if (!Array.isArray(ids) || ids.length > 16 || !ids.every(isOrganizationId) ||
      new Set([scope.id, ...ids]).size !== ids.length + 1) {
    throw new TypeError("Invalid additional organization memberships");
  }
  return { ...primary, memberOf: [...ids] };
}

export const organizationTables = [
  "vault_organization_groups", "vault_organization_members", "vault_organization_policies", "vault_organization_audit",
] as const;

export function initializeOrganizations(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS vault_organization_groups (
      issuer TEXT NOT NULL, tenant TEXT NOT NULL, organization TEXT NOT NULL, group_id TEXT NOT NULL,
      PRIMARY KEY (issuer, tenant, organization, group_id)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS vault_organization_members (
      issuer TEXT NOT NULL, tenant TEXT NOT NULL, organization TEXT NOT NULL, group_id TEXT NOT NULL, subject TEXT NOT NULL,
      PRIMARY KEY (issuer, tenant, organization, group_id, subject),
      FOREIGN KEY (issuer, tenant, organization, group_id)
        REFERENCES vault_organization_groups(issuer, tenant, organization, group_id) ON DELETE CASCADE
    ) STRICT;
    CREATE TABLE IF NOT EXISTS vault_organization_policies (
      vault TEXT PRIMARY KEY REFERENCES shared_vaults(id), issuer TEXT NOT NULL, tenant TEXT NOT NULL,
      organization TEXT NOT NULL, group_id TEXT NOT NULL, access_limit TEXT NOT NULL CHECK (access_limit IN ('viewer', 'editor')),
      FOREIGN KEY (issuer, tenant, organization, group_id)
        REFERENCES vault_organization_groups(issuer, tenant, organization, group_id)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS vault_organization_audit (
      request TEXT PRIMARY KEY, at INTEGER NOT NULL, issuer TEXT NOT NULL, tenant TEXT NOT NULL, organization TEXT NOT NULL,
      actor TEXT NOT NULL, action TEXT NOT NULL, group_id TEXT NOT NULL, target TEXT, vault TEXT, access_limit TEXT
    ) STRICT;
    CREATE TRIGGER IF NOT EXISTS organization_vault_member_removed AFTER DELETE ON vault_organization_members BEGIN
      INSERT INTO shared_vault_key_state (vault, generation, rotation_required)
      SELECT p.vault, 1, 1 FROM vault_organization_policies p
      JOIN shared_vault_members m ON m.vault = p.vault AND m.subject = OLD.subject AND m.role <> 'guest'
      WHERE p.issuer = OLD.issuer AND p.tenant = OLD.tenant AND p.organization = OLD.organization
        AND p.group_id = OLD.group_id
      ON CONFLICT (vault) DO UPDATE SET rotation_required = 1;
    END;
  `);
}

export function organizations(db: DatabaseSync, clock: () => number, scope: OrganizationPolicy,
  atomic: <T>(operation: () => T) => T) {
  function tenantKey(actor: Actor) {
    return [actor.issuer, actor.tenant] as const;
  }

  function adminKey(actor: Actor) {
    const organization = scope(actor);
    if (organization?.role !== "administrator") throw new Problem(403);
    return [...tenantKey(actor), organization.id] as const;
  }

  function vaultPolicy(actor: Actor, vault: string) {
    return db.prepare(`
      SELECT organization, group_id AS "group", access_limit AS "limit" FROM vault_organization_policies
      WHERE issuer = ? AND tenant = ? AND vault = ?
    `).get(...tenantKey(actor), vault) as VaultPolicy | undefined;
  }

  function effectiveRole(actor: Actor, vault: string, role: SharedVaultRole): SharedVaultRole | undefined {
    const required = vaultPolicy(actor, vault);
    if (!required) return role;
    if (role === "guest" || !belongsTo(scope(actor), required.organization)) return;
    if (role === "owner") return role;
    const membership = db.prepare("SELECT 1 FROM vault_organization_members WHERE issuer = ? AND tenant = ? AND organization = ? AND group_id = ? AND subject = ?")
      .get(...tenantKey(actor), required.organization, required.group, actor.subject);
    if (membership) return required.limit === "viewer" ? "viewer" : role;
  }

  function canGrant(actor: Actor, vault: string, role: SharedVaultRole) {
    const required = vaultPolicy(actor, vault);
    return !required || (role !== "guest" && belongsTo(scope(actor), required.organization));
  }

  function audit(actor: Actor, key: ReturnType<typeof adminKey>, request: string, action: string, group: string,
    details: { target?: string; vault?: string; limit?: AccessLimit } = {}) {
    db.prepare("INSERT INTO vault_organization_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .run(request, clock(), ...key, actor.subject, action, group, details.target ?? null, details.vault ?? null, details.limit ?? null);
  }

  function requireGroup(key: ReturnType<typeof adminKey>, group: string) {
    if (!db.prepare("SELECT 1 FROM vault_organization_groups WHERE issuer = ? AND tenant = ? AND organization = ? AND group_id = ?")
      .get(...key, group)) throw new Problem(403);
  }

  function view(actor: Actor) {
    return atomic(() => {
      const key = adminKey(actor);
      const groups = db.prepare(`
        SELECT group_id AS id FROM vault_organization_groups WHERE issuer = ? AND tenant = ? AND organization = ? ORDER BY group_id
      `).all(...key) as { id: string }[];
      const memberships = db.prepare(`
        SELECT group_id AS id, subject FROM vault_organization_members
        WHERE issuer = ? AND tenant = ? AND organization = ? ORDER BY subject
      `).all(...key) as { id: string; subject: string }[];
      const vaults = db.prepare(`
        SELECT v.id, p.group_id AS "group", p.access_limit AS "limit" FROM shared_vaults v
        LEFT JOIN vault_organization_policies p ON p.vault = v.id
        WHERE v.issuer = ? AND v.tenant = ? AND (p.organization = ? OR (p.vault IS NULL AND v.owner = ?))
        ORDER BY v.id
      `).all(...key, actor.subject);
      return { organization: key[2], vaults, groups: groups.map(({ id }) => ({
        id, members: memberships.filter(row => row.id === id && belongsTo(scope({ ...actor, subject: row.subject }), key[2]))
          .map(row => row.subject),
      })) };
    });
  }

  function addGroup(actor: Actor, group: string, request: string) {
    atomic(() => {
      const key = adminKey(actor);
      const inserted = db.prepare(`
        INSERT OR IGNORE INTO vault_organization_groups
        SELECT ?, ?, ?, ? WHERE (
          SELECT COUNT(*) FROM vault_organization_groups WHERE issuer = ? AND tenant = ? AND organization = ?
        ) < 64
      `).run(...key, group, ...key);
      if (!inserted.changes) throw new Problem(409);
      audit(actor, key, request, "create_group", group);
    });
  }

  function setMembership(actor: Actor, group: string, subject: string, active: boolean, request: string) {
    atomic(() => {
      const key = adminKey(actor);
      requireGroup(key, group);
      if (active) {
        if (!belongsTo(scope({ ...actor, subject }), key[2])) throw new Problem(403);
        db.prepare("INSERT OR IGNORE INTO vault_organization_members VALUES (?, ?, ?, ?, ?)").run(...key, group, subject);
      } else {
        const removed = db.prepare(`
          DELETE FROM vault_organization_members WHERE issuer = ? AND tenant = ? AND organization = ? AND group_id = ? AND subject = ?
        `).run(...key, group, subject);
        if (!removed.changes) throw new Problem(403);
      }
      audit(actor, key, request, active ? "add_member" : "remove_member", group, { target: subject });
    });
  }

  function setPolicy(actor: Actor, vault: string, group: string, limit: AccessLimit, request: string) {
    atomic(() => {
      const key = adminKey(actor);
      const selected = db.prepare("SELECT owner FROM shared_vaults WHERE issuer = ? AND tenant = ? AND id = ?")
        .get(...tenantKey(actor), vault);
      const current = vaultPolicy(actor, vault);
      if (!selected || (current ? current.organization !== key[2] : selected.owner !== actor.subject)) throw new Problem(403);
      requireGroup(key, group);
      const members = current?.group === group ? [] :
        db.prepare("SELECT subject, role FROM shared_vault_members WHERE vault = ?").all(vault) as
          { subject: string; role: MemberRole }[];
      const previouslyAuthorized = members.filter(({ subject, role }) => effectiveRole({ ...actor, subject }, vault, role));
      db.prepare(`
        INSERT INTO vault_organization_policies VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT (vault) DO UPDATE SET group_id = excluded.group_id, access_limit = excluded.access_limit
      `).run(vault, ...key, group, limit);
      if (previouslyAuthorized.some(({ subject, role }) => !effectiveRole({ ...actor, subject }, vault, role))) {
        db.prepare(`
          INSERT INTO shared_vault_key_state (vault, generation, rotation_required) VALUES (?, 1, 1)
          ON CONFLICT (vault) DO UPDATE SET rotation_required = 1
        `).run(vault);
      }
      audit(actor, key, request, "set_vault_policy", group, { vault, limit });
    });
  }

  function directory(actor: Actor, visible: { id: string; role: SharedVaultRole }[]) {
    const current = scope(actor);
    const memberships = current ? [current.id, ...(current.memberOf ?? [])] : [];
    const businesses = memberships.map(id => ({ id, vaults: [] as Array<{ id: string; role: SharedVaultRole; group: string }> }));
    const shared = [];
    for (const vault of visible) {
      const policy = vaultPolicy(actor, vault.id);
      if (policy) {
        const business = businesses.find(entry => entry.id === policy.organization);
        business?.vaults.push({ ...vault, group: policy.group });
      } else {
        shared.push(vault);
      }
    }
    return { businesses, shared };
  }

  return { view, addGroup, setMembership, setPolicy, effectiveRole, canGrant, directory };
}
