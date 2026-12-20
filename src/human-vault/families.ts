import { randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import { exact, record } from "../config/protected-file.ts";
import type { Actor } from "./store.ts";

export interface FamilyScope {
  id: string;
  bootstrapOrganizer?: boolean;
}
export type FamilyPolicy = (actor: Actor) => FamilyScope | undefined;
type Role = "member" | "organizer";
type Change = "accept" | "remove" | "promote" | "demote";
type Entry = { id: string; subject: string; role: Role | null; expiresAt: number | null };
const invitationLifetime = 48 * 60 * 60 * 1000;

export function familyScope(value: unknown): FamilyScope | undefined {
  if (value === undefined) return undefined;
  const scope = record(value);
  exact(scope, Object.hasOwn(scope, "bootstrapOrganizer") ? ["id", "bootstrapOrganizer"] : ["id"]);
  const { id, bootstrapOrganizer } = scope;
  if (typeof id !== "string" || id.length > 64 || !/^[a-z0-9]/.test(id) || /[^a-z0-9_-]/.test(id) ||
      (bootstrapOrganizer !== undefined && typeof bootstrapOrganizer !== "boolean")) {
    throw new TypeError("Invalid vault family scope");
  }
  return { id, bootstrapOrganizer };
}

export const familyTables = ["vault_family_members", "vault_family_audit"] as const;

export function initializeFamilies(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS vault_family_members (
      issuer TEXT NOT NULL, tenant TEXT NOT NULL, family TEXT NOT NULL, subject TEXT NOT NULL, id TEXT NOT NULL UNIQUE,
      role TEXT CHECK (role IN ('member', 'organizer')), expires_at INTEGER,
      CHECK ((role IS NULL) != (expires_at IS NULL)), PRIMARY KEY (issuer, tenant, family, subject)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS vault_family_audit (
      request TEXT PRIMARY KEY, at INTEGER NOT NULL, issuer TEXT NOT NULL, tenant TEXT NOT NULL, family TEXT NOT NULL,
      actor TEXT NOT NULL, target TEXT NOT NULL, entry_id TEXT NOT NULL, action TEXT NOT NULL
    ) STRICT;
  `);
}

export function families(db: DatabaseSync, clock: () => number, policy: FamilyPolicy, atomic: <T>(operation: () => T) => T) {
  function requireScope(actor: Actor) {
    const scope = policy(actor);
    if (!scope) throw new Problem(403);
    return scope;
  }

  function key(actor: Actor, scope: FamilyScope) {
    return [actor.issuer, actor.tenant, scope.id] as const;
  }

  function entry(actor: Actor, scope: FamilyScope) {
    return db.prepare(`
      SELECT id, subject, role, expires_at AS expiresAt FROM vault_family_members
      WHERE issuer = ? AND tenant = ? AND family = ? AND subject = ?
    `).get(...key(actor, scope), actor.subject) as Entry | undefined;
  }

  function requireOrganizer(actor: Actor, scope: FamilyScope) {
    if (!scope.bootstrapOrganizer && entry(actor, scope)?.role !== "organizer") throw new Problem(403);
  }

  function manageable(actor: Actor, scope: FamilyScope, subject: string) {
    const target = policy({ ...actor, subject });
    return target?.id === scope.id && !target.bootstrapOrganizer;
  }

  function audit(actor: Actor, scope: FamilyScope, request: string, subject: string, id: string, action: string) {
    db.prepare("INSERT INTO vault_family_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .run(request, clock(), ...key(actor, scope), actor.subject, subject, id, action);
  }

  function view(actor: Actor) {
    const scope = requireScope(actor);
    const self = entry(actor, scope);
    const role = scope.bootstrapOrganizer ? "organizer" : self?.role ?? null;
    const now = clock();
    const invitation = self?.expiresAt != null && self.expiresAt > now && !scope.bootstrapOrganizer
      ? { id: self.id, expiresAt: self.expiresAt } : null;
    const members = role === "organizer" ? (db.prepare(`
      SELECT id, subject, role, expires_at AS expiresAt FROM vault_family_members
      WHERE issuer = ? AND tenant = ? AND family = ? AND (role IS NOT NULL OR expires_at > ?) ORDER BY subject
    `).all(...key(actor, scope), now) as Entry[]).filter(row => manageable(actor, scope, row.subject)) : [];
    return { family: scope.id, role, invitation, members };
  }

  function invite(actor: Actor, subject: string, request: string) {
    return atomic(() => {
      const scope = requireScope(actor);
      requireOrganizer(actor, scope);
      if (subject === actor.subject || !manageable(actor, scope, subject)) throw new Problem(403);
      const now = clock();
      const id = randomUUID();
      const expiresAt = now + invitationLifetime;
      const inserted = db.prepare(`
        INSERT INTO vault_family_members VALUES (?, ?, ?, ?, ?, NULL, ?)
        ON CONFLICT (issuer, tenant, family, subject) DO UPDATE SET id = excluded.id, expires_at = excluded.expires_at
        WHERE vault_family_members.role IS NULL AND vault_family_members.expires_at <= ?
      `).run(...key(actor, scope), subject, id, expiresAt, now);
      if (inserted.changes !== 1) throw new Problem(409);
      audit(actor, scope, request, subject, id, "invite");
      return { id, expiresAt };
    });
  }

  function change(actor: Actor, id: string, action: Change, request: string) {
    atomic(() => {
      const scope = requireScope(actor);
      const organizerAction = action !== "accept";
      if (organizerAction) requireOrganizer(actor, scope);
      const target = db.prepare(`
        SELECT id, subject, role, expires_at AS expiresAt FROM vault_family_members
        WHERE issuer = ? AND tenant = ? AND family = ? AND id = ?
      `).get(...key(actor, scope), id) as Entry | undefined;
      if (!target || !manageable(actor, scope, target.subject)) throw new Problem(403);
      if (organizerAction ? target.subject === actor.subject : target.subject !== actor.subject) {
        throw new Problem(403);
      }
      switch (action) {
        case "accept":
          if (target.expiresAt === null || target.expiresAt <= clock()) throw new Problem(409);
          db.prepare("UPDATE vault_family_members SET role = 'member', expires_at = NULL WHERE id = ?").run(id);
          break;
        case "remove":
          db.prepare("DELETE FROM vault_family_members WHERE id = ?").run(id);
          break;
        case "promote":
        case "demote":
          if (target.role !== (action === "promote" ? "member" : "organizer")) throw new Problem(409);
          db.prepare("UPDATE vault_family_members SET role = ? WHERE id = ?")
            .run(action === "promote" ? "organizer" : "member", id);
          break;
      }
      audit(actor, scope, request, target.subject, id, action);
    });
  }

  function activeFamily(actor: Actor) {
    const scope = policy(actor);
    if (!scope || (!scope.bootstrapOrganizer && !entry(actor, scope)?.role)) return null;
    return scope.id;
  }

  return { view, invite, change, activeFamily };
}
