import type { DatabaseSync } from "node:sqlite";
import { exact, record } from "../config/protected-file.ts";
import { Problem } from "../api/problems.ts";
import type { Actor } from "./store.ts";

export interface ManagedTravelMembership {
  organization: string;
  role: "member" | "administrator";
}

export type TravelMembership = (actor: Actor) => ManagedTravelMembership | undefined;

export function managedTravelMembership(value: unknown): ManagedTravelMembership | undefined {
  if (value === undefined) return undefined;
  const mapping = record(value);
  exact(mapping, ["organization", "role"]);
  const { organization, role } = mapping;
  if (typeof organization !== "string" || organization.length > 64 ||
      !/^[a-z0-9]/.test(organization) || /[^a-z0-9_-]/.test(organization) ||
      (role !== "member" && role !== "administrator")) throw new TypeError("Invalid managed travel membership");
  return { organization, role };
}

export function initializeTravel(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS vault_travel (
      issuer TEXT NOT NULL, tenant TEXT NOT NULL, subject TEXT NOT NULL,
      personal INTEGER NOT NULL, managed_organization TEXT, generation INTEGER NOT NULL,
      PRIMARY KEY (issuer, tenant, subject)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS vault_travel_audit (
      operation TEXT PRIMARY KEY, at INTEGER NOT NULL, issuer TEXT NOT NULL, tenant TEXT NOT NULL,
      actor TEXT NOT NULL, target TEXT NOT NULL, organization TEXT, enabled INTEGER NOT NULL
    ) STRICT;
  `);
}

interface TravelRow {
  personal: number;
  managed_organization: string | null;
  generation: number;
}

export function travelPolicies(db: DatabaseSync, clock: () => number, membership: TravelMembership) {
  function read({ issuer, tenant, subject }: Actor) {
    return (db.prepare("SELECT personal, managed_organization, generation FROM vault_travel WHERE issuer = ? AND tenant = ? AND subject = ?")
      .get(issuer, tenant, subject) as TravelRow | undefined) ?? { personal: 0, managed_organization: null, generation: 0 };
  }

  function managedApplies(row: TravelRow, group: ManagedTravelMembership | undefined) {
    return row.managed_organization !== null && row.managed_organization === group?.organization;
  }

  function restricted(actor: Actor) {
    const row = read(actor);
    return Boolean(row.personal) || managedApplies(row, membership(actor));
  }

  function status(actor: Actor) {
    const row = read(actor);
    const group = membership(actor);
    const managed = managedApplies(row, group);
    const vault = db.prepare("SELECT id FROM vaults WHERE issuer = ? AND tenant = ? AND subject = ?")
      .get(actor.issuer, actor.tenant, actor.subject);
    return { vaultId: typeof vault?.id === "string" ? vault.id : null, personal: Boolean(row.personal), managed,
      restricted: Boolean(row.personal) || managed, generation: row.generation, canManage: group?.role === "administrator" };
  }

  function inOrganization(actor: Actor, organization: string) {
    return membership(actor)?.organization === organization;
  }

  function administrator(actor: Actor) {
    const group = membership(actor);
    if (group?.role !== "administrator") throw new Problem(403);
    return group.organization;
  }

  function managedStatus(actor: Actor, subjects: readonly string[]) {
    const organization = administrator(actor);
    return subjects.filter(subject => inOrganization({ ...actor, subject }, organization)).map(subject => ({
      subject, enabled: read({ ...actor, subject }).managed_organization === organization,
    }));
  }

  function persist(actor: Actor, target: Actor, row: TravelRow, organization: string | null, enabled: boolean, operation: string) {
    const generation = row.generation + Number(enabled);
    db.prepare(`
      INSERT INTO vault_travel VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(issuer, tenant, subject) DO UPDATE SET personal = excluded.personal,
        managed_organization = excluded.managed_organization, generation = excluded.generation
    `).run(target.issuer, target.tenant, target.subject, row.personal, row.managed_organization, generation);
    if (enabled) {
      db.prepare(`
        DELETE FROM offline_devices WHERE vault = (SELECT id FROM vaults WHERE issuer = ? AND tenant = ? AND subject = ?)
      `).run(target.issuer, target.tenant, target.subject);
    }
    db.prepare("INSERT INTO vault_travel_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
      .run(operation, clock(), actor.issuer, actor.tenant, actor.subject, target.subject, organization, Number(enabled));
  }

  function setPersonal(actor: Actor, enabled: boolean, operation: string) {
    const row = read(actor);
    if (row.personal !== Number(enabled)) persist(actor, actor, { ...row, personal: Number(enabled) }, null, enabled, operation);
    return status(actor);
  }

  function setManaged(actor: Actor, subject: string, enabled: boolean, operation: string) {
    const organization = administrator(actor);
    const target = { ...actor, subject };
    if (!inOrganization(target, organization)) throw new Problem(403);
    const row = read(target);
    if ((row.managed_organization === organization) !== enabled) {
      persist(actor, target, { ...row, managed_organization: enabled ? organization : null }, organization, enabled, operation);
    }
    return { subject, enabled, policy: status(actor) };
  }

  return { restricted, status, managedStatus, setPersonal, setManaged };
}
