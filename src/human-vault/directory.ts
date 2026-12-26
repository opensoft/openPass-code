import { revokeHouseholdAccess } from "./household-vaults.ts";
import { randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { retireWorkFamilyBenefit } from "./family-benefits.ts";
import { isMachineToken, machineTokenDigest, matchesBearer } from "./machine-credentials.ts";
import { Problem } from "../api/problems.ts";
import { exact, record } from "../config/protected-file.ts";
import { isOrganizationId } from "./organizations.ts";
import type { VaultAccount } from "./recovery-scope.ts";
import type { Actor } from "./store.ts";

export type DirectoryBinding = { connector: string; externalId: string };
export type DirectoryConnector = { id: string; tenant: string; organization: string; groups: string[]; token: string };
type Scope = Omit<DirectoryConnector, "token">;
type State = { externalId: string; revision: number; active: boolean; groups: string[] };
type Row = { subject: string; organization: string; revision: number; active: number; epoch: string | null; groups: string };
type Target = { account: Actor; binding: DirectoryBinding; scope: Scope };
type Key = [string, string, string, string];

export const directoryTables = ["vault_directory_users", "vault_directory_audit"] as const;

function isExternalId(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 256 && value === value.trim() && !/\p{Cc}/u.test(value);
}

export function directoryBinding(raw: unknown): DirectoryBinding | undefined {
  if (raw === undefined) return;
  const binding = record(raw);
  exact(binding, ["connector", "externalId"]);
  const { connector, externalId } = binding;
  if (!isOrganizationId(connector) || !isExternalId(externalId)) throw new TypeError("Invalid directory account binding");
  return { connector, externalId };
}

function groupList(value: unknown): value is string[] {
  return Array.isArray(value) && value.length <= 64 && value.every(isOrganizationId) && new Set(value).size === value.length;
}

export function directoryState(body: Record<string, unknown>): State {
  const { externalId, revision, active, groups } = body;
  if (!isExternalId(externalId) || typeof revision !== "number" || !Number.isSafeInteger(revision) || revision < 1 ||
      typeof active !== "boolean" || !groupList(groups) || (!active && groups.length > 0)) throw new Problem(400);
  return { externalId, revision, active, groups: [...groups].sort((left, right) => left.localeCompare(right, "en-US")) };
}

export function directoryPolicy(connectors: readonly DirectoryConnector[], accounts: VaultAccount[], issuer: string) {
  if (connectors.length > 16) throw new TypeError("Too many directory connectors");
  const routes = new Map<string, { scope: Scope; digest: Buffer; targets: Map<string, Target> }>();
  const usedTokens = new Set<string>();
  for (const { id, tenant, organization, groups, token } of connectors) {
    if (!isOrganizationId(id) || !isExternalId(tenant) || !isOrganizationId(organization) || !groupList(groups) ||
        !isMachineToken(token) || routes.has(id)) throw new TypeError("Invalid directory connector");
    const digest = machineTokenDigest(token);
    const hex = digest.toString("hex");
    if (usedTokens.has(hex)) throw new TypeError("Directory connector tokens must be distinct");
    usedTokens.add(hex);
    routes.set(id, { scope: { id, tenant, organization, groups: [...groups] }, digest, targets: new Map() });
  }

  const actors = new Map<string, Target>();
  for (const account of accounts) {
    const binding = directoryBinding(account.directory);
    if (!binding) continue;
    const route = routes.get(binding.connector);
    if (route?.scope.tenant !== account.tenant || route.scope.organization !== account.organization?.id ||
        account.organization.role !== "member" || account.sharedGuest || account.recoveryScope?.role === "approver" ||
        account.family?.bootstrapOrganizer || account.managedTravel?.role === "administrator" ||
        route.targets.has(binding.externalId)) throw new TypeError("Invalid directory managed account");
    const target = { account: { issuer, tenant: account.tenant, subject: account.subject }, binding, scope: route.scope };
    actors.set(account.subject, target);
    route.targets.set(binding.externalId, target);
  }

  function targetFor(actor: Actor) {
    const target = actors.get(actor.subject);
    return target?.account.issuer === actor.issuer && target.account.tenant === actor.tenant ? target : undefined;
  }

  function authenticate(id: string, headers: string[] | undefined) {
    const route = routes.get(id);
    if (!route || !matchesBearer(headers, route.digest)) throw new Problem(401);
    return (externalId: string) => {
      const target = route.targets.get(externalId);
      if (!target) throw new Problem(403);
      return target;
    };
  }

  return { targetFor, authenticate };
}

export function initializeDirectory(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS vault_directory_users (
      issuer TEXT NOT NULL, tenant TEXT NOT NULL, connector TEXT NOT NULL, external_id TEXT NOT NULL,
      organization TEXT NOT NULL, subject TEXT NOT NULL, revision INTEGER NOT NULL,
      active INTEGER NOT NULL CHECK (active IN (0, 1)), epoch TEXT, groups TEXT NOT NULL,
      PRIMARY KEY (issuer, tenant, connector, external_id)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS vault_directory_audit (
      request TEXT PRIMARY KEY, at INTEGER NOT NULL, issuer TEXT NOT NULL, tenant TEXT NOT NULL, connector TEXT NOT NULL,
      external_id TEXT NOT NULL, organization TEXT NOT NULL, subject TEXT NOT NULL, revision INTEGER NOT NULL,
      active INTEGER NOT NULL, groups TEXT NOT NULL
    ) STRICT;
  `);
}

function targetKey({ account, scope, binding }: Target): Key {
  return [account.issuer, account.tenant, scope.id, binding.externalId];
}

function matchesAccount(row: Row, target: Target) {
  return row.subject === target.account.subject && row.organization === target.scope.organization;
}


export function directoryUsers(db: DatabaseSync, clock: () => number, atomic: <T>(operation: () => T) => T) {
  const query = db.prepare(`
    SELECT organization, subject, revision, active, epoch, groups FROM vault_directory_users
    WHERE issuer = ? AND tenant = ? AND connector = ? AND external_id = ?
  `);

  // A provider redirect starts before the account is known. Share one immutable
  // snapshot across pending sign-ins until a directory activation changes.
  const active = db.prepare("SELECT epoch FROM vault_directory_users WHERE active = 1 AND epoch IS NOT NULL");
  const version = db.prepare("PRAGMA data_version");
  let cached: { version: number; epochs: ReadonlySet<string> } | undefined;
  function activeEpochs() {
    // SQLite reports commits by other connections. Local writes invalidate below.
    const current = version.get()!.data_version as number;
    if (cached?.version !== current) {
      cached = { version: current, epochs: new Set(active.all().map(row => row.epoch as string)) };
    }
    return cached.epochs;
  }

  function epoch(target: Target) {
    const row = query.get(...targetKey(target)) as Row | undefined;
    return row && matchesAccount(row, target) ? row.epoch : null;
  }

  function setGroups({ account: { issuer, tenant, subject }, scope }: Target, oldGroups: string[], groups: string[]) {
    for (const group of groups) {
      if (!scope.groups.includes(group) || !db.prepare(`
        SELECT 1 FROM vault_organization_groups WHERE issuer = ? AND tenant = ? AND organization = ? AND group_id = ?
      `).get(issuer, tenant, scope.organization, group)) throw new Problem(403);
    }
    const managed = JSON.stringify([...new Set([...oldGroups, ...scope.groups])]);
    db.prepare(`
      DELETE FROM vault_organization_members WHERE issuer = ? AND tenant = ? AND organization = ? AND subject = ?
      AND group_id IN (SELECT value FROM json_each(?))
      AND group_id NOT IN (SELECT value FROM json_each(?))
    `).run(issuer, tenant, scope.organization, subject, managed, JSON.stringify(groups));
    const insert = db.prepare("INSERT OR IGNORE INTO vault_organization_members VALUES (?, ?, ?, ?, ?)");
    for (const group of groups) insert.run(issuer, tenant, scope.organization, group, subject);
  }

  function suspend({ account }: Target, now: number, request: string) {
    const { issuer, tenant, subject } = account;
    retireWorkFamilyBenefit(db, account, now, request);
    revokeHouseholdAccess(db, account);
    db.prepare(`
      DELETE FROM offline_devices WHERE vault IN (SELECT id FROM vaults WHERE issuer = ? AND tenant = ? AND subject = ?)
    `).run(issuer, tenant, subject);
    db.prepare("DELETE FROM vault_organization_members WHERE issuer = ? AND tenant = ? AND subject = ?")
      .run(issuer, tenant, subject);
    db.prepare(`
      DELETE FROM shared_vault_members WHERE subject = ? AND vault IN (
        SELECT id FROM shared_vaults WHERE issuer = ? AND tenant = ?
      )
    `).run(subject, issuer, tenant);
    db.prepare(`
      INSERT INTO shared_vault_key_state (vault, generation, rotation_required)
      SELECT id, 1, 1 FROM shared_vaults WHERE issuer = ? AND tenant = ? AND owner = ?
      ON CONFLICT (vault) DO UPDATE SET rotation_required = 1
    `).run(issuer, tenant, subject);
    db.prepare("DELETE FROM vault_family_members WHERE issuer = ? AND tenant = ? AND subject = ?")
      .run(issuer, tenant, subject);
    db.prepare(`
      DELETE FROM vault_recovery_requests WHERE vault IN (
        SELECT id FROM vaults WHERE issuer = ? AND tenant = ? AND subject = ?
      )
    `).run(issuer, tenant, subject);
    db.prepare(`
      UPDATE item_links SET revoked_at = CASE WHEN expires_at > ? THEN ? ELSE revoked_at END, sealed = NULL
      WHERE sealed IS NOT NULL AND revoked_at IS NULL AND vault IN (
        SELECT id FROM vaults WHERE issuer = ? AND tenant = ? AND (subject = ? OR item_links.recipient = ?)
      )
    `).run(now, now, issuer, tenant, subject, subject);
  }

  function reconcile(target: Target, state: State, request: string) {
    return atomic(() => {
      const identity = targetKey(target);
      const current = query.get(...identity) as Row | undefined;
      const groups = JSON.stringify(state.groups);
      if (current) {
        if (!matchesAccount(current, target) || state.revision < current.revision) throw new Problem(409);
        if (state.revision === current.revision) {
          if (Boolean(current.active) !== state.active || current.groups !== groups || (state.active && !current.epoch)) {
            throw new Problem(409);
          }
          return state;
        }
      }
      const now = clock();
      if (state.active) setGroups(target, current ? JSON.parse(current.groups) as string[] : [], state.groups);
      else suspend(target, now, request);
      const generation = state.active ? current?.epoch ?? randomUUID() : null;
      if (generation !== current?.epoch) cached = undefined;
      const { organization } = target.scope;
      const { subject } = target.account;
      db.prepare(`
        INSERT INTO vault_directory_users VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (issuer, tenant, connector, external_id) DO UPDATE
          SET revision = excluded.revision, active = excluded.active, epoch = excluded.epoch, groups = excluded.groups
      `).run(...identity, organization, subject, state.revision, Number(state.active), generation, groups);
      db.prepare("INSERT INTO vault_directory_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .run(request, now, ...identity, organization, subject, state.revision, Number(state.active), groups);
      return state;
    });
  }

  return { epoch, activeEpochs, reconcile };
}
