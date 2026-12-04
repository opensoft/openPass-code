import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import { exact, record, string } from "../config/protected-file.ts";
import { isMachineToken, machineTokenDigest, matchesBearer, readMachineToken } from "./machine-credentials.ts";
import { isOrganizationId } from "./organizations.ts";
import type { VaultAccount } from "./recovery-scope.ts";
import type { ReportScope } from "./reporting.ts";

export type PartnerOperation = "events" | "users";
export type PartnerIntegration = { id: string; tenant: string; organization: string; operations: readonly PartnerOperation[]; token: string };
type Partner = { id: string; scope: ReportScope; operations: readonly PartnerOperation[]; version: string; digest: Buffer };
type Decision = "approve" | "revoke";
type Approval = { revision: string; active: number; user_key: Uint8Array | null };
export const partnerTables = ["vault_partner_approvals", "vault_partner_audit"] as const;

export function isPartnerOperation(value: unknown): value is PartnerOperation {
  return value === "events" || value === "users";
}

function operations(value: unknown): PartnerOperation[] {
  if (!Array.isArray(value) || !value.length || value.length > 2 || !value.every(isPartnerOperation) ||
      new Set(value).size !== value.length) throw new TypeError("Invalid partner operations");
  return [...value].sort((left, right) => left.localeCompare(right, "en-US"));
}

export function configuredPartnerIntegrations(raw: unknown): PartnerIntegration[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > 16) throw new TypeError("Invalid partner integrations");
  return raw.map(value => {
    const config = record(value);
    exact(config, ["id", "tenant", "organization", "operations", "tokenFile"]);
    return { id: string(config.id), tenant: string(config.tenant), organization: string(config.organization),
      operations: operations(config.operations), token: readMachineToken(config.tokenFile) };
  });
}

function scopeKey(scope: ReportScope) {
  return [scope.issuer, scope.tenant, scope.organization] as const;
}

export function partnerPolicy(entries: readonly PartnerIntegration[], accounts: readonly VaultAccount[], issuer: string,
  reservedTokens: readonly string[]) {
  if (entries.length > 16) throw new TypeError("Too many partner integrations");
  const partners = new Map<string, Partner>();
  const tokens = new Set(reservedTokens);
  const administered = new Set(accounts.filter(account => account.organization?.role === "administrator" && !account.sharedGuest)
    .map(account => JSON.stringify([account.tenant, account.organization!.id])));
  for (const entry of entries) {
    const { id, tenant, organization, token } = entry;
    if (!isOrganizationId(id) || !isOrganizationId(organization) || !administered.has(JSON.stringify([tenant, organization])) ||
        !isMachineToken(token) || tokens.has(token) || partners.has(id)) throw new TypeError("Invalid partner integration");
    const allowed = operations(entry.operations);
    const scope = { issuer, tenant, organization };
    const digest = machineTokenDigest(token);
    const version = createHash("sha256").update(JSON.stringify([id, ...scopeKey(scope), allowed, digest.toString("hex")])).digest("hex");
    tokens.add(token);
    partners.set(id, { id, scope, operations: allowed, version, digest });
  }

  function list(scope: ReportScope) {
    return [...partners.values()].filter(partner => partner.scope.issuer === scope.issuer &&
      partner.scope.tenant === scope.tenant && partner.scope.organization === scope.organization);
  }

  function authenticate(id: string, headers: string[] | undefined) {
    const partner = partners.get(id);
    if (!partner || !matchesBearer(headers, partner.digest)) throw new Problem(401);
    return partner;
  }

  return { list, authenticate, versions: [...partners.values()].map(partner => partner.version) };
}

export function initializePartnerAccess(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS vault_partner_approvals (
      partner TEXT PRIMARY KEY, version TEXT NOT NULL, revision TEXT NOT NULL, active INTEGER NOT NULL CHECK (active IN (0,1)),
      user_key BLOB CHECK ((active = 1 AND user_key IS NOT NULL AND length(user_key) = 32) OR (active = 0 AND user_key IS NULL))
    ) STRICT;
    CREATE TABLE IF NOT EXISTS vault_partner_audit (
      request TEXT PRIMARY KEY, at INTEGER NOT NULL, issuer TEXT NOT NULL, tenant TEXT NOT NULL, organization TEXT NOT NULL,
      partner TEXT NOT NULL, actor TEXT, action TEXT NOT NULL
    ) STRICT;
  `);
}

export function partnerAccess(db: DatabaseSync, clock: () => number, atomic: <T>(operation: () => T) => T) {
  const lookup = db.prepare("SELECT revision, active, user_key FROM vault_partner_approvals WHERE partner = ? AND version = ?");
  const save = db.prepare(`
    INSERT INTO vault_partner_approvals (partner, version, revision, active, user_key) VALUES (?, ?, ?, ?, ?)
    ON CONFLICT (partner) DO UPDATE SET version = excluded.version, revision = excluded.revision,
      active = excluded.active, user_key = excluded.user_key
  `);
  const audit = db.prepare("INSERT INTO vault_partner_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?)");

  const obsolete = db.prepare(`
    SELECT approval.partner, audit.issuer, audit.tenant, audit.organization
    FROM vault_partner_approvals approval JOIN vault_partner_audit audit ON audit.request = approval.revision
    WHERE approval.active = 1 AND approval.version NOT IN (SELECT value FROM json_each(?))
  `);
  const retire = db.prepare("UPDATE vault_partner_approvals SET revision = ?, active = 0, user_key = NULL WHERE partner = ?");

  const current = (partner: Partner) => lookup.get(partner.id, partner.version) as Approval | undefined;

  function retireUnconfigured(versions: readonly string[]) {
    atomic(() => {
      const rows = obsolete.all(JSON.stringify(versions)) as {
        partner: string; issuer: string; tenant: string; organization: string;
      }[];
      for (const { partner, issuer, tenant, organization } of rows) {
        const request = randomUUID();
        retire.run(request, partner);
        audit.run(request, clock(), issuer, tenant, organization, partner, null, "retire_policy");
      }
    });
  }

  function view(partner: Partner) {
    const approval = current(partner);
    const decidedStatus = approval?.active ? "approved" : "revoked";
    return { id: partner.id, operations: partner.operations, version: partner.version, revision: approval?.revision ?? null,
      status: approval ? decidedStatus : "pending" };
  }

  function decide(partner: Partner, actor: string, version: unknown, revision: unknown, decision: Decision, request: string) {
    return atomic(() => {
      const approval = current(partner);
      const active = decision === "approve";
      if (version !== partner.version || revision !== (approval?.revision ?? null) || Boolean(approval?.active) === active) {
        throw new Problem(409);
      }
      save.run(partner.id, partner.version, request, Number(active), active ? randomBytes(32) : null);
      audit.run(request, clock(), ...scopeKey(partner.scope), partner.id, actor, decision);
      return view(partner);
    });
  }

  function read<T>(partner: Partner, operation: PartnerOperation, request: string, project: (identify: (subject: string) => string) => T) {
    return atomic(() => {
      const key = current(partner)?.user_key;
      if (!partner.operations.includes(operation) || !key) throw new Problem(403);
      const result = project(subject => createHmac("sha256", key).update(subject).digest("hex"));
      audit.run(request, clock(), ...scopeKey(partner.scope), partner.id, null, "read_" + operation);
      return result;
    });
  }

  return { view, decide, read, retireUnconfigured };
}
