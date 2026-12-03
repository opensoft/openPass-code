import { randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import type { RecoveryPolicy, RecoveryScope } from "./recovery-scope.ts";
import type { Actor, VaultKey } from "./store.ts";

export const recoveryRequestLifetimeMs = 24 * 60 * 60 * 1000;
type RecoveryVault = { id: string; key: VaultKey };

interface RecoveryRequest {
  id: string;
  vault: string;
  generation: number;
  scope_kind: RecoveryScope["kind"];
  scope_id: string;
  expires_at: number;
  approved_by: string | null;
  issuer: string;
  tenant: string;
  subject: string;
}

export function initializeRecoveryRequests(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS vault_recovery_requests (
      vault TEXT PRIMARY KEY REFERENCES vaults(id), id TEXT NOT NULL UNIQUE,
      generation INTEGER NOT NULL, scope_kind TEXT NOT NULL, scope_id TEXT NOT NULL,
      expires_at INTEGER NOT NULL, approved_by TEXT
    ) STRICT;
    CREATE TABLE IF NOT EXISTS vault_recovery_audit (
      operation TEXT PRIMARY KEY, recovery_request TEXT NOT NULL, at INTEGER NOT NULL,
      issuer TEXT NOT NULL, tenant TEXT NOT NULL, scope_kind TEXT NOT NULL, scope_id TEXT NOT NULL,
      owner TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL
    ) STRICT;
  `);
}

export function recoveryRequests(db: DatabaseSync, clock: () => number, policy: RecoveryPolicy) {
  const joined = `
    SELECT r.*, v.issuer, v.tenant, v.subject FROM vault_recovery_requests r
    JOIN vaults v ON v.id = r.vault
    WHERE r.expires_at > ? AND r.generation = json_extract(v.key, '$.rotation.generation')
      AND json_type(v.key, '$.recovery') = 'object'
  `;
  const byId = db.prepare(joined + " AND r.id = ?");
  const byVault = db.prepare(joined + " AND r.vault = ?");
  const pending = db.prepare(joined + `
    AND v.issuer = ? AND v.tenant = ? AND r.scope_kind = ? AND r.scope_id = ?
    AND r.approved_by IS NULL AND v.subject <> ? ORDER BY r.expires_at, r.id
  `);

  function groupMatches(scope: RecoveryScope | undefined, request: RecoveryRequest) {
    return scope?.kind === request.scope_kind && scope.id === request.scope_id;
  }

  function mayApprove(actor: Actor, request: RecoveryRequest) {
    const approver = policy(actor);
    return actor.issuer === request.issuer && actor.tenant === request.tenant &&
      actor.subject !== request.subject && approver?.role === "approver" &&
      groupMatches(approver, request) && groupMatches(policy(request), request);
  }

  function usableApproval(request: RecoveryRequest) {
    return request.approved_by !== null && mayApprove({ ...request, subject: request.approved_by }, request);
  }

  function currentOwn(actor: Actor, vault: RecoveryVault | null) {
    if (!vault) return null;
    const request = byVault.get(clock(), vault.id) as RecoveryRequest | undefined;
    if (!request || request.subject !== actor.subject || request.issuer !== actor.issuer ||
        request.tenant !== actor.tenant || !groupMatches(policy(actor), request)) return null;
    if (request.approved_by !== null && !usableApproval(request)) return null;
    return request;
  }

  function view(request: RecoveryRequest) {
    return { id: request.id, subject: request.subject, expiresAt: request.expires_at, generation: request.generation,
      state: request.approved_by === null ? "pending" : "approved" };
  }

  function record(actor: Actor, request: RecoveryRequest, operation: string, action: string) {
    db.prepare("INSERT INTO vault_recovery_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .run(operation, request.id, clock(), request.issuer, request.tenant, request.scope_kind, request.scope_id,
        request.subject, actor.subject, action);
  }

  function status(actor: Actor, vault: RecoveryVault | null) {
    const scope = policy(actor);
    const own = currentOwn(actor, vault);
    const mayReview = scope?.role === "approver";
    const queue = mayReview ? pending.all(clock(), actor.issuer, actor.tenant, scope.kind, scope.id, actor.subject) : [];
    return { managed: Boolean(scope), mayReview, own: own && view(own),
      pending: (queue as unknown as RecoveryRequest[]).filter(request => mayApprove(actor, request)).map(view) };
  }

  function submit(actor: Actor, vault: RecoveryVault | null, operation: string) {
    const scope = policy(actor);
    if (!scope || !vault?.key.rotation || !vault.key.recovery) throw new Problem(403);
    const existing = currentOwn(actor, vault);
    if (existing) return view(existing);
    const request: RecoveryRequest = { ...actor, id: randomUUID(), vault: vault.id,
      generation: vault.key.rotation.generation, scope_kind: scope.kind, scope_id: scope.id,
      expires_at: clock() + recoveryRequestLifetimeMs, approved_by: null };
    db.prepare(`
      INSERT INTO vault_recovery_requests VALUES (?, ?, ?, ?, ?, ?, NULL)
      ON CONFLICT(vault) DO UPDATE SET id = excluded.id, generation = excluded.generation,
      scope_kind = excluded.scope_kind, scope_id = excluded.scope_id, expires_at = excluded.expires_at, approved_by = NULL
    `).run(vault.id, request.id, request.generation, request.scope_kind, request.scope_id, request.expires_at);
    record(actor, request, operation, "requested");
    return view(request);
  }

  function approve(actor: Actor, id: string, operation: string) {
    const request = byId.get(clock(), id) as RecoveryRequest | undefined;
    if (!request || !mayApprove(actor, request)) throw new Problem(403);
    if (request.approved_by !== null) {
      if (request.approved_by !== actor.subject) throw new Problem(409);
      return;
    }
    db.prepare("UPDATE vault_recovery_requests SET approved_by = ? WHERE id = ?").run(actor.subject, id);
    record(actor, request, operation, "approved");
  }

  function authorize(actor: Actor, vault: RecoveryVault, approval?: string) {
    if (!policy(actor) && approval === undefined) return null;
    const request = currentOwn(actor, vault);
    if (!request || approval !== request.id || !usableApproval(request)) throw new Problem(403);
    return request;
  }

  function consume(actor: Actor, request: RecoveryRequest, operation: string) {
    db.prepare("DELETE FROM vault_recovery_requests WHERE id = ?").run(request.id);
    record(actor, request, operation, "completed");
  }

  function recordRelease(actor: Actor, request: RecoveryRequest, operation: string) {
    record(actor, request, operation, "material_released");
  }

  return { status, submit, approve, authorize, consume, recordRelease };
}
