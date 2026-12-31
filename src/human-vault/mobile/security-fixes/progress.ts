import type { LoginRef } from "./finding-scope.ts";

// This ledger contains protected metadata, never a password or recovery code.
// A client must keep it inside its authorized, protected storage boundary.
export interface ProgressStage<State extends string> {
  state: State;
  receiptId?: string;
  revision?: number;
}

export interface ProgressOperation {
  operationId: string;
  login: LoginRef;
  scopeRevision: number;
  site: ProgressStage<"unknown" | "accepted" | "rejected">;
  save: ProgressStage<"unknown" | "saved" | "rejected">;
  reassessment: ProgressStage<"unknown" | "clear" | "affected">;
  needsReconciliation: boolean;
}

export interface ProgressLedger {
  operations: readonly ProgressOperation[];
  retiredScopes: readonly number[];
}

export type ProgressEvent = { kind: "retire-scope"; scopeRevision: number } |
  { kind: "notice-dismissed" | "visibility-lost"; scopeRevision: number } |
  { kind: "site"; scopeRevision: number; operationId: string; login: LoginRef;
    outcome: "accepted" | "rejected" | "unknown"; receiptId?: string } |
  { kind: "save"; scopeRevision: number; operationId: string; login: LoginRef;
    outcome: "saved" | "rejected" | "unknown"; receiptId?: string; revision?: number } |
  { kind: "reassessment"; scopeRevision: number; operationId: string; login: LoginRef;
    outcome: "clear" | "affected" | "unknown"; receiptId?: string; revision?: number };

type ConfirmationEvent = Extract<ProgressEvent, { kind: "site" | "save" | "reassessment" }>;

const loginKey = ({ vaultId, id }: LoginRef) => JSON.stringify([vaultId, id]);
const sameLogin = (a: LoginRef, b: LoginRef) => loginKey(a) === loginKey(b) && a.revision === b.revision;
const validRevision = (value: number) => Number.isSafeInteger(value) && value > 0;
const emptyStage = () => ({ state: "unknown" as const });

export function emptyProgressLedger(): ProgressLedger {
  return { operations: [], retiredScopes: [] };
}

export function beginProgress(ledger: ProgressLedger, scopeRevision: number,
  operationId: string, login: LoginRef): ProgressLedger {
  if (!validRevision(scopeRevision) || !validRevision(login.revision) || !login.vaultId || !login.id ||
    !operationId || ledger.retiredScopes.includes(scopeRevision) ||
    ledger.operations.some(operation => operation.operationId === operationId ||
      operation.scopeRevision === scopeRevision && loginKey(operation.login) === loginKey(login))) return ledger;
  return { ...ledger, operations: [...ledger.operations, { operationId,
    login: { vaultId: login.vaultId, id: login.id, revision: login.revision }, scopeRevision,
    site: emptyStage(), save: emptyStage(), reassessment: emptyStage(), needsReconciliation: false }] };
}

function advanceStage<State extends string>(old: ProgressStage<State>, next: ProgressStage<State>) {
  if (next.state === "unknown" || !next.receiptId) return { stage: old, conflict: false };
  if (old.state === "unknown") return { stage: next, conflict: false };
  if (old.state === next.state && old.revision === next.revision) return { stage: old, conflict: false };
  return { stage: old, conflict: true };
}

function advanceOperation(operation: ProgressOperation, event: ConfirmationEvent): ProgressOperation {
  if (event.kind === "site") {
    const next = advanceStage(operation.site, { state: event.outcome, receiptId: event.receiptId });
    return { ...operation, site: next.stage, needsReconciliation: operation.needsReconciliation || next.conflict };
  }
  if (event.kind === "save") {
    const valid = event.outcome !== "saved" || validRevision(event.revision ?? 0) &&
      (event.revision ?? 0) > operation.login.revision;
    const next = advanceStage(operation.save, { state: valid ? event.outcome : "unknown",
      receiptId: event.receiptId, revision: event.revision });
    return { ...operation, save: next.stage, needsReconciliation: operation.needsReconciliation || next.conflict };
  }
  const valid = event.outcome !== "clear" || validRevision(event.revision ?? 0);
  const next = advanceStage(operation.reassessment, { state: valid ? event.outcome : "unknown",
    receiptId: event.receiptId, revision: event.revision });
  return { ...operation, reassessment: next.stage, needsReconciliation: operation.needsReconciliation || next.conflict };
}

export function applyProgressEvent(ledger: ProgressLedger, event: ProgressEvent): ProgressLedger {
  if (!validRevision(event.scopeRevision)) return ledger;
  if (event.kind === "retire-scope") {
    return ledger.retiredScopes.includes(event.scopeRevision) ? ledger :
      { ...ledger, retiredScopes: [...ledger.retiredScopes, event.scopeRevision] };
  }
  if (event.kind !== "site" && event.kind !== "save" && event.kind !== "reassessment") return ledger;
  if (ledger.retiredScopes.includes(event.scopeRevision)) return ledger;
  const position = ledger.operations.findIndex(operation => operation.operationId === event.operationId);
  const operation = ledger.operations[position];
  if (!operation || operation.scopeRevision !== event.scopeRevision || !sameLogin(operation.login, event.login)) {
    return ledger;
  }
  const updated = advanceOperation(operation, event);
  return { ...ledger, operations: ledger.operations.map((row, index) => index === position ? updated : row) };
}

export function confirmedProgress(operation: ProgressOperation): boolean {
  return !operation.needsReconciliation && operation.site.state === "accepted" &&
    operation.save.state === "saved" && operation.reassessment.state === "clear" &&
    Boolean(operation.site.receiptId && operation.save.receiptId && operation.reassessment.receiptId) &&
    validRevision(operation.save.revision ?? 0) &&
    (operation.save.revision ?? 0) > operation.login.revision &&
    operation.reassessment.revision === operation.save.revision;
}

export function visibleProgress(ledger: ProgressLedger, scopeRevision: number,
  permittedLogins: readonly LoginRef[]) {
  if (ledger.retiredScopes.includes(scopeRevision)) return { completed: 0, pending: 0, operations: [] };
  const allowed = new Map<string, number>();
  const ambiguous = new Set<string>();
  for (const login of permittedLogins) {
    const key = loginKey(login);
    if (allowed.has(key)) ambiguous.add(key);
    allowed.set(key, login.revision);
  }
  const operations = ledger.operations.filter(operation => {
    const key = loginKey(operation.login);
    const expectedRevision = operation.save.state === "saved" ? operation.save.revision : operation.login.revision;
    return operation.scopeRevision === scopeRevision && !ambiguous.has(key) &&
      validRevision(expectedRevision ?? 0) && allowed.get(key) === expectedRevision;
  });
  return { completed: operations.filter(confirmedProgress).length,
    pending: operations.filter(operation => !confirmedProgress(operation)).length, operations };
}
