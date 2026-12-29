import { inventoryHibpAuditScopes } from "./hibp-audit.mjs";

const scopeKey = ({ kind, id }) => `${kind}:${id}`;
const validTime = value => typeof value === "string" && Number.isFinite(Date.parse(value)) &&
  new Date(Date.parse(value)).toISOString() === value;
const validHead = value => value && value.present === true && value.current === true &&
  value.writable === true && Number.isSafeInteger(value.version) && value.version > 0 &&
  typeof value.digest === "string" && value.digest.length > 0;

// Reconcile only local, decrypted per-scope receipts. Read-only service heads
// establish inventory stability, never audit completion or covered domains.
// A changed directory fails the whole run even if every remaining scope passed.
export function reconcileHibpAuditCoverage({ before, after, personalId, outcomes,
  catalogAt, startedAt }) {
  if (!validTime(catalogAt) || !validTime(startedAt) || !Array.isArray(outcomes)) {
    throw new TypeError("Invalid account audit reconciliation");
  }
  const initial = inventoryHibpAuditScopes(before, personalId);
  const final = inventoryHibpAuditScopes(after, personalId);
  const original = new Set(initial.map(scopeKey));
  const current = new Set(final.map(scopeKey));
  const reports = new Map();
  for (const outcome of outcomes) {
    const id = scopeKey(outcome ?? {});
    if (!original.has(id) || reports.has(id)) {
      throw new TypeError("Invalid account audit scope result");
    }
    reports.set(id, outcome);
  }
  const inventoryChanged = original.size !== current.size ||
    [...original].some(id => !current.has(id));
  const pending = final.flatMap(scope => {
    const outcome = reports.get(scopeKey(scope));
    if (!outcome) return [{ ...scope, reason: "not-checked" }];
    const audit = outcome.audit;
    if (!audit || audit.complete !== true || !validTime(audit.at) ||
        audit.catalogAt !== catalogAt ||
        Date.parse(audit.at) < Math.max(Date.parse(startedAt), Date.parse(catalogAt))) {
      return [{ ...scope, reason: "incomplete" }];
    }
    if (scope.kind === "personal") {
      return outcome.current === true ? [] : [{ ...scope, reason: "changed" }];
    }
    if (!validHead(outcome.head) || !validHead(outcome.finalHead) ||
        outcome.head.version !== outcome.finalHead.version ||
        outcome.head.digest !== outcome.finalHead.digest) {
      return [{ ...scope, reason: "changed" }];
    }
    return [];
  });
  return { complete: !inventoryChanged && pending.length === 0,
    inventoryChanged, pending };
}
