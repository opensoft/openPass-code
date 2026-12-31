import assert from "node:assert/strict";
import test from "node:test";
import { applyProgressEvent, beginProgress, confirmedProgress, emptyProgressLedger, visibleProgress } from
  "../../../../src/human-vault/mobile/security-fixes/progress.ts";

const login = { vaultId: "personal", id: "login-a", revision: 2 };
const other = { vaultId: "family", id: "login-a", revision: 1 };

test("T002 counts only confirmed site, save and same-revision reassessment", () => {
  let ledger = beginProgress(emptyProgressLedger(), 7, "operation-a", login);
  ledger = applyProgressEvent(ledger, { kind: "save", scopeRevision: 7, operationId: "operation-a",
    login, outcome: "saved", receiptId: "save-receipt", revision: 3 });
  assert.deepEqual(visibleProgress(ledger, 7, [{ ...login, revision: 3 }]), { completed: 0, pending: 1,
    operations: ledger.operations }, "A confirmed vault save alone is not a confirmed site change");
  ledger = applyProgressEvent(ledger, { kind: "site", scopeRevision: 7, operationId: "operation-a",
    login, outcome: "unknown" });
  ledger = applyProgressEvent(ledger, { kind: "reassessment", scopeRevision: 7, operationId: "operation-a",
    login, outcome: "clear", receiptId: "scan-receipt", revision: 2 });
  assert.equal(visibleProgress(ledger, 7, [{ ...login, revision: 3 }]).completed, 0,
    "An earlier revision's clean result cannot close the change");
  assert.deepEqual(ledger.operations[0]?.site, { state: "unknown" });

  let complete = beginProgress(emptyProgressLedger(), 7, "operation-b", login);
  complete = applyProgressEvent(complete, { kind: "site", scopeRevision: 7, operationId: "operation-b",
    login, outcome: "accepted", receiptId: "site-receipt" });
  complete = applyProgressEvent(complete, { kind: "save", scopeRevision: 7, operationId: "operation-b",
    login, outcome: "saved", receiptId: "save-receipt", revision: 3 });
  complete = applyProgressEvent(complete, { kind: "reassessment", scopeRevision: 7, operationId: "operation-b",
    login, outcome: "clear", receiptId: "scan-receipt", revision: 3 });
  assert.equal(confirmedProgress(complete.operations[0]!), true);
  assert.equal(visibleProgress(complete, 7, [login]).completed, 0);
  assert.equal(visibleProgress(complete, 7, [{ ...login, revision: 3 }]).completed, 1,
    "A confirmed save remains visible at its new vault revision");
  assert.equal(visibleProgress(complete, 7, [{ ...login, revision: 4 }]).completed, 0,
    "A later change requires a fresh review rather than inheriting the prior result");
  assert.equal(beginProgress(complete, 7, "operation-c", { ...login, revision: 3 }), complete,
    "One login cannot earn a second update in the same review scope");
  assert.deepEqual(visibleProgress(complete, 7, [login, { ...login, revision: 3 }]),
    { completed: 0, pending: 0, operations: [] }, "An ambiguous current listing fails closed");
  assert.equal(visibleProgress(complete, 7, [other]).completed, 0,
    "The same item ID in another vault has no progress credit");
  const repeated = applyProgressEvent(complete, { kind: "save", scopeRevision: 7, operationId: "operation-b",
    login, outcome: "saved", receiptId: "save-receipt", revision: 3 });
  assert.equal(visibleProgress(repeated, 7, [{ ...login, revision: 3 }]).completed, 1,
    "A repeated receipt cannot count twice");
});

test("T002 preserves unresolved outcomes while visibility and notification state change", () => {
  let ledger = beginProgress(emptyProgressLedger(), 11, "operation-a", login);
  ledger = applyProgressEvent(ledger, { kind: "site", scopeRevision: 11, operationId: "operation-a",
    login, outcome: "accepted", receiptId: "site-receipt" });
  ledger = applyProgressEvent(ledger, { kind: "save", scopeRevision: 11, operationId: "operation-a",
    login, outcome: "unknown" });
  ledger = applyProgressEvent(ledger, { kind: "reassessment", scopeRevision: 11, operationId: "operation-a",
    login, outcome: "unknown" });
  const before = JSON.stringify(ledger);
  ledger = applyProgressEvent(ledger, { kind: "notice-dismissed", scopeRevision: 11 });
  ledger = applyProgressEvent(ledger, { kind: "visibility-lost", scopeRevision: 11 });
  assert.equal(JSON.stringify(ledger), before, "Visibility and inbox state do not change action evidence");
  assert.deepEqual(visibleProgress(ledger, 11, []), { completed: 0, pending: 0, operations: [] });
  assert.equal(visibleProgress(ledger, 11, [login]).pending, 1);
  assert.deepEqual(ledger.operations[0]?.save, { state: "unknown" });
  assert.deepEqual(ledger.operations[0]?.reassessment, { state: "unknown" });
});

test("T002 ignores late results for retired scopes and mismatched operations", () => {
  let ledger = beginProgress(emptyProgressLedger(), 5, "operation-a", login);
  const initial = ledger;
  ledger = applyProgressEvent(ledger, { kind: "site", scopeRevision: 5, operationId: "operation-a",
    login: other, outcome: "accepted", receiptId: "wrong-login" });
  ledger = applyProgressEvent(ledger, { kind: "site", scopeRevision: 5, operationId: "operation-other",
    login, outcome: "accepted", receiptId: "wrong-operation" });
  ledger = applyProgressEvent(ledger, { kind: "site", scopeRevision: 6, operationId: "operation-a",
    login, outcome: "accepted", receiptId: "wrong-scope" });
  assert.equal(ledger, initial);
  ledger = applyProgressEvent(ledger, { kind: "retire-scope", scopeRevision: 5 });
  const retired = ledger;
  ledger = applyProgressEvent(ledger, { kind: "site", scopeRevision: 5, operationId: "operation-a",
    login, outcome: "accepted", receiptId: "late-result" });
  assert.equal(ledger, retired);
  assert.deepEqual(visibleProgress(ledger, 5, [login]), { completed: 0, pending: 0, operations: [] });
  assert.equal(beginProgress(ledger, 5, "operation-b", login), ledger);
  const newer = beginProgress(ledger, 6, "operation-b", login);
  assert.equal(newer.operations.length, 2, "A new scope can begin independently of the retired one");
  assert.equal(visibleProgress(newer, 6, [login]).pending, 1);
});

test("T002 holds conflicting or unsupported confirmations for reconciliation", () => {
  let ledger = beginProgress(emptyProgressLedger(), 7, "operation-a", login);
  ledger = applyProgressEvent(ledger, { kind: "site", scopeRevision: 7, operationId: "operation-a",
    login, outcome: "accepted" });
  ledger = applyProgressEvent(ledger, { kind: "save", scopeRevision: 7, operationId: "operation-a",
    login, outcome: "saved", receiptId: "not-a-new-revision", revision: 2 });
  assert.deepEqual(ledger.operations[0]?.site, { state: "unknown" });
  assert.deepEqual(ledger.operations[0]?.save, { state: "unknown" });
  ledger = applyProgressEvent(ledger, { kind: "site", scopeRevision: 7, operationId: "operation-a",
    login, outcome: "accepted", receiptId: "site-receipt" });
  ledger = applyProgressEvent(ledger, { kind: "site", scopeRevision: 7, operationId: "operation-a",
    login, outcome: "rejected", receiptId: "conflicting-site-receipt" });
  assert.equal(ledger.operations[0]?.needsReconciliation, true);
  assert.equal(visibleProgress(ledger, 7, [login]).completed, 0);
});
