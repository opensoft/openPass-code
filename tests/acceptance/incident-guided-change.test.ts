import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { test } from "node:test";

const { advanceGuidedIncidentPasswordChange, beginGuidedIncidentPasswordChange,
  changeIncidentAction, checkIncidentRecord, completeGuidedIncidentPasswordChange,
  confirmIncidentPasswordOutcome,
  incidentView, reconcileValidatedIncident } = await import(
  new URL("../../src/human-vault/web/incident-response.mjs", import.meta.url).href);
const { decideOwnerGuidedPasswordChange } = await import(
  new URL("../../src/human-vault/web/incident-history-client.mjs", import.meta.url).href);
const { importVaultKey, openIncidentRecord } = await import(
  new URL("../../src/human-vault/web/crypto.mjs", import.meta.url).href);

const vault = "personal-1";
const report = { source: "synthetic-source", notice: "site-incident", revision: 1,
  reportedOn: "2026-12-01", host: "example.test", state: "active",
  types: ["credentials", "sessions"] };
const affected = { itemId: "login-1", itemVersion: 1, origin: "https://example.test",
  relationship: "affected" };
const reused = { itemId: "login-2", itemVersion: 3, origin: "https://other.test",
  relationship: "reused" };
const passwordId = JSON.stringify(["change-password", affected.itemId]);
const activityId = JSON.stringify(["review-sessions", affected.itemId]);
const oldEntry = { id: affected.itemId, version: 1, archived: false,
  summary: { type: "login", website: "https://example.test/login",
    username: "owner@example.test" } };
const opId = "b925bb4d-e38e-4c81-8497-10e975577737";
const at = "2026-12-31T12:00:00.000Z";

test("guided site change stays pending until a separate saved update", () => {
  const original = reconcileValidatedIncident(null, vault, report, [affected, reused]).record;
  const reviewed = changeIncidentAction(original, activityId,
    { state: "owner-reported", evidence: "owner-confirmed" });
  const started = beginGuidedIncidentPasswordChange(reviewed, vault, passwordId,
    oldEntry, opId, at);
  const step = started.actions.find((candidate: { id: string }) => candidate.id === passwordId);
  assert.equal(step.state, "pending");
  assert.deepEqual(step.guided, { id: opId, account: "owner@example.test",
    stage: "site-handoff", reportRevision: 1, startedAt: at });
  assert.throws(() => changeIncidentAction(started, passwordId,
    { state: "owner-reported", evidence: "owner-confirmed" }), /pending guided/);
  assert.throws(() => confirmIncidentPasswordOutcome(started,
    { incident: started.identity, reportRevision: 1, stepId: passwordId,
      vaultId: vault, itemId: affected.itemId, itemVersion: 1,
      origin: affected.origin, account: oldEntry.summary.username },
    { status: "updated", item: affected.itemId, previousVersion: 1, version: 2,
      vaultId: vault, origin: affected.origin, account: oldEntry.summary.username },
    { ...oldEntry, version: 2 }), /changed scope/);
  assert.throws(() => beginGuidedIncidentPasswordChange(started, vault,
    passwordId, oldEntry, randomUUID(), at), /cannot start/);
  const uncertain = advanceGuidedIncidentPasswordChange(started, vault,
    passwordId, "uncertain", oldEntry);
  assert.equal(uncertain.actions.find((candidate: { id: string }) =>
    candidate.id === passwordId).guided.stage, "outcome-uncertain");
  assert.throws(() => completeGuidedIncidentPasswordChange(uncertain, vault,
    passwordId, { ...oldEntry, version: 2 }), /changed/);
  assert.throws(() => advanceGuidedIncidentPasswordChange(uncertain, vault,
    passwordId, "uncertain", oldEntry), /stale or repeated/);
  const accepted = advanceGuidedIncidentPasswordChange(uncertain, vault,
    passwordId, "accepted", oldEntry);
  for (const changed of [
    oldEntry,
    { ...oldEntry, version: 3 },
    { ...oldEntry, version: 2,
      summary: { ...oldEntry.summary, username: "other@example.test" } },
    { ...oldEntry, version: 2,
      summary: { ...oldEntry.summary, website: "https://other.test/login" } },
  ]) assert.throws(() => completeGuidedIncidentPasswordChange(accepted, vault,
    passwordId, changed), /changed/);
  const corrected = reconcileValidatedIncident(accepted, vault,
    { ...report, revision: 2, types: [...report.types, "identity"] },
    [affected, reused]).record;
  assert.equal(corrected.actions.find((candidate: { id: string }) =>
    candidate.id === passwordId).guided.stage, "site-accepted");
  assert.equal(completeGuidedIncidentPasswordChange(corrected, vault,
    passwordId, { ...oldEntry, version: 2 }).actions.find(
    (candidate: { id: string }) => candidate.id === passwordId).state, "owner-reported");
  const done = completeGuidedIncidentPasswordChange(accepted, vault,
    passwordId, { ...oldEntry, version: 2 });
  checkIncidentRecord(done, vault);
  const changed = done.actions.find((candidate: { id: string }) => candidate.id === passwordId);
  assert.equal(changed.state, "owner-reported");
  assert.equal(changed.evidence, "owner-confirmed-site-and-vault");
  assert.equal(changed.itemVersion, 2);
  assert.equal(done.actions.find((candidate: { id: string }) =>
    candidate.id === activityId).state, "owner-reported");
  assert.equal(done.actions.find((candidate: { id: string }) =>
    candidate.id === JSON.stringify(["change-password", reused.itemId])).state, "outstanding");
  assert.throws(() => completeGuidedIncidentPasswordChange(done, vault,
    passwordId, { ...oldEntry, version: 2 }), /no longer current/);
  assert.equal(reviewed.matches[0].itemVersion, 1);
});

test("uncertain recovery requires the unchanged original login before retry", () => {
  const record = reconcileValidatedIncident(null, vault, report, [affected]).record;
  const pending = beginGuidedIncidentPasswordChange(record, vault, passwordId,
    oldEntry, opId, at);
  const uncertain = advanceGuidedIncidentPasswordChange(pending, vault,
    passwordId, "uncertain", oldEntry);
  for (const changed of [
    { ...oldEntry, version: 2 },
    { ...oldEntry, summary: { ...oldEntry.summary, username: "wrong@example.test" } },
    { ...oldEntry, archived: true },
  ]) assert.throws(() => advanceGuidedIncidentPasswordChange(uncertain, vault,
    passwordId, "unchanged", changed), /changed/);
  assert.throws(() => advanceGuidedIncidentPasswordChange(uncertain, "other-vault",
    passwordId, "unchanged", oldEntry), /Invalid incident/);
  const reset = advanceGuidedIncidentPasswordChange(uncertain, vault,
    passwordId, "unchanged", oldEntry);
  const step = reset.actions.find((candidate: { id: string }) => candidate.id === passwordId);
  assert.equal(step.state, "outstanding");
  assert.equal(step.evidence, "site-unchanged-confirmed");
  assert.equal(step.guided, undefined);
});

test("guided decisions seal one CAS revision and reject stale or locked writes", async () => {
  const key = await importVaultKey(randomBytes(32));
  const id = randomUUID();
  const record = reconcileValidatedIncident(null, vault, report, [affected]).record;
  const current = { id, version: 1, record, view: incidentView(record, vault, true) };
  let scope = [{ ...oldEntry }];
  let version = 1;
  let writes = 0;
  let sealed: unknown;
  const readScope = async () => scope;
  const api = async (_path: string, options: { payload: { expectedVersion: number;
    sealed: unknown } }) => {
    if (options.payload.expectedVersion !== version) throw new TypeError("Incident CAS conflict");
    version++;
    writes++;
    sealed = options.payload.sealed;
    return { version };
  };
  const started = await decideOwnerGuidedPasswordChange(api, key, vault, current,
    passwordId, "start", readScope, () => true);
  assert.equal(started.version, 2);
  assert.equal(writes, 1);
  assert.equal(JSON.stringify(sealed).includes("owner@example.test"), false);
  assert.deepEqual(await openIncidentRecord(key, vault, id, 2, sealed), started.record);
  await assert.rejects(decideOwnerGuidedPasswordChange(api, key, vault, current,
    passwordId, "start", readScope, () => true), /CAS conflict/);
  assert.equal(writes, 1);
  assert.equal(await decideOwnerGuidedPasswordChange(api, key, vault, started,
    passwordId, "uncertain", readScope, () => false), undefined);
  const accepted = await decideOwnerGuidedPasswordChange(api, key, vault, started,
    passwordId, "accepted", readScope, () => true);
  scope = [{ ...oldEntry, version: 2 }];
  const completed = await decideOwnerGuidedPasswordChange(api, key, vault, accepted,
    passwordId, "complete", readScope, () => true);
  assert.equal(completed.record.actions.find((candidate: { id: string }) =>
    candidate.id === passwordId).state, "owner-reported");
  assert.equal(writes, 3);
});
