import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { test } from "node:test";

const { bindIncidentPasswordChange, changeIncidentAction, changeIncidentInbox, checkIncidentRecord, confirmIncidentPasswordOutcome,
  claimExternalAlertDelivery, genericIncidentAlert, hasUnqueuedExternalAlerts,
  holdIncidentSource, incidentView,
  matchActiveIncidentLogins, pendingExternalAlerts, retryableExternalAlerts,
  reconcileValidatedIncident, recordExternalAlertDelivery } = await import(
  new URL("../../src/human-vault/web/incident-response.mjs", import.meta.url).href);

const report = { source: "synthetic-source", notice: "notice-1", revision: 1,
  reportedOn: "2026-12-01", host: "example.test", state: "active", types: ["credentials"] };
const affected = { itemId: "login-1", itemVersion: 1, origin: "https://example.test",
  relationship: "affected" };
const reused = { itemId: "login-2", itemVersion: 3, origin: "https://other.test",
  relationship: "reused" };
const actionId = (kind: string, item: string | null) => JSON.stringify([kind, item]);

test("a validated notice matches only exact active HTTPS login hosts", () => {
  const entries = [
    { id: "exact", version: 1, summary: { type: "login", website: "https://example.test/login" } },
    { id: "covered", version: 2, summary: { type: "login", website: "https://sub.example.test/" } },
    { id: "suffix", version: 1, summary: { type: "login", website: "https://example.test.evil.test/" } },
    { id: "similar", version: 1, summary: { type: "login", website: "https://examp1e.test/" } },
    { id: "http", version: 1, summary: { type: "login", website: "http://example.test/" } },
    { id: "embedded", version: 1, summary: { type: "login", website: "https://user@example.test/" } },
    { id: "archived", version: 1, archived: true,
      summary: { type: "login", website: "https://example.test/" } },
    { id: "deleted", version: 1, summary: null },
  ];
  const direct = matchActiveIncidentLogins(entries, report);
  assert.deepEqual(direct.matches.map((match: { itemId: string }) => match.itemId), ["exact"]);
  assert.equal(direct.skipped.length, 2);
  const covered = matchActiveIncidentLogins(entries, { ...report, coveredHosts: ["sub.example.test"] });
  assert.deepEqual(covered.matches.map((match: { itemId: string }) => match.itemId), ["exact", "covered"]);
  assert.equal(covered.skipped.length, 2);
  assert.equal(matchActiveIncidentLogins(entries, { ...report, state: "retracted", types: [] }).matches.length, 0);
});

test("a validated notice keeps affected and reused logins separate without changing either", () => {
  const { record, alertKeys } = reconcileValidatedIncident(null, "personal-1", report, [affected, reused]);
  assert.equal(alertKeys.length, 1);
  assert.deepEqual(record.actions.map((step: { id: string; origin: string }) =>
    [step.id, step.origin]), [
    [actionId("change-password", "login-1"), affected.origin],
    [actionId("review-activity", "login-1"), affected.origin],
    [actionId("change-password", "login-2"), reused.origin],
  ]);
  const view = incidentView(record, "personal-1", true);
  assert.equal(view.status, "new");
  assert.equal(view.outstanding, 3);
  assert.equal(view.resolved, 0);
  assert.deepEqual(view.matches, [affected, reused]);
  view.matches[0].itemId = "changed-in-view";
  assert.equal(record.matches[0].itemId, "login-1",
    "reviewing protected matches cannot alter the encrypted incident record");
  assert.equal(record.actions.every((step: { state: string }) => step.state === "outstanding"), true);
  assert.equal(incidentView(record, "other-vault", true), null);
  assert.deepEqual(incidentView(record, "personal-1", false),
    { locked: true, notice: "openPass has a security notice to review." });
  assert.equal(genericIncidentAlert().includes(report.host), false);
});

test("each incident password handoff binds one current vault, site, account and revision", () => {
  const { record } = reconcileValidatedIncident(null, "personal-1", report, [affected, reused]);
  const entry = (match: typeof affected, username: string) => ({
    id: match.itemId, version: match.itemVersion,
    summary: { type: "login", website: match.origin + "/login", username },
  });
  const first = bindIncidentPasswordChange(record, "personal-1",
    actionId("change-password", affected.itemId), entry(affected, "owner@example.test"));
  const second = bindIncidentPasswordChange(record, "personal-1",
    actionId("change-password", reused.itemId), entry(reused, "other@example.test"));
  assert.deepEqual(first, { incident: record.identity, reportRevision: 1, stepId: actionId("change-password", affected.itemId),
    vaultId: "personal-1", itemId: affected.itemId, itemVersion: 1,
    origin: affected.origin, account: "owner@example.test" });
  assert.equal(second.itemId, reused.itemId);
  assert.equal(second.itemVersion, 3);
  assert.equal(second.origin, reused.origin);
  assert.equal(second.account, "other@example.test");
  assert.equal(record.actions.filter((step: { state: string }) => step.state === "outstanding").length, 3);
  assert.throws(() => bindIncidentPasswordChange(record, "other-vault",
    first.stepId, entry(affected, first.account)), /Invalid incident/);
  assert.throws(() => bindIncidentPasswordChange(record, "personal-1",
    first.stepId, { ...entry(affected, first.account), version: 2 }), /changed/);
  assert.throws(() => bindIncidentPasswordChange(record, "personal-1",
    first.stepId, { ...entry(affected, first.account), archived: true }), /changed/);
  assert.throws(() => bindIncidentPasswordChange(record, "personal-1",
    first.stepId, { ...entry(affected, first.account),
      summary: { type: "login", website: reused.origin, username: first.account } }), /not bound/);
  assert.throws(() => bindIncidentPasswordChange(record, "personal-1",
    first.stepId, entry(affected, "")), /not bound/);
  const held = holdIncidentSource(record, "retired", "2026-12-29T12:00:00.000Z", 2);
  assert.throws(() => bindIncidentPasswordChange(held, "personal-1",
    first.stepId, entry(affected, first.account)), /changed/);
});
test("one verified upgrade credits only its matching incident password step", () => {
  const vault = "personal-1";
  const { record } = reconcileValidatedIncident(null, vault, report, [affected, reused]);
  const oldEntry = { id: affected.itemId, version: 1,
    summary: { type: "login", website: affected.origin + "/login", username: "owner@example.test" } };
  const binding = bindIncidentPasswordChange(record, vault,
    actionId("change-password", affected.itemId), oldEntry);
  const outcome = { status: "updated", item: affected.itemId, previousVersion: 1,
    version: 2, vaultId: vault, origin: affected.origin, account: "owner@example.test" };
  const savedEntry = { ...oldEntry, version: 2 };
  for (const wrong of [
    { ...outcome, status: "pending-verification" },
    { ...outcome, item: reused.itemId },
    { ...outcome, previousVersion: 2 },
    { ...outcome, version: 3 },
    { ...outcome, vaultId: "other-vault" },
    { ...outcome, origin: reused.origin },
    { ...outcome, account: "someone-else@example.test" },
  ]) assert.throws(() =>
    confirmIncidentPasswordOutcome(record, binding, wrong, savedEntry), /changed scope/);
  assert.throws(() => confirmIncidentPasswordOutcome(record, binding, outcome,
    { ...savedEntry, version: 3 }), /changed scope/);
  assert.throws(() => confirmIncidentPasswordOutcome(record, binding, outcome,
    { ...savedEntry, summary: { ...savedEntry.summary, website: reused.origin } }), /site changed/);
  const done = confirmIncidentPasswordOutcome(record, binding, outcome, savedEntry);
  checkIncidentRecord(done, vault);
  assert.equal(done.matches.find((match: { itemId: string }) =>
    match.itemId === affected.itemId).itemVersion, 2);
  assert.equal(done.actions.find((step: { id: string }) => step.id === binding.stepId).state, "verified");
  assert.equal(done.actions.find((step: { id: string }) =>
    step.id === actionId("change-password", reused.itemId)).state, "outstanding");
  assert.ok(done.history.some((step: { id: string; itemVersion: number }) =>
    step.id === binding.stepId && step.itemVersion === 1));
  assert.equal(reconcileValidatedIncident(done, vault, report,
    [{ ...affected, itemVersion: 2 }, reused]).record, done);
  const activity = actionId("review-activity", affected.itemId);
  const reviewed = changeIncidentAction(record, activity,
    { state: "owner-reported", evidence: "owner-confirmed" });
  const reviewedDone = confirmIncidentPasswordOutcome(reviewed, binding, outcome, savedEntry);
  assert.equal(reviewedDone.actions.find((step: { id: string }) => step.id === activity).state,
    "owner-reported", "the password revision cannot reopen independently completed activity work");
  assert.throws(() => confirmIncidentPasswordOutcome(done, binding, outcome, savedEntry),
    /changed scope/, "a repeated result cannot credit the step again");
  const held = holdIncidentSource(record, "retired", "2026-12-29T12:00:00.000Z", 2);
  assert.throws(() => confirmIncidentPasswordOutcome(held, binding, outcome, savedEntry),
    /changed scope/);
  assert.equal(record.matches[0].itemVersion, 1, "failed or completed review cannot mutate its source");
});

test("verified incident completion seals one CAS update after the saved revision is read", async () => {
  const { importVaultKey, openIncidentRecord } =
    await import(new URL("../../src/human-vault/web/crypto.mjs", import.meta.url).href);
  const { saveVerifiedIncidentPasswordOutcome } =
    await import(new URL("../../src/human-vault/web/incident-history-client.mjs", import.meta.url).href);
  const vault = randomUUID();
  const id = randomUUID();
  const key = await importVaultKey(randomBytes(32));
  const { record } = reconcileValidatedIncident(null, vault, report, [affected, reused]);
  const oldEntry = { id: affected.itemId, version: 1,
    summary: { type: "login", website: affected.origin, username: "owner@example.test" } };
  const binding = bindIncidentPasswordChange(record, vault,
    actionId("change-password", affected.itemId), oldEntry);
  const outcome = { status: "updated", item: affected.itemId, previousVersion: 1,
    version: 2, vaultId: vault, origin: affected.origin, account: "owner@example.test" };
  const current = { id, version: 1, record, view: incidentView(record, vault, true) };
  const readScope = async () => [{ ...oldEntry, version: 2 }];
  let saved: { expectedVersion: number; sealed: unknown } | undefined;
  let writeCount = 0;
  const api = async (_path: string, options: { payload: { expectedVersion: number; sealed: unknown } }) => {
    writeCount++;
    saved = options.payload;
    return { version: 2 };
  };
  await assert.rejects(saveVerifiedIncidentPasswordOutcome(api, key, vault, current,
    binding, { ...outcome, status: "pending-verification" }, readScope, () => true), /changed scope/);
  assert.equal(writeCount, 0);
  const result = await saveVerifiedIncidentPasswordOutcome(api, key, vault, current,
    binding, outcome, readScope, () => true);
  assert.equal(saved?.expectedVersion, 1);
  assert.equal(result.version, 2);
  assert.equal(JSON.stringify(saved?.sealed).includes("owner@example.test"), false);
  assert.deepEqual(await openIncidentRecord(key, vault, id, 2, saved?.sealed), result.record);
  await assert.rejects(saveVerifiedIncidentPasswordOutcome(api, key, vault, current,
    binding, outcome, async () => [{ ...oldEntry, version: 3 }], () => true), /changed scope/);
  await assert.rejects(saveVerifiedIncidentPasswordOutcome(api, key, vault, current,
    binding, outcome, async () => [{ ...oldEntry, version: 2 }, { ...oldEntry, version: 2 }],
    () => true), /ambiguous/);
  assert.equal(writeCount, 1, "stale or ambiguous saved scope cannot write incident history");
});
test("unchanged or older revisions cannot alert again or rewrite owner progress", () => {
  const newer = { ...report, revision: 2 };
  const first = reconcileValidatedIncident(null, "personal-1", newer, [affected]);
  const read = changeIncidentInbox(first.record, { kind: "read" });
  const repeat = reconcileValidatedIncident(read, "personal-1", newer, [affected]);
  assert.equal(repeat.record, read);
  assert.deepEqual(repeat.alertKeys, []);
  assert.equal(reconcileValidatedIncident(read, "personal-1", report,
    [affected]).record, read);
  assert.throws(() => reconcileValidatedIncident(read, "personal-1",
    { ...newer, types: ["sessions"] }, [affected]), /revision changed/);
  assert.throws(() => reconcileValidatedIncident(read, "other-vault", report, [affected]), /scope/);
});

test("same-site notices keep inbox choices and source corrections separate", () => {
  const vault = "personal-1";
  const firstReport = { ...report, notice: "notice-a" };
  const secondReport = { ...report, notice: "notice-b" };
  const first = reconcileValidatedIncident(null, vault, firstReport, [affected]).record;
  const second = reconcileValidatedIncident(null, vault, secondReport, [affected]).record;
  const chosen = changeIncidentInbox(changeIncidentInbox(first,
    { kind: "dismiss" }), { kind: "remind", on: "2026-12-31" });
  const corrected = reconcileValidatedIncident(chosen, vault,
    { ...firstReport, revision: 2, types: ["credentials", "sessions"] }, [affected]);
  assert.equal(corrected.alertKeys.length, 1);
  assert.deepEqual(corrected.record.inbox, {
    read: true, dismissed: true, reminderOn: "2026-12-31", updated: true,
  });
  assert.deepEqual(corrected.record.sourceEvents.map((event: { kind: string }) => event.kind),
    ["reported", "corrected"]);
  assert.deepEqual(second.inbox, {
    read: false, dismissed: false, reminderOn: null, updated: false,
  });
  assert.deepEqual(second.sourceEvents.map((event: { kind: string }) => event.kind), ["reported"]);
  assert.equal(reconcileValidatedIncident(second, vault, secondReport, [affected]).record, second);
  assert.throws(() => reconcileValidatedIncident(second, vault,
    { ...firstReport, revision: 2 }, [affected]), /scope/);
});

test("a material correction preserves unaffected work and reopens only newly applicable steps", () => {
  const initial = reconcileValidatedIncident(null, "personal-1", report, [affected]).record;
  const password = actionId("change-password", affected.itemId);
  const activity = actionId("review-activity", affected.itemId);
  const saved = changeIncidentAction(initial, password,
    { state: "verified", evidence: "site-and-vault-confirmed", itemVersion: 1 });
  const done = changeIncidentAction(saved, activity,
    { state: "owner-reported", evidence: "owner-confirmed" });
  assert.equal(changeIncidentAction(done, activity,
    { state: "owner-reported", evidence: "owner-confirmed" }), done);
  assert.equal(incidentView(done, "personal-1", true).status, "completed");
  const dismissed = changeIncidentInbox(done, { kind: "dismiss" });
  const next = reconcileValidatedIncident(dismissed, "personal-1",
    { ...report, revision: 2, types: ["credentials", "sessions"] }, [affected]);
  assert.equal(next.alertKeys.length, 1);
  assert.equal(next.record.actions.find((step: { id: string }) => step.id === password).state, "verified");
  assert.equal(next.record.actions.find((step: { id: string }) => step.id === activity).state, "owner-reported");
  assert.equal(next.record.actions.find((step: { id: string }) =>
    step.id === actionId("review-sessions", affected.itemId)).state, "outstanding");
  assert.equal(incidentView(next.record, "personal-1", true).status, "updated");
  assert.equal(incidentView(next.record, "personal-1", true).outstanding, 1);
  assert.equal(reconcileValidatedIncident(next.record, "personal-1",
    { ...report, revision: 2, types: ["credentials", "sessions"] }, [affected]).alertKeys.length, 0);
});

test("a changed item revision reopens only its actions and a retraction retires advice", () => {
  const initial = reconcileValidatedIncident(null, "personal-1", report, [affected, reused]).record;
  const affectedPassword = actionId("change-password", affected.itemId);
  const reusedPassword = actionId("change-password", reused.itemId);
  const saved = changeIncidentAction(changeIncidentAction(initial, affectedPassword,
    { state: "verified", evidence: "site-and-vault-confirmed", itemVersion: 1 }),
  reusedPassword, { state: "verified", evidence: "site-and-vault-confirmed", itemVersion: 3 });
  const corrected = reconcileValidatedIncident(saved, "personal-1", { ...report, revision: 2 },
    [{ ...affected, itemVersion: 2 }, reused]).record;
  assert.equal(corrected.actions.find((step: { id: string }) => step.id === affectedPassword).state,
    "outstanding");
  assert.ok(corrected.history.some((step: { id: string; state: string; applicable: boolean }) =>
    step.id === affectedPassword && step.state === "verified" && !step.applicable));
  assert.equal(corrected.actions.find((step: { id: string }) => step.id === reusedPassword).state,
    "verified");
  assert.ok(incidentView(corrected, "personal-1", true).retiredActions.some(
    (step: { id: string; state: string }) => step.id === affectedPassword &&
      step.state === "verified"));
  const withdrawn = reconcileValidatedIncident(corrected, "personal-1",
    { ...report, revision: 3, state: "retracted", types: [] }, []).record;
  assert.equal(incidentView(withdrawn, "personal-1", true).status, "updated");
  assert.equal(incidentView(withdrawn, "personal-1", true).actions.length, 0);
  assert.ok(withdrawn.history.some((step: { id: string; state: string; applicable: boolean }) =>
    step.id === reusedPassword && step.state === "verified" && !step.applicable));
  assert.ok(incidentView(withdrawn, "personal-1", true).retiredActions.some(
    (step: { id: string; state: string }) => step.id === reusedPassword &&
      step.state === "verified"));
  assert.deepEqual(incidentView(withdrawn, "personal-1", false),
    { locked: true, notice: "openPass has a security notice to review." });
  assert.equal(incidentView(changeIncidentInbox(withdrawn, { kind: "read" }),
    "personal-1", true).status, "retracted");
});

test("source eligibility loss holds the case without erasing prior work or asserting retraction", () => {
  const initial = reconcileValidatedIncident(null, "personal-1", report, [affected]).record;
  const completed = changeIncidentAction(initial, actionId("change-password", affected.itemId),
    { state: "verified", evidence: "site-and-vault-confirmed", itemVersion: 1 });
  const observedAt = "2026-12-29T12:00:00.000Z";
  const held = holdIncidentSource(completed, "retired", observedAt, 2);
  assert.equal(incidentView(held, "personal-1", true).status, "source-on-hold");
  assert.equal(incidentView(held, "personal-1", true).sourceHold.reason, "retired");
  assert.equal(held.actions[0].state, "verified");
  assert.equal(held.report.state, "active", "retirement must not claim the breach was false");
  assert.equal(holdIncidentSource(held, "retired", "2026-12-30T12:00:00.000Z", 2), held);
  assert.equal(reconcileValidatedIncident(held, "personal-1", report, [affected]).record, held,
    "an older active revision cannot clear the hold");
  const restored = reconcileValidatedIncident(held, "personal-1",
    { ...report, revision: 3 }, [affected]);
  assert.equal(restored.record.sourceHold, null);
  assert.equal(restored.record.actions[0].state, "verified");
  assert.deepEqual(restored.alertKeys, []);
  assert.equal(incidentView(restored.record, "personal-1", true).status, "updated");
  assert.throws(() => holdIncidentSource(completed, "unknown", observedAt, 2), /source hold/);
});

test("protected source history records corrections and holds without claiming a complete legacy timeline", () => {
  const firstAt = "2026-12-28T12:00:00.000Z";
  const nextAt = "2026-12-29T12:00:00.000Z";
  const initial = reconcileValidatedIncident(null, "personal-1", report, [affected],
    { observedAt: firstAt }).record;
  assert.deepEqual(initial.sourceEvents.map((event: { kind: string }) => event.kind), ["reported"]);
  assert.equal(initial.sourceTimelineIncomplete, false);
  const correctedReport = { ...report, revision: 2, types: ["identity"] };
  const corrected = reconcileValidatedIncident(initial, "personal-1", correctedReport, [affected],
    { observedAt: nextAt }).record;
  assert.deepEqual(corrected.sourceEvents.map((event: { kind: string }) => event.kind),
    ["reported", "corrected"]);
  assert.deepEqual(corrected.sourceEvents[1].types, ["identity"]);
  assert.equal(reconcileValidatedIncident(corrected, "personal-1", correctedReport,
    [affected]).record, corrected, "a repeat must not append an event");
  const held = holdIncidentSource(corrected, "retired", "2026-12-30T12:00:00.000Z", 3);
  assert.equal(held.sourceEvents.at(-1).kind, "held");
  assert.equal(held.sourceEvents.at(-1).reason, "retired");
  assert.equal(holdIncidentSource(held, "retired", "2026-12-31T12:00:00.000Z", 3), held);
  const restored = reconcileValidatedIncident(held, "personal-1",
    { ...correctedReport, revision: 4 }, [affected],
    { observedAt: "2027-01-01T12:00:00.000Z" }).record;
  assert.equal(restored.sourceEvents.at(-1).kind, "restored");
  assert.equal(restored.sourceHold, null);
  assert.equal(incidentView(restored, "personal-1", false).sourceEvents, undefined);
  assert.equal(incidentView(restored, "other-vault", true), null);
  const legacy = { ...initial };
  delete legacy.sourceEvents;
  delete legacy.sourceTimelineIncomplete;
  checkIncidentRecord(legacy, "personal-1");
  const migrated = reconcileValidatedIncident(legacy, "personal-1", correctedReport, [affected]).record;
  assert.equal(migrated.sourceTimelineIncomplete, true);
  assert.deepEqual(migrated.sourceEvents.map((event: { kind: string }) => event.kind), ["corrected"]);
  assert.throws(() => checkIncidentRecord({ ...restored,
    sourceEvents: [{ ...restored.sourceEvents[0], password: "must-never-enter-history" },
      ...restored.sourceEvents.slice(1)] }, "personal-1"), /timeline/);
  assert.throws(() => checkIncidentRecord({ ...restored,
    sourceEvents: Array(17).fill(restored.sourceEvents[0]) }, "personal-1"), /timeline/);
  let rolling = initial;
  for (let revision = 2; revision <= 18; revision++) {
    rolling = reconcileValidatedIncident(rolling, "personal-1",
      { ...report, revision, types: revision % 2 ? ["credentials"] : ["identity"] },
      [affected], { observedAt: new Date(Date.UTC(2027, 0, revision)).toISOString() }).record;
  }
  assert.equal(rolling.sourceEvents.length, 16);
  assert.equal(rolling.sourceTimelineIncomplete, true);
  assert.equal(rolling.sourceEvents.at(-1).revision, 18);
  checkIncidentRecord(rolling, "personal-1");
});

test("external alert intents stay pending until an opaque provider receipt is recorded", () => {
  const vault = "personal-1";
  const firstToken = "11111111-1111-4111-8111-111111111111";
  const nextToken = "22222222-2222-4222-8222-222222222222";
  const target = "44444444-4444-4444-8444-444444444444";
  const otherTarget = "55555555-5555-4555-8555-555555555555";
  const at = "2026-12-29T12:00:00.000Z";
  const first = reconcileValidatedIncident(null, vault, report, [affected],
    { queueExternal: true, newToken: () => firstToken });
  assert.equal(first.record.plannedAlertKeys.length, 1);
  assert.deepEqual(pendingExternalAlerts(first.record, vault),
    [{ key: first.alertKeys[0], token: firstToken }]);
  assert.equal(first.record.externalDelivery[0].state, "pending");
  assert.equal(first.record.externalDelivery[0].receipt, null);
  assert.equal(first.record.externalDelivery[0].token.includes(report.host), false);
  assert.equal(genericIncidentAlert().includes(report.host), false);
  assert.throws(() => checkIncidentRecord({ ...first.record, externalDelivery: [
    { ...first.record.externalDelivery[0], target },
  ] }, vault), /delivery/);
  assert.throws(() => recordExternalAlertDelivery(first.record, first.alertKeys[0],
    firstToken, target, "receipt_123", at), /not claimed/);
  const claimed = claimExternalAlertDelivery(first.record, first.alertKeys[0],
    firstToken, target);
  assert.equal(claimed.externalDelivery[0].state, "claimed");
  assert.deepEqual(pendingExternalAlerts(claimed, vault), []);
  assert.deepEqual(retryableExternalAlerts(claimed, vault, target),
    [{ key: first.alertKeys[0], token: firstToken }]);
  assert.deepEqual(retryableExternalAlerts(claimed, vault, otherTarget), []);
  assert.equal(claimExternalAlertDelivery(claimed, first.alertKeys[0], firstToken, target), claimed);
  assert.throws(() => claimExternalAlertDelivery(claimed, first.alertKeys[0],
    nextToken, target), /not claimable/);
  assert.throws(() => claimExternalAlertDelivery(claimed, first.alertKeys[0],
    firstToken, otherTarget), /another target/);
  assert.throws(() => recordExternalAlertDelivery(claimed, first.alertKeys[0],
    firstToken, otherTarget, "receipt_123", at), /not claimed/);
  const delivered = recordExternalAlertDelivery(claimed, first.alertKeys[0],
    firstToken, target, "receipt_123", at);
  assert.equal(delivered.externalDelivery[0].state, "delivered");
  assert.equal(pendingExternalAlerts(delivered, vault).length, 0);
  assert.equal(recordExternalAlertDelivery(delivered, first.alertKeys[0],
    firstToken, target, "receipt_123", at), delivered);
  assert.throws(() => recordExternalAlertDelivery(delivered, first.alertKeys[0],
    firstToken, target, "receipt_456", at), /Conflicting/);
  assert.equal(reconcileValidatedIncident(delivered, vault, report, [affected],
    { queueExternal: true }).record, delivered);

  const corrected = reconcileValidatedIncident(delivered, vault,
    { ...report, revision: 2, types: ["credentials", "sessions"] }, [affected],
    { queueExternal: true, newToken: () => nextToken });
  assert.equal(corrected.record.externalDelivery.filter(
    (entry: { state: string }) => entry.state === "delivered").length, 1);
  assert.deepEqual(pendingExternalAlerts(corrected.record, vault),
    [{ key: corrected.alertKeys[0], token: nextToken }]);
  const correctedClaim = claimExternalAlertDelivery(corrected.record, corrected.alertKeys[0],
    nextToken, target);
  const held = holdIncidentSource(correctedClaim, "retired", at, 3);
  assert.equal(held.externalDelivery[1].state, "superseded");
  assert.equal(pendingExternalAlerts(held, vault).length, 0);
  assert.equal(retryableExternalAlerts(held, vault, target).length, 0);
  assert.throws(() => recordExternalAlertDelivery(held, corrected.alertKeys[0],
    nextToken, target, "receipt_789", at), /not claimed/);
});

test("manual findings and legacy planned keys never claim an external delivery", () => {
  const vault = "personal-1";
  const manual = reconcileValidatedIncident(null, vault, report, [affected]);
  assert.equal(manual.alertKeys.length, 1);
  assert.deepEqual(manual.record.externalDelivery, []);
  assert.deepEqual(pendingExternalAlerts(manual.record, vault), []);
  const legacy = { ...manual.record, alertedKeys: [...manual.record.plannedAlertKeys] };
  delete legacy.plannedAlertKeys;
  delete legacy.externalDelivery;
  checkIncidentRecord(legacy, vault);
  const second = { ...affected, itemId: "another-login" };
  const migrated = reconcileValidatedIncident(legacy, vault, report, [affected, second]);
  assert.deepEqual(migrated.record.plannedAlertKeys, manual.record.plannedAlertKeys);
  assert.deepEqual(migrated.record.externalDelivery, []);
  assert.equal("alertedKeys" in migrated.record, false);
  assert.throws(() => checkIncidentRecord({ ...manual.record,
    alertedKeys: manual.record.plannedAlertKeys }, vault), /history record/);
});

test("alert opt-in queues an already saved current finding once after unlock", () => {
  const vault = "personal-1";
  const token = "33333333-3333-4333-8333-333333333333";
  const manual = reconcileValidatedIncident(null, vault, report, [affected]).record;
  assert.equal(hasUnqueuedExternalAlerts(manual), true);
  const catchup = reconcileValidatedIncident(manual, vault, report, [affected],
    { queueExternal: true, newToken: () => token });
  assert.equal(hasUnqueuedExternalAlerts(catchup.record), false);
  assert.deepEqual(catchup.alertKeys, []);
  assert.deepEqual(pendingExternalAlerts(catchup.record, vault),
    [{ key: manual.plannedAlertKeys[0], token }]);
  assert.equal(reconcileValidatedIncident(catchup.record, vault, report, [affected],
    { queueExternal: true }).record, catchup.record);
  const legacy = { ...manual, alertedKeys: [...manual.plannedAlertKeys] };
  delete legacy.plannedAlertKeys;
  delete legacy.externalDelivery;
  assert.equal(pendingExternalAlerts(reconcileValidatedIncident(legacy, vault, report,
    [affected], { queueExternal: true, newToken: () => token }).record, vault).length, 1);
  assert.equal(hasUnqueuedExternalAlerts(holdIncidentSource(manual,
    "retired", "2026-12-28T12:00:00.000Z", 2)), false);
});

test("owner decisions never imply site acceptance or erase actual completion", () => {
  const initial = reconcileValidatedIncident(null, "personal-1", report, [affected]).record;
  const password = actionId("change-password", affected.itemId);
  const activity = actionId("review-activity", affected.itemId);
  assert.throws(() => changeIncidentAction(initial, password, { state: "owner-reported" }), /site/);
  assert.throws(() => changeIncidentAction(initial, activity,
    { state: "owner-reported" }), /owner confirmation/);
  assert.throws(() => changeIncidentAction(initial, password,
    { state: "verified", evidence: "site-and-vault-confirmed", itemVersion: 2 }), /revision/);
  assert.throws(() => changeIncidentAction(initial, activity,
    { state: "inapplicable", reason: "no" }), /Explain/);
  const pending = changeIncidentAction(initial, password, { state: "pending" });
  assert.equal(incidentView(pending, "personal-1", true).status, "in-progress");
  assert.equal(incidentView(pending, "personal-1", true).outstanding, 2);
  assert.throws(() => changeIncidentAction(pending, password, { state: "outstanding" }), /checked unchanged site/);
  assert.throws(() => changeIncidentAction(pending, password,
    { state: "inapplicable", reason: "The service account was retired." }), /checked unchanged site/);
  assert.throws(() => changeIncidentAction(pending, password,
    { state: "outstanding", evidence: "site-unchanged-confirmed", itemVersion: 2 }), /current item revision/);
  const retryable = changeIncidentAction(pending, password,
    { state: "outstanding", evidence: "site-unchanged-confirmed", itemVersion: 1 });
  assert.equal(retryable.actions[0].evidence, "site-unchanged-confirmed");
  const reasoned = changeIncidentAction(pending, activity,
    { state: "inapplicable", reason: "No service activity was reported." });
  assert.throws(() => changeIncidentAction(reasoned, activity,
    { state: "outstanding" }), /new scope/);
  const reminded = changeIncidentInbox(reasoned, { kind: "remind", on: "2027-01-10" });
  const dismissed = changeIncidentInbox(reminded, { kind: "dismiss" });
  assert.equal(incidentView(dismissed, "personal-1", true).status, "dismissed");
  assert.equal(incidentView(dismissed, "personal-1", true).resolved, 1);
  assert.equal(changeIncidentInbox(dismissed, { kind: "reopen" }).actions[1].state, "inapplicable");
  assert.throws(() => changeIncidentAction(reasoned, "unknown", { state: "pending" }), /Invalid/);
});

test("unmatched, malformed and cross-scope notices cannot create an actionable finding", () => {
  assert.deepEqual(reconcileValidatedIncident(null, "personal-1", report, []).alertKeys, []);
  assert.throws(() => reconcileValidatedIncident(null, "personal-1", report, [reused]), /affected/);
  for (const invalid of [
    { ...report, host: "example.test.evil.test/path" },
    { ...report, revision: 0 }, { ...report, types: ["unknown"] },
    { ...report, types: ["credentials", "credentials"] },
  ]) assert.throws(() => reconcileValidatedIncident(null, "personal-1", invalid, [affected]));
  for (const invalid of [
    { ...affected, origin: "http://example.test" },
    { ...affected, origin: "https://person@example.test" },
    { ...affected, origin: "https://other.test" },
    { ...affected, itemVersion: 0 },
    { ...affected, password: "must-never-enter-history" },
  ]) assert.throws(() => reconcileValidatedIncident(null, "personal-1", report, [invalid]));
  assert.throws(() => reconcileValidatedIncident(null, "personal-1", report,
    [affected, affected]), /Ambiguous/);
});

test("a changed saved-login scope keeps the source revision and alerts only a newly matched site", () => {
  const expanded = { ...report, coveredHosts: ["sub.example.test"] };
  const first = reconcileValidatedIncident(null, "personal-1", expanded, [affected]);
  const added = reconcileValidatedIncident(first.record, "personal-1", expanded,
    [affected, { ...affected, itemId: "login-3", itemVersion: 4 }]);
  assert.deepEqual(added.alertKeys, []);
  assert.equal(added.record.revision, first.record.revision);
  assert.equal(added.record.actions.filter((step: { kind: string; applicable: boolean }) =>
    step.kind === "change-password" && step.applicable).length, 2);
  const sub = { ...affected, itemId: "login-4", origin: "https://sub.example.test" };
  const newlyMatched = reconcileValidatedIncident(added.record, "personal-1", expanded,
    [affected, sub]);
  assert.equal(newlyMatched.alertKeys.length, 1);
  assert.equal(newlyMatched.record.revision, first.record.revision);
  assert.equal(incidentView(newlyMatched.record, "personal-1", true).status, "new");
  const correction = reconcileValidatedIncident(newlyMatched.record, "personal-1",
    { ...expanded, revision: 2, types: ["credentials", "sessions"] }, [affected, sub]);
  assert.equal(correction.alertKeys.length, 2);
  assert.equal(incidentView(correction.record, "personal-1", true).status, "updated");
  assert.deepEqual(reconcileValidatedIncident(correction.record, "personal-1",
    { ...expanded, revision: 2, types: ["credentials", "sessions"] }, [affected, sub]).alertKeys, []);
});

test("loss of the last saved-login match retires current advice without erasing owner work", () => {
  const identityReport = { ...report, types: ["credentials", "identity"] };
  const first = reconcileValidatedIncident(null, "personal-1", identityReport, [affected]).record;
  const done = changeIncidentAction(first, actionId("review-activity", affected.itemId),
    { state: "owner-reported", evidence: "owner-confirmed" });
  const lost = reconcileValidatedIncident(done, "personal-1", identityReport, []);
  assert.deepEqual(lost.alertKeys, []);
  assert.equal(lost.record.matches.length, 0);
  assert.equal(incidentView(lost.record, "personal-1", true).status, "no-current-match");
  assert.equal(incidentView(lost.record, "personal-1", true).actions.length, 0);
  assert.ok(incidentView(lost.record, "personal-1", true).retiredActions.some(
    (step: { state: string }) => step.state === "owner-reported"));
  assert.equal(reconcileValidatedIncident(lost.record, "personal-1", identityReport, []).record,
    lost.record, "an unchanged empty scope must not reopen advice");
  assert.deepEqual(incidentView(lost.record, "personal-1", false),
    { locked: true, notice: "openPass has a security notice to review." });
  assert.equal(incidentView(lost.record, "other-vault", true), null);
  const restored = reconcileValidatedIncident(lost.record, "personal-1", identityReport, [affected]).record;
  assert.equal(incidentView(restored, "personal-1", true).actions.length, first.actions.length);
  assert.equal(restored.actions.every((step: { state: string }) => step.state === "outstanding"),
    true, "prior work does not silently complete a newly matched account");
  assert.ok(restored.history.some((step: { state: string }) => step.state === "owner-reported"));
});

test("incident history is encrypted and bound to its vault, opaque ID and version", async () => {
  const { importVaultKey, sealIncidentRecord, openIncidentRecord, rekeyIncidentRecord } =
    await import(new URL("../../src/human-vault/web/crypto.mjs", import.meta.url).href);
  const vault = randomUUID();
  const id = randomUUID();
  const record = reconcileValidatedIncident(null, vault, report, [affected]).record;
  const key = await importVaultKey(randomBytes(32));
  const replacement = await importVaultKey(randomBytes(32));
  const sealed = await sealIncidentRecord(key, vault, id, 1, record);
  assert.equal(JSON.stringify(sealed).includes(report.host), false);
  assert.deepEqual(await openIncidentRecord(key, vault, id, 1, sealed), record);
  await assert.rejects(openIncidentRecord(key, randomUUID(), id, 1, sealed));
  await assert.rejects(openIncidentRecord(key, vault, randomUUID(), 1, sealed));
  await assert.rejects(openIncidentRecord(key, vault, id, 2, sealed));
  await assert.rejects(openIncidentRecord(key, vault, id, 1, { ...sealed, data: "AA" }));
  assert.throws(() => sealIncidentRecord(key, vault, id, 1,
    { ...record, matches: [{ ...affected, password: "must-not-persist" }] }));
  assert.throws(() => sealIncidentRecord(key, vault, id, 1,
    { ...record, history: Array(1000).fill({ ...record.actions[0], applicable: false }) }), /24 KiB/);
  const rekeyed = await rekeyIncidentRecord(key, replacement, vault, id, 1, sealed);
  assert.deepEqual(await openIncidentRecord(replacement, vault, id, 1, rekeyed), record);
  await assert.rejects(openIncidentRecord(key, vault, id, 1, rekeyed));
});

test("owner history loads only after unlock and saves inbox decisions with CAS", async () => {
  const { importVaultKey, sealIncidentRecord, openIncidentRecord } =
    await import(new URL("../../src/human-vault/web/crypto.mjs", import.meta.url).href);
  const { readOwnerIncidentHistory, decideOwnerIncidentInbox } =
    await import(new URL("../../src/human-vault/web/incident-history-client.mjs", import.meta.url).href);
  const vault = randomUUID();
  const id = randomUUID();
  const key = await importVaultKey(randomBytes(32));
  const record = reconcileValidatedIncident(null, vault, report, [affected]).record;
  const sealed = await sealIncidentRecord(key, vault, id, 1, record);
  let saved: { expectedVersion: number; sealed: unknown } | undefined;
  const api = async (_path: string, options?: { payload: { expectedVersion: number; sealed: unknown } }) => {
    if (!options) return [{ id, version: 1, sealed }];
    saved = options.payload;
    return { version: 2 };
  };
  const history = await readOwnerIncidentHistory(api, key, vault, () => true);
  assert.equal(history.length, 1);
  assert.equal(history[0].view.status, "new");
  const updated = await decideOwnerIncidentInbox(api, key, vault, history[0],
    { kind: "dismiss" }, () => true);
  assert.equal(saved?.expectedVersion, 1);
  assert.equal(updated.view.status, "dismissed");
  assert.deepEqual(await openIncidentRecord(key, vault, id, 2, saved?.sealed), updated.record);
  assert.equal(await readOwnerIncidentHistory(api, key, vault, () => false), undefined);
  let unlocked = true;
  const lateHistory = await readOwnerIncidentHistory(async () => {
    unlocked = false;
    return [{ id, version: 1, sealed }];
  }, key, vault, () => unlocked);
  assert.equal(lateHistory, undefined);
  assert.equal(await decideOwnerIncidentInbox(api, key, vault, history[0],
    { kind: "read" }, () => false), undefined);
  await assert.rejects(readOwnerIncidentHistory(api, key, randomUUID(), () => true));
});

test("manual response records only current external work under encrypted CAS", async () => {
  const { importVaultKey, openIncidentRecord } =
    await import(new URL("../../src/human-vault/web/crypto.mjs", import.meta.url).href);
  const { decideOwnerIncidentAction } =
    await import(new URL("../../src/human-vault/web/incident-history-client.mjs", import.meta.url).href);
  const vault = randomUUID();
  const id = randomUUID();
  const key = await importVaultKey(randomBytes(32));
  const record = reconcileValidatedIncident(null, vault,
    { ...report, types: ["credentials", "sessions"] }, [affected]).record;
  const current = { id, version: 1, record, view: incidentView(record, vault, true) };
  const scope = async () => [{ id: affected.itemId, version: affected.itemVersion,
    summary: { type: "login" } }];
  let saved: { expectedVersion: number; sealed: unknown } | undefined;
  const api = async (_path: string, options: { payload: { expectedVersion: number; sealed: unknown } }) => {
    saved = options.payload;
    return { version: 2 };
  };
  const done = await decideOwnerIncidentAction(api, key, vault, current,
    actionId("review-sessions", affected.itemId),
    { state: "owner-reported", evidence: "owner-confirmed" }, scope, () => true);
  assert.equal(saved?.expectedVersion, 1);
  assert.equal(JSON.stringify(saved?.sealed).includes(report.host), false);
  assert.deepEqual(await openIncidentRecord(key, vault, id, 2, saved?.sealed), done.record);
  assert.equal(done.view.status, "in-progress");
  assert.equal(done.view.outstanding, 2, "owner report does not credit the password change");
  saved = undefined;
  await assert.rejects(decideOwnerIncidentAction(api, key, vault, current,
    actionId("change-password", affected.itemId),
    { state: "owner-reported", evidence: "owner-confirmed" }, scope, () => true),
  /password change/);
  assert.equal(saved, undefined);
  await assert.rejects(decideOwnerIncidentAction(api, key, vault, current,
    actionId("review-sessions", affected.itemId),
    { state: "owner-reported", evidence: "owner-confirmed" },
    async () => [{ id: affected.itemId, version: 2, summary: { type: "login" } }],
    () => true), /Saved login changed/);
  assert.equal(saved, undefined, "a changed saved revision cannot write response progress");
  assert.equal(await decideOwnerIncidentAction(api, key, vault, current,
    actionId("review-sessions", affected.itemId),
    { state: "owner-reported", evidence: "owner-confirmed" }, scope, () => false), undefined);
  assert.equal(saved, undefined, "a locked vault cannot write response progress");
});

test("a lost manual-response reply preserves one action and requires a fresh history read", async () => {
  const { importVaultKey, openIncidentRecord, sealIncidentRecord } =
    await import(new URL("../../src/human-vault/web/crypto.mjs", import.meta.url).href);
  const { decideOwnerIncidentAction, readOwnerIncidentHistory } =
    await import(new URL("../../src/human-vault/web/incident-history-client.mjs", import.meta.url).href);
  const vault = randomUUID();
  const id = randomUUID();
  const key = await importVaultKey(randomBytes(32));
  const initial = reconcileValidatedIncident(null, vault,
    { ...report, types: ["sessions"] }, [affected]).record;
  let row = { id, version: 1, sealed: await sealIncidentRecord(key, vault, id, 1, initial) };
  let writes = 0;
  const api = async (_path: string, options?: { payload: { expectedVersion: number; sealed: typeof row.sealed } }) => {
    if (!options) return [row];
    if (options.payload.expectedVersion !== row.version) throw new Error("Version conflict");
    row = { id, version: row.version + 1, sealed: options.payload.sealed };
    writes++;
    return undefined; // The service accepted the write, but the reply was lost.
  };
  const scope = async () => [{ id: affected.itemId, version: affected.itemVersion,
    summary: { type: "login" } }];
  const current = (await readOwnerIncidentHistory(api, key, vault, () => true))[0];
  const action = actionId("review-sessions", affected.itemId);
  const update = { state: "owner-reported", evidence: "owner-confirmed" };
  await assert.rejects(decideOwnerIncidentAction(api, key, vault, current,
    action, update, scope, () => true), /version changed/);
  assert.equal(writes, 1);
  const refreshed = (await readOwnerIncidentHistory(api, key, vault, () => true))[0];
  assert.equal(refreshed.version, 2);
  assert.equal(refreshed.record.actions.find((step: { id: string }) => step.id === action)?.state,
    "owner-reported");
  assert.deepEqual(await openIncidentRecord(key, vault, id, 2, row.sealed), refreshed.record);
  assert.equal(JSON.stringify(row).includes(report.host), false);
  await assert.rejects(decideOwnerIncidentAction(api, key, vault, current,
    action, update, scope, () => true), /Version conflict/);
  assert.equal(await decideOwnerIncidentAction(api, key, vault, refreshed,
    action, update, scope, () => true), refreshed);
  assert.equal(writes, 1, "neither a stale retry nor an idempotent fresh retry writes twice");
});

test("external claim survives a lost reply and binds the receipt to one target", async () => {
  const { importVaultKey, sealIncidentRecord } =
    await import(new URL("../../src/human-vault/web/crypto.mjs", import.meta.url).href);
  const { claimOwnerExternalDelivery, readOwnerIncidentHistory, saveOwnerExternalDelivery } =
    await import(new URL("../../src/human-vault/web/incident-history-client.mjs", import.meta.url).href);
  const vault = randomUUID();
  const id = randomUUID();
  const key = await importVaultKey(randomBytes(32));
  const token = randomUUID();
  const target = randomUUID();
  const otherTarget = randomUUID();
  const planned = reconcileValidatedIncident(null, vault, report, [affected],
    { queueExternal: true, newToken: () => token }).record;
  let row = { id, version: 1, sealed: await sealIncidentRecord(key, vault, id, 1, planned) };
  let writes = 0;
  let loseClaimReply = true;
  const api = async (_path: string, options?: { payload: { expectedVersion: number; sealed: unknown } }) => {
    if (!options) return [row];
    assert.equal(options.payload.expectedVersion, row.version, "stale delivery cannot overwrite progress");
    writes++;
    row = { id, version: row.version + 1, sealed: options.payload.sealed };
    if (loseClaimReply) {
      loseClaimReply = false;
      return undefined;
    }
    return { version: row.version };
  };
  const current = (await readOwnerIncidentHistory(api, key, vault, () => true))[0];
  assert.equal(current.record.externalDelivery[0].state, "pending");
  const intent = { key: current.record.externalDelivery[0].key, token, target };
  await assert.rejects(claimOwnerExternalDelivery(api, key, vault, current, intent, () => true),
    /claim version/);
  const claimed = (await readOwnerIncidentHistory(api, key, vault, () => true))[0];
  assert.equal(claimed.version, 2);
  assert.equal(writes, 1);
  assert.equal(JSON.stringify(row).includes(target), false);
  assert.equal(JSON.stringify(row).includes(token), false);
  assert.equal((await readOwnerIncidentHistory(api, key, vault, () => true))[0]
    .record.externalDelivery[0].state, "claimed");
  assert.equal(await claimOwnerExternalDelivery(api, key, vault, claimed, intent, () => true), claimed);
  await assert.rejects(claimOwnerExternalDelivery(api, key, vault, current,
    { ...intent, target: otherTarget }, () => true), /stale delivery/);
  const receipt = { ...intent,
    receipt: "receipt_123", at: "2026-12-29T12:00:00.000Z" };
  const saved = await saveOwnerExternalDelivery(api, key, vault, claimed, receipt, () => true);
  assert.equal(saved.version, 3);
  assert.equal(writes, 2);
  assert.equal(JSON.stringify(row).includes(report.host), false);
  assert.equal(JSON.stringify(row).includes(token), false);
  assert.equal(JSON.stringify(row).includes(receipt.receipt), false);
  assert.equal((await readOwnerIncidentHistory(api, key, vault, () => true))[0]
    .record.externalDelivery[0].state, "delivered");
  assert.equal((await saveOwnerExternalDelivery(api, key, vault, saved, receipt, () => true)), saved);
  assert.equal(writes, 2);
  assert.equal(await saveOwnerExternalDelivery(api, key, vault, saved, receipt, () => false), undefined);
  await assert.rejects(saveOwnerExternalDelivery(api, key, vault, claimed, receipt, () => true),
    /stale delivery/);
  assert.equal(writes, 2);
});
