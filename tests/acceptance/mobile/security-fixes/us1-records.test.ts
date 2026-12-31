import assert from "node:assert/strict";
import test from "node:test";
import { materializeFindings } from "../../../../src/human-vault/mobile/security-fixes/finding.ts";
import type { ScopedFindingInput } from "../../../../src/human-vault/mobile/security-fixes/finding-scope.ts";

const login = { vaultId: "personal", id: "login-a", revision: 3 };
const base: ScopedFindingInput = {
  scopeRevision: 7,
  login,
  scan: { completeness: "complete", weak: "finding", reused: "finding", revision: 2,
    checkedAt: 500, lastSuccessfulAt: 500 },
  reports: [{ sourceId: "breach-a", sourceRevision: 4, incidentId: "incident-a",
    state: "confirmed" }],
  protection: { factor: "disabled", recovery: "unknown", serviceRevision: 6 },
  continuation: { state: "unavailable", reason: "none" },
};

test("T003 binds one finding record to the current scope and login revision", () => {
  const record = materializeFindings([base])[0]!;
  assert.deepEqual(record.login, login);
  assert.equal(record.scopeRevision, 7);
  assert.equal(record.scanCompleteness, "complete");
  assert.equal(record.lastSuccessfulCheck, 500);
  assert.deepEqual(record.reasons, {
    compromised: { status: "finding", current: true, incidentIds: ["incident-a"] },
    reused: { status: "finding", current: true },
    weak: { status: "finding", current: true },
    missingTwoFactor: { status: "finding", current: true },
    recoveryReadiness: { status: "unknown", current: false },
  });
  assert.equal(JSON.stringify(record).includes("password"), false);
});

test("T003 retains earlier findings during an incomplete scan, then accepts a complete clear", () => {
  const earlier = materializeFindings([base]);
  const incomplete = materializeFindings([{ ...base, scan: {
    completeness: "incomplete", weak: "unknown", reused: "unknown",
    revision: 3, checkedAt: 600, lastSuccessfulAt: 500,
  }, reports: [{ sourceId: "breach-a", sourceRevision: 5, state: "held" }] }], earlier);
  assert.equal(incomplete[0]?.scanCompleteness, "incomplete");
  assert.deepEqual(incomplete[0]?.reasons.weak, { status: "finding", current: false });
  assert.deepEqual(incomplete[0]?.reasons.reused, { status: "finding", current: false });
  assert.deepEqual(incomplete[0]?.reasons.compromised, { status: "held", current: false,
    heldSourceIds: ["breach-a"] });
  assert.equal(incomplete[0]?.lastSuccessfulCheck, 500);

  const cleared = materializeFindings([{ ...base, scan: {
    completeness: "complete", weak: "clear", reused: "clear", revision: 4,
    checkedAt: 700, lastSuccessfulAt: 700,
  } }], incomplete);
  assert.deepEqual(cleared[0]?.reasons.weak, { status: "clear", current: true });
  assert.equal(cleared[0]?.lastSuccessfulCheck, 700);
});

test("T003 removes inaccessible identities immediately, even when the scan is incomplete", () => {
  const previous = materializeFindings([base]);
  assert.deepEqual(materializeFindings([], previous), []);
  const changedScope = materializeFindings([{ ...base, scopeRevision: 8, scan: {
    completeness: "incomplete", weak: "unknown", reused: "unknown",
  } }], previous);
  assert.deepEqual(changedScope[0]?.reasons.weak, { status: "unknown", current: false },
    "A new scope cannot inherit a prior finding without current evidence");
  const changedLogin = materializeFindings([{ ...base, login: { ...login, revision: 4 }, scan: {
    completeness: "incomplete", weak: "unknown", reused: "unknown",
  } }], previous);
  assert.deepEqual(changedLogin[0]?.reasons.weak, { status: "unknown", current: false },
    "A new login revision needs its own review");
});

test("T003 fails closed on duplicate current identities and ambiguous prior records", () => {
  assert.deepEqual(materializeFindings([base, { ...base }]), []);
  const prior = materializeFindings([base])[0]!;
  const incomplete = { ...base, scan: { completeness: "incomplete" as const,
    weak: "unknown" as const, reused: "unknown" as const } };
  const result = materializeFindings([incomplete], [prior, { ...prior }]);
  assert.deepEqual(result[0]?.reasons.weak, { status: "unknown", current: false });
});

test("T003 keeps unsupported, external and unknown protection distinct", () => {
  const unsupported = materializeFindings([{ ...base, protection: {
    factor: "unsupported", recovery: "unknown",
  } }])[0]!;
  const external = materializeFindings([{ ...base, protection: {
    factor: "external", recovery: "external",
  } }])[0]!;
  assert.equal(unsupported.reasons.missingTwoFactor.status, "unsupported");
  assert.equal(unsupported.reasons.recoveryReadiness.status, "unknown");
  assert.equal(external.reasons.missingTwoFactor.status, "external");
  assert.equal(external.reasons.recoveryReadiness.status, "external");
  const unproven = materializeFindings([{ ...base, protection: {
    factor: "disabled", recovery: "low",
  } }])[0]!;
  assert.equal(unproven.reasons.recoveryReadiness.status, "unknown",
    "A disabled factor cannot have a confirmed recovery readiness finding");
});

test("T003 retains every current incident while counting the login only once", () => {
  const record = materializeFindings([{ ...base, reports: [
    base.reports[0]!,
    { sourceId: "breach-b", sourceRevision: 2, incidentId: "incident-b", state: "confirmed" },
    { sourceId: "breach-c", sourceRevision: 7, state: "held" },
  ] }])[0]!;
  assert.deepEqual(record.reasons.compromised, { status: "finding", current: true,
    incidentIds: ["incident-a", "incident-b"], heldSourceIds: ["breach-c"] });
});
