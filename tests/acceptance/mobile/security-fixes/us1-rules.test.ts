import assert from "node:assert/strict";
import test from "node:test";
import { materializeFindings } from "../../../../src/human-vault/mobile/security-fixes/finding.ts";
import { summarizeFindings } from "../../../../src/human-vault/mobile/security-fixes/security-summary.ts";
import { joinFindingScope } from "../../../../src/human-vault/mobile/security-fixes/finding-scope.ts";
import type { FindingScopeInput, ScopedFindingInput } from
  "../../../../src/human-vault/mobile/security-fixes/finding-scope.ts";

const template: ScopedFindingInput = {
  scopeRevision: 2, login: { vaultId: "personal", id: "a", revision: 1 },
  scan: { completeness: "complete", weak: "clear", reused: "clear", revision: 1,
    checkedAt: 100, lastSuccessfulAt: 100 },
  reports: [{ sourceId: "source", sourceRevision: 1, state: "clear" }],
  protection: { factor: "enabled", recovery: "ready", serviceRevision: 1 },
  continuation: { state: "unavailable", reason: "none" },
};

function row(id: string, categories: readonly string[], vaultId = "personal"): ScopedFindingInput {
  return { ...template, login: { vaultId, id, revision: 1 },
    scan: { ...template.scan, weak: categories.includes("weak") ? "finding" : "clear",
      reused: categories.includes("reused") ? "finding" : "clear" },
    reports: [{ sourceId: "source", sourceRevision: 1, incidentId: "incident",
      state: categories.includes("compromised") ? "confirmed" : "clear" }],
    protection: { factor: categories.includes("missingTwoFactor") ? "disabled" : "enabled",
      recovery: categories.includes("recoveryReadiness") ? "low" : "ready", serviceRevision: 1 },
  };
}

test("T004 counts six distinct affected logins across overlapping reasons", () => {
  const records = materializeFindings([
    row("a", ["compromised", "reused", "missingTwoFactor"]),
    row("b", ["reused", "weak"]),
    row("c", ["reused", "recoveryReadiness"]),
    row("d", ["reused"]),
    row("e", ["missingTwoFactor"]),
    row("f", ["recoveryReadiness"], "family"),
  ]);
  const summary = summarizeFindings(records, 2);
  assert.equal(summary.state, "findings");
  assert.equal(summary.eligible, 6);
  assert.equal(summary.affected, 6);
  assert.deepEqual(summary.counts, { compromised: 1, reused: 4, weak: 1,
    missingTwoFactor: 2, recoveryReadiness: 2 });
  assert.equal(summary.lastSuccessfulCheck, 100);
  assert.deepEqual(summary.rows.map(record => record.login.vaultId),
    ["personal", "personal", "personal", "personal", "personal", "family"]);
});

test("T004 incomplete checks preserve known findings and cannot produce all clear", () => {
  const prior = materializeFindings([row("a", ["weak"])]);
  const incomplete = materializeFindings([{ ...row("a", []), scan: {
    completeness: "incomplete", weak: "unknown", reused: "unknown", revision: 2,
    checkedAt: 200, lastSuccessfulAt: 100,
  } }], prior);
  const summary = summarizeFindings(incomplete, 2);
  assert.equal(summary.state, "findings");
  assert.equal(summary.affected, 1);
  assert.equal(summary.counts.weak, 1);
  assert.equal(summary.stale.weak, 1);
  assert.equal(summary.unknown.reused, 1);
  assert.equal(summary.lastSuccessfulCheck, 100);
  const noPrior = summarizeFindings(materializeFindings([{ ...row("a", []), scan: {
    completeness: "incomplete", weak: "unknown", reused: "unknown",
  } }]), 2);
  assert.equal(noPrior.state, "incomplete");
  assert.equal(noPrior.affected, 0);
});

test("T004 removing a vault removes rows and counts without crediting a fix", () => {
  const original = materializeFindings([row("a", ["weak"]),
    row("a", ["compromised"], "family")]);
  const reduced = materializeFindings([row("a", ["weak"])], original);
  assert.equal(summarizeFindings(original, 2).affected, 2);
  assert.equal(summarizeFindings(reduced, 2).affected, 1);
  assert.equal(summarizeFindings(reduced, 2).counts.compromised, 0);
  assert.equal(summarizeFindings(original, 3).state, "empty",
    "A retired scope cannot leak into a new review");
});

test("T004 unknown, held, external and unsupported stay separate from confirmed gaps", () => {
  const records = materializeFindings([{ ...row("a", []),
    reports: [{ sourceId: "source", sourceRevision: 2, state: "held" }],
    protection: { factor: "external", recovery: "external" },
  }, { ...row("b", []), reports: [],
    protection: { factor: "unsupported", recovery: "unknown" },
  }]);
  const summary = summarizeFindings(records, 2);
  assert.equal(summary.state, "incomplete");
  assert.equal(summary.affected, 0);
  assert.equal(summary.held.compromised, 1);
  assert.equal(summary.unknown.compromised, 1);
  assert.equal(summary.counts.missingTwoFactor, 0);
  assert.equal(summary.counts.recoveryReadiness, 0);
});

test("T004 drops ambiguous current identity instead of double counting", () => {
  const record = materializeFindings([row("a", ["weak"])])[0]!;
  const summary = summarizeFindings([record, { ...record }], 2);
  assert.equal(summary.eligible, 0);
  assert.equal(summary.affected, 0);
});

test("T004 current authorization and incomplete scan control the combined count", () => {
  const scope: FindingScopeInput = {
    scope: { revision: 8, vaults: [
      { id: "personal", unlocked: true, permitted: true },
      { id: "family", unlocked: true, permitted: true },
    ] },
    logins: [{ vaultId: "personal", id: "a", revision: 1 },
      { vaultId: "family", id: "b", revision: 1 }],
    scanSources: [{ vaultId: "personal", revision: 1 }, { vaultId: "family", revision: 1 }],
    scans: [{ login: { vaultId: "personal", id: "a", revision: 1 }, scopeRevision: 8,
      scanRevision: 1, completeness: "complete", weak: "finding", reused: "clear", checkedAt: 100 },
    { login: { vaultId: "family", id: "b", revision: 1 }, scopeRevision: 8,
      scanRevision: 1, completeness: "complete", weak: "finding", reused: "clear", checkedAt: 100 }],
    sources: [], matches: [], services: [], protections: [], recoveries: [],
    currentDeviceId: "phone", now: 100,
  };
  const first = materializeFindings(joinFindingScope(scope));
  assert.equal(summarizeFindings(first, 8).affected, 2);
  const current: FindingScopeInput = { ...scope,
    scope: { ...scope.scope, vaults: [scope.scope.vaults[0]!,
      { id: "family", unlocked: true, permitted: false }] },
    scanSources: [{ vaultId: "personal", revision: 2 }, scope.scanSources[1]!],
    scans: [{ ...scope.scans[0]!, scanRevision: 2, completeness: "incomplete",
      weak: "unknown", reused: "unknown", checkedAt: 200, lastSuccessfulAt: 100 },
      scope.scans[1]!],
  };
  const reduced = materializeFindings(joinFindingScope(current), first);
  const summary = summarizeFindings(reduced, 8);
  assert.equal(summary.eligible, 1);
  assert.equal(summary.affected, 1);
  assert.equal(summary.stale.weak, 1);
  assert.equal(summary.state, "findings");
  assert.equal(summary.rows.some(record => record.login.vaultId === "family"), false);
});
