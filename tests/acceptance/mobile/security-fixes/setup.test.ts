import assert from "node:assert/strict";
import test from "node:test";
import { joinFindingScope } from "../../../../src/human-vault/mobile/security-fixes/finding-scope.ts";
import type { FindingScopeInput, ScopedLogin } from "../../../../src/human-vault/mobile/security-fixes/finding-scope.ts";

const personal = { vaultId: "personal", id: "same", revision: 2, serviceId: "service-a",
  password: "must-not-leave-scope" } as ScopedLogin & { password: string };
const family = { vaultId: "family", id: "same", revision: 1, serviceId: "service-a" };

const input: FindingScopeInput = {
  scope: { revision: 7, vaults: [
    { id: "personal", unlocked: true, permitted: true },
    { id: "family", unlocked: true, permitted: true },
    { id: "lab", unlocked: false, permitted: true },
    { id: "revoked", unlocked: true, permitted: false },
  ] },
  logins: [personal, family,
    { vaultId: "lab", id: "hidden", revision: 1 },
    { vaultId: "revoked", id: "hidden", revision: 1 },
    { vaultId: "personal", id: "archived", revision: 1, archived: true },
    { vaultId: "personal", id: "trashed", revision: 1, trashed: true },
    { vaultId: "family", id: "restricted", revision: 1, restricted: true }],
  scanSources: [{ vaultId: "personal", revision: 5 }, { vaultId: "family", revision: 2 }],
  scans: [
    { login: personal, scopeRevision: 7, scanRevision: 5, completeness: "complete",
      weak: "finding", reused: "clear", checkedAt: 300, lastSuccessfulAt: 300 },
    { login: family, scopeRevision: 7, scanRevision: 2, completeness: "complete",
      weak: "clear", reused: "finding", checkedAt: 310, lastSuccessfulAt: 310 },
  ],
  sources: [{ sourceId: "source-a", revision: 3, eligibility: "eligible" },
    { sourceId: "source-b", revision: 2, eligibility: "ineligible" }],
  matches: [
    { login: personal, sourceId: "source-a", sourceRevision: 3, incidentId: "incident-a",
      result: "confirmed" },
    { login: family, sourceId: "source-a", sourceRevision: 2, incidentId: "incident-old",
      result: "confirmed" },
    { login: personal, sourceId: "source-b", sourceRevision: 1, incidentId: "incident-held",
      result: "confirmed" },
  ],
  services: [{ serviceId: "service-a", revision: 4, twoFactorSupport: "supported" }],
  protections: [
    { login: personal, serviceId: "service-a", serviceRevision: 4,
      factor: "disabled", recovery: "missing" },
    { login: family, serviceId: "service-a", serviceRevision: 3,
      factor: "enabled", recovery: "ready" },
  ],
  recoveries: [
    { login: personal, operationId: "replacement-a", originalDeviceId: "phone-a",
      authorized: true, protectedStorage: true, trustedClock: true, expiresAt: 1000 },
    { login: family, operationId: "replacement-b", originalDeviceId: "phone-b",
      authorized: true, protectedStorage: true, trustedClock: true, expiresAt: 1000 },
  ],
  currentDeviceId: "phone-a",
  now: 500,
};

test("T001 joins only current permitted login, scan, source and service revisions", () => {
  const result = joinFindingScope(input);
  assert.equal(result.length, 2);
  assert.deepEqual(result.map(row => row.login), [
    { vaultId: "personal", id: "same", revision: 2 },
    { vaultId: "family", id: "same", revision: 1 },
  ], "Identical item IDs in different vaults are separate identities");
  assert.deepEqual(result.map(row => row.scopeRevision), [7, 7]);
  assert.deepEqual(result[0]?.scan, { revision: 5, completeness: "complete", weak: "finding", reused: "clear",
    checkedAt: 300, lastSuccessfulAt: 300 });
  assert.deepEqual(result[0]?.reports, [
    { sourceId: "source-a", sourceRevision: 3, incidentId: "incident-a", state: "confirmed" },
    { sourceId: "source-b", sourceRevision: 2, state: "held" },
  ]);
  assert.deepEqual(result[1]?.reports, [{ sourceId: "source-a", sourceRevision: 3, state: "unknown" }],
    "A report from a prior source revision cannot confirm a current match");
  assert.deepEqual(result[0]?.protection, { factor: "disabled", recovery: "unknown", serviceRevision: 4 },
    "Missing codes cannot be inferred while the factor is off");
  assert.deepEqual(result[1]?.protection, { factor: "unknown", recovery: "unknown", serviceRevision: 4 },
    "A stale service revision cannot confirm protection");
  assert.deepEqual(result[0]?.continuation, { state: "available", operationId: "replacement-a" });
  assert.deepEqual(result[1]?.continuation, { state: "unavailable", reason: "different-device" });
  assert.equal(JSON.stringify(result).includes("must-not-leave-scope"), false);
  assert.equal(JSON.stringify(result).includes("incident-held"), false,
    "An ineligible source cannot expose a stale incident reference");
});

test("T001 retires stale, duplicate and unauthorized evidence without merging record identities", () => {
  const stale = joinFindingScope({ ...input, scope: { ...input.scope, revision: 8 },
    scanSources: [{ vaultId: "personal", revision: 6 }, { vaultId: "family", revision: 2 }],
    services: [{ serviceId: "service-a", revision: 5, twoFactorSupport: "unknown" }],
    currentDeviceId: "phone-b", now: 1000 });
  assert.deepEqual(stale[0]?.scan, { completeness: "unknown", weak: "unknown", reused: "unknown" });
  assert.deepEqual(stale[0]?.protection, { factor: "unknown", recovery: "unknown" });
  assert.deepEqual(stale[0]?.continuation, { state: "unavailable", reason: "different-device" });
  assert.deepEqual(stale[1]?.continuation, { state: "unavailable", reason: "expired" });

  const scoped = joinFindingScope({ ...input, scope: { revision: 7, vaults: [
    { id: "personal", unlocked: false, permitted: true },
    { id: "family", unlocked: true, permitted: false },
  ] } });
  assert.deepEqual(scoped, [], "Lock and grant withdrawal remove every protected join");

  const duplicates = joinFindingScope({ ...input, logins: [...input.logins, { ...personal, revision: 3 }] });
  assert.deepEqual(duplicates.map(row => row.login), [{ vaultId: "family", id: "same", revision: 1 }],
    "Ambiguous revisions for one stable login cannot be selected by accident");
  const incomplete = joinFindingScope({ ...input, scans: [{ ...input.scans[0]!, completeness: "incomplete" },
    input.scans[1]!] });
  assert.deepEqual(incomplete[0]?.scan, { revision: 5, completeness: "incomplete", weak: "unknown", reused: "unknown",
    checkedAt: 300, lastSuccessfulAt: 300 }, "An incomplete scan cannot establish a fresh clear result");
});

test("T001 fails closed on conflicting permission or malformed current evidence", () => {
  const conflict = joinFindingScope({ ...input, scope: { ...input.scope, vaults: [
    ...input.scope.vaults, { id: "personal", unlocked: true, permitted: false },
  ] } });
  assert.deepEqual(conflict.map(row => row.login), [{ vaultId: "family", id: "same", revision: 1 }]);
  assert.deepEqual(joinFindingScope({ ...input, scope: { ...input.scope, revision: 0 } }), []);

  const invalid = joinFindingScope({ ...input,
    scanSources: [{ vaultId: "personal", revision: 0 }, input.scanSources[1]!],
    sources: [{ sourceId: "source-a", revision: 0, eligibility: "eligible" }, input.sources[1]!],
    services: [{ serviceId: "service-a", revision: 0, twoFactorSupport: "supported" }],
    recoveries: [{ ...input.recoveries[0]!, operationId: "" }, input.recoveries[1]!] });
  assert.deepEqual(invalid[0]?.scan, { completeness: "unknown", weak: "unknown", reused: "unknown" });
  assert.deepEqual(invalid[0]?.reports[0], { sourceId: "source-a", sourceRevision: null, state: "unknown" });
  assert.deepEqual(invalid[0]?.protection, { factor: "unknown", recovery: "unknown" });
  assert.deepEqual(invalid[0]?.continuation, { state: "unavailable", reason: "none" });

  const badTime = joinFindingScope({ ...input, scans: [
    { ...input.scans[0]!, lastSuccessfulAt: 301 }, input.scans[1]!,
  ] });
  assert.deepEqual(badTime[0]?.scan, { completeness: "unknown", weak: "unknown", reused: "unknown" },
    "A future successful check cannot be shown as current evidence");
});
