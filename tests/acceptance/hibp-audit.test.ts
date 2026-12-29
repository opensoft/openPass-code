import assert from "node:assert/strict";
import { test } from "node:test";

const { parseHibpCatalog } = await import(
  new URL("../../src/human-vault/web/hibp-catalog.mjs", import.meta.url).href);
const { coveredHibpAuditDomains, inventoryHibpAuditScopes, planHibpAudit, scopedHibpAuditStatus } = await import(
  new URL("../../src/human-vault/web/hibp-audit.mjs", import.meta.url).href);
const { reconcileHibpAuditCoverage } = await import(
  new URL("../../src/human-vault/web/account-hibp-audit.mjs", import.meta.url).href);
const now = Date.parse("2026-12-28T00:00:00Z");
const vault = "personal-1";
const breach = (changes: Record<string, unknown> = {}) => ({
  Name: "Example", Title: "Example Service", Domain: "example.test", BreachDate: "2024-01-02",
  AddedDate: "2024-02-03T10:20:30Z", ModifiedDate: "2025-03-04T11:22:33Z",
  DataClasses: ["Passwords"], IsVerified: true, IsFabricated: false, IsSensitive: false,
  IsRetired: false, IsSpamList: false, IsMalware: false, IsStealerLog: false, ...changes,
});
const catalog = (rows: unknown[]) => parseHibpCatalog(JSON.stringify(rows), now);
const entries = [
  { id: "exact", version: 1, summary: { type: "login", website: "https://example.test/login" } },
  { id: "lookalike", version: 1, summary: { type: "login", website: "https://example.test.evil.test/" } },
  { id: "archived", version: 1, archived: true,
    summary: { type: "login", website: "https://example.test/" } },
];

test("full-audit inventory includes every currently authorized scope without login details", () => {
  const directory = { household: { vaults: [{ id: "family-vault", role: "owner" }] },
    businesses: [
      { id: "studio", employee: true, vaults: [{ id: "studio-shared", role: "editor" }] },
      { id: "other", employee: true, vaults: [{ id: "other-shared", role: "viewer" }] },
      { id: "unassigned", vaults: [] },
    ],
    shared: [{ id: "independent", role: "viewer", website: "https://example.test/private",
      username: "account@example.test" }, { id: "studio-shared", role: "editor" }] };
  assert.deepEqual(inventoryHibpAuditScopes(directory, "personal-vault"), [
    { kind: "personal", id: "personal-vault" },
    { kind: "family", id: "family-vault" },
    { kind: "employee", id: "studio" },
    { kind: "shared", id: "studio-shared" },
    { kind: "employee", id: "other" },
    { kind: "shared", id: "other-shared" },
    { kind: "shared", id: "independent" },
  ]);
  assert.deepEqual(inventoryHibpAuditScopes({ businesses: [], shared: [] }, "personal-vault"),
    [{ kind: "personal", id: "personal-vault" }]);
  assert.deepEqual(inventoryHibpAuditScopes({ businesses: [], shared: [{ id: "same-id" }] }, "same-id"), [
    { kind: "personal", id: "same-id" }, { kind: "shared", id: "same-id" },
  ]);
  assert.throws(() => inventoryHibpAuditScopes({ businesses: [], shared: [{}] }, "personal-vault"));
  assert.throws(() => inventoryHibpAuditScopes({ businesses: [] }, "personal-vault"));
  assert.throws(() => inventoryHibpAuditScopes({ businesses: [{ id: "studio", employee: "true",
    vaults: [] }], shared: [] }, "personal-vault"));
  assert.equal(JSON.stringify(inventoryHibpAuditScopes(directory, "personal-vault")).includes("example.test"), false);
});

test("account-wide reconciliation needs each decrypted receipt and stable current head", () => {
  const before = { household: { vaults: [{ id: "family" }] },
    businesses: [{ id: "studio", employee: true, vaults: [] },
      { id: "lab", employee: true, vaults: [] }],
    shared: [{ id: "independent" }] };
  const catalogAt = "2026-12-28T00:00:00.000Z";
  const startedAt = "2026-12-28T01:00:00.000Z";
  const audit = { complete: true, at: "2026-12-28T01:01:00.000Z", catalogAt,
    coveredDomains: ["private.example"] };
  const head = { present: true, current: true, writable: true, version: 2,
    digest: "opaque-inventory" };
  const outcomes = [
    { kind: "personal", id: "personal", audit, head, finalHead: { ...head } },
    { kind: "family", id: "family", audit, head, finalHead: { ...head } },
    { kind: "shared", id: "independent", audit, head, finalHead: { ...head } },
    { kind: "employee", id: "studio", audit, head, finalHead: { ...head } },
    { kind: "employee", id: "lab", audit, head, finalHead: { ...head } },
  ];
  const input = { before, after: before, personalId: "personal", outcomes, catalogAt, startedAt };
  assert.deepEqual(reconcileHibpAuditCoverage(input),
    { complete: true, inventoryChanged: false, pending: [] });
  const refreshedAt = "2026-12-28T01:00:30.000Z";
  const refreshed = outcomes.map(row => ({ ...row, audit: { ...audit, catalogAt: refreshedAt } }));
  assert.equal(reconcileHibpAuditCoverage({ ...input, catalogAt: refreshedAt,
    outcomes: refreshed }).complete, true);
  assert.equal(JSON.stringify(reconcileHibpAuditCoverage(input)).includes("private.example"), false);
  assert.deepEqual(reconcileHibpAuditCoverage({ ...input, outcomes: outcomes.slice(0, 4) }).pending,
    [{ kind: "employee", id: "lab", reason: "not-checked" }]);
  const withHead = (index: number, change: object) => outcomes.map((row, i) =>
    i === index ? { ...row, ...change } : row);
  assert.deepEqual(reconcileHibpAuditCoverage({ ...input,
    outcomes: withHead(1, { finalHead: { ...head, digest: "changed-membership" } }) }).pending,
  [{ kind: "family", id: "family", reason: "changed" }]);
  assert.deepEqual(reconcileHibpAuditCoverage({ ...input,
    outcomes: withHead(2, { finalHead: { ...head, current: false } }) }).pending,
  [{ kind: "shared", id: "independent", reason: "changed" }]);
  assert.deepEqual(reconcileHibpAuditCoverage({ ...input,
    outcomes: withHead(3, { audit: { ...audit, complete: false } }) }).pending,
  [{ kind: "employee", id: "studio", reason: "incomplete" }]);
  assert.deepEqual(reconcileHibpAuditCoverage({ ...input,
    outcomes: withHead(4, { finalHead: { ...head, writable: false } }) }).pending,
  [{ kind: "employee", id: "lab", reason: "changed" }]);
  assert.deepEqual(reconcileHibpAuditCoverage({ ...input,
    outcomes: withHead(0, { finalHead: { ...head, current: false } }) }).pending,
  [{ kind: "personal", id: "personal", reason: "changed" }]);
  const added = { ...before, shared: [...before.shared, { id: "new-vault" }] };
  assert.deepEqual(reconcileHibpAuditCoverage({ ...input, after: added }), {
    complete: false, inventoryChanged: true,
    pending: [{ kind: "shared", id: "new-vault", reason: "not-checked" }],
  });
  const removed = { ...before, shared: [] };
  assert.deepEqual(reconcileHibpAuditCoverage({ ...input, after: removed }), {
    complete: false, inventoryChanged: true, pending: [],
  });
  assert.deepEqual(reconcileHibpAuditCoverage({ ...input,
    outcomes: withHead(0, { audit: { ...audit, at: "2026-12-28T00:30:00.000Z" } }) }).pending,
  [{ kind: "personal", id: "personal", reason: "incomplete" }]);
  assert.throws(() => reconcileHibpAuditCoverage({ ...input, outcomes: [...outcomes, outcomes[0]] }));
});

test("scoped audit status distinguishes complete, partial, and unavailable coverage", () => {
  assert.deepEqual(coveredHibpAuditDomains([
    { summary: { type: "login", website: "https://a.b.test" } },
    { summary: { type: "login", website: "https://a-b.test" } },
    { summary: { type: "login", website: "https://a.b.test/again" } },
  ]), ["a-b.test", "a.b.test"]);
  const fetchedAt = "2026-12-28T00:00:00.000Z";
  const complete = scopedHibpAuditStatus({ covered: 1, skipped: 0, held: 0,
    changed: 1, total: 1, fetchedAt, coveredDomains: ["example.test"] }, "company");
  assert.match(complete, /Full audit complete.*1 eligible login in this company/s);
  assert.match(complete, /1 encrypted incident updates saved.*Catalog fetched 2026-12-28/s);
  assert.match(complete, /Covered domains: example\.test/);
  const noMatch = scopedHibpAuditStatus({ covered: 1, skipped: 0, held: 0,
    changed: 0, total: 0, fetchedAt }, "vault");
  assert.match(noMatch, /No matching reports in this checked scope/);
  const partial = scopedHibpAuditStatus({ covered: 1, skipped: 2, held: 1,
    changed: 0, total: 1, fetchedAt }, "vault");
  assert.match(partial, /Audit incomplete\. No all-clear is available/);
  assert.match(partial, /2 skipped and 1 source check held/);
  assert.doesNotMatch(partial, /No matching reports/);
  assert.throws(() => scopedHibpAuditStatus({ covered: 2, skipped: 0, held: 0,
    changed: 0, total: 0, fetchedAt, coveredDomains: ["example.test", "example.test"] }, "vault"));
  assert.match(scopedHibpAuditStatus({ covered: 0, skipped: 1, held: 0,
    changed: 0, total: 0 }, "company"), /No eligible writable logins.*1 skipped/s);
  assert.match(scopedHibpAuditStatus({ covered: 0, skipped: 0, held: 0,
    changed: 0, total: 0 }, "vault"), /No saved logins are available/);
});

test("HIBP audit plans private exact-site cases once and tracks source corrections", () => {
  const first = planHibpAudit(catalog([breach()]), entries, [], vault, now);
  assert.equal(first.changes.length, 1);
  assert.equal(first.changes[0].alertKeys.length, 1);
  assert.deepEqual(first.changes[0].record.matches.map((match: { itemId: string }) => match.itemId), ["exact"]);
  assert.equal(first.changes[0].record.report.types[0], "credentials");
  assert.equal(planHibpAudit(catalog([breach()]), entries, [first.changes[0].record], vault, now)
    .changes.length, 0);

  const added = [...entries, { id: "second", version: 1,
    summary: { type: "login", website: "https://example.test/other" } }];
  const scoped = planHibpAudit(catalog([breach()]), added, [first.changes[0].record], vault, now);
  assert.equal(scoped.changes.length, 1);
  assert.deepEqual(scoped.changes[0].alertKeys, []);
  const corrected = planHibpAudit(catalog([breach({ ModifiedDate: "2025-03-05T11:22:33Z",
    DataClasses: ["Email addresses"] })]), added, [scoped.changes[0].record], vault, now);
  assert.equal(corrected.changes.length, 1);
  assert.equal(corrected.changes[0].record.report.types[0], "identity");
  assert.equal(corrected.changes[0].alertKeys.length, 1);
});

test("HIBP audit holds withdrawn or missing source records and refuses stale snapshots", () => {
  const first = planHibpAudit(catalog([breach()]), entries, [], vault, now).changes[0].record;
  const retired = planHibpAudit(catalog([breach({ IsRetired: true,
    ModifiedDate: "2025-03-05T11:22:33Z" })]), entries, [first], vault, now);
  assert.equal(retired.changes.length, 1);
  assert.equal(retired.changes[0].record.sourceHold.reason, "retired");
  assert.equal(retired.changes[0].record.report.state, "active");
  assert.equal(retired.changes[0].record.actions.length, first.actions.length);
  assert.deepEqual(retired.changes[0].alertKeys, []);
  assert.deepEqual(retired.held, [{ identity: first.identity, reason: "retired" }]);
  assert.equal(planHibpAudit(catalog([breach({ IsRetired: true,
    ModifiedDate: "2025-03-05T11:22:33Z" })]), entries,
  [retired.changes[0].record], vault, now).changes.length, 0);
  const stale = planHibpAudit(catalog([breach()]), entries,
    [retired.changes[0].record], vault, now);
  assert.equal(stale.changes.length, 0, "older source revision cannot reactivate a held case");
  assert.deepEqual(stale.held, [{ identity: first.identity, reason: "retired" }],
    "an older revision cannot turn a still-held case into a complete audit");
  const restored = planHibpAudit(catalog([breach({
    ModifiedDate: "2025-03-06T11:22:33Z",
  })]), entries, [retired.changes[0].record], vault, now);
  assert.equal(restored.changes[0].record.sourceHold, null);
  assert.deepEqual(restored.changes[0].alertKeys, []);
  const uncertain = planHibpAudit(catalog([breach({ IsVerified: false })]), entries, [], vault, now);
  assert.deepEqual(uncertain.changes, []);
  assert.deepEqual(uncertain.held, [{ identity: first.identity, reason: "unverified" }]);
  const missing = planHibpAudit(catalog([breach({ Name: "Another", Domain: "another.test" })]),
    entries, [first], vault, now);
  assert.equal(missing.changes[0].record.sourceHold.reason, "missing-from-full-catalog");
  assert.equal(missing.changes[0].record.actions.length, first.actions.length);
  assert.deepEqual(missing.held, [{ identity: first.identity, reason: "missing-from-full-catalog" }]);
  assert.throws(() => planHibpAudit(catalog([breach()]), entries, [], vault,
    now + 48 * 60 * 60 * 1000));
  assert.throws(() => planHibpAudit(catalog([breach()]), entries, [first], "another-vault", now));
});

test("an opted-in audit queues one private delivery, while a manual-only audit stays local", () => {
  const token = "11111111-1111-4111-8111-111111111111";
  const manual = planHibpAudit(catalog([breach()]), entries, [], vault, now)
    .changes[0].record;
  assert.deepEqual(manual.externalDelivery ?? [], []);
  const optedIn = planHibpAudit(catalog([breach()]), entries, [manual], vault, now,
    { queueExternal: true, newToken: () => token });
  assert.equal(optedIn.changes.length, 1);
  assert.deepEqual(optedIn.changes[0].record.externalDelivery.map((row: { state: string; token: string }) =>
    [row.state, row.token]), [["pending", token]]);
  assert.equal(planHibpAudit(catalog([breach()]), entries,
    [optedIn.changes[0].record], vault, now,
    { queueExternal: true, newToken: () => { throw new Error("duplicate alert"); } }).changes.length, 0);
});
