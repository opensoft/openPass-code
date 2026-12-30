import assert from "node:assert/strict";
import { test } from "node:test";

const { accountAuditSessionBinding, accountHibpProgressMessage, checkAccountHibpProgress,
  advanceAccountHibpScheduledPolicy, clearAccountHibpProgress,
  creditHistoricalScheduledHibpScope, pendingScheduledHibpScope,
  currentScheduledPersonalHead,
  readAccountHibpProgress, reconcileAccountHibpProgress,
  recordAccountHibpScope, recoverScheduledAccountHibpProgress,
  startAccountHibpProgress } = await import(
  new URL("../../src/human-vault/web/account-hibp-progress.mjs", import.meta.url).href);
const { parseHibpCatalog } = await import(
  new URL("../../src/human-vault/web/hibp-catalog.mjs", import.meta.url).href);

const storage = () => {
  const rows = new Map<string, string>();
  return { getItem: (key: string) => rows.get(key) ?? null,
    setItem: (key: string, value: string) => { rows.set(key, value); },
    removeItem: (key: string) => { rows.delete(key); }, rows };
};
const startedAt = "2026-12-28T01:00:00.000Z";
const catalogAt = "2026-12-28T00:00:00.000Z";
const scopes = [{ kind: "personal", id: "p" }, { kind: "family", id: "f" },
  { kind: "employee", id: "studio" }];
const head = { present: true, current: true, writable: true, version: 2,
  digest: "a".repeat(43) };
const audit = { complete: true, at: "2026-12-28T01:01:00.000Z", catalogAt,
  coveredDomains: ["private.example"], findings: ["protected"] };
const catalog = parseHibpCatalog(JSON.stringify([{ Name: "Example", Title: "Example Service",
  Domain: "example.test", BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
  ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"], IsVerified: true,
  IsFabricated: false, IsSensitive: false, IsRetired: false, IsSpamList: false,
  IsMalware: false, IsStealerLog: false }]), Date.parse(catalogAt));
const currentCatalog = { readCatalog: async () => catalog,
  now: () => Date.parse("2026-12-28T01:02:00.000Z") };

test("account audit progress binds to the current account session and stores only navigation metadata", async () => {
  const store = storage();
  const session = { account: { tenant: "opensoft", subject: "brett" }, csrf: "session-one" };
  const binding = await accountAuditSessionBinding(session);
  const other = await accountAuditSessionBinding({ ...session, csrf: "session-two" });
  assert.notEqual(binding, other);
  startAccountHibpProgress(binding, scopes, startedAt, store);
  assert.match(accountHibpProgressMessage(readAccountHibpProgress(binding, store)), /0 of 3 scopes checked/);
  assert.equal(recordAccountHibpScope(binding, scopes[0], audit, head, store).recorded, true);
  assert.equal(recordAccountHibpScope(binding, scopes[1], audit, head, store).recorded, true);
  assert.match(accountHibpProgressMessage(readAccountHibpProgress(binding, store)), /2 of 3 scopes checked/);
  const raw = [...store.rows.values()].join("");
  for (const secret of ["private.example", "protected", "session-one", "brett", "opensoft", audit.at]) {
    assert.equal(raw.includes(secret), false, secret);
  }
  assert.equal(readAccountHibpProgress(other, store), null);
  assert.equal(store.rows.size, 0, "a changed sign-in retires the old progress");
  clearAccountHibpProgress(store);
});

test("incomplete, stale, or unavailable scoped audits stay pending", async () => {
  const store = storage();
  const binding = await accountAuditSessionBinding({ account: { tenant: "t", subject: "s" }, csrf: "one" });
  startAccountHibpProgress(binding, scopes, startedAt, store);
  assert.equal(recordAccountHibpScope(binding, scopes[0], { ...audit, at: catalogAt }, head, store).recorded, false);
  assert.equal(recordAccountHibpScope(binding, scopes[0], { ...audit, complete: false }, head, store).recorded, false);
  assert.equal(recordAccountHibpScope(binding, scopes[0], audit, { ...head, current: false }, store).recorded, false);
  assert.equal(recordAccountHibpScope(binding, scopes[0], audit, head, store).recorded, true);
  assert.equal(recordAccountHibpScope(binding, scopes[0], null, head, store).recorded, false);
  assert.equal(readAccountHibpProgress(binding, store).checked.length, 0);
  assert.equal(recordAccountHibpScope(binding, { kind: "shared", id: "outside" }, audit, head, store).recorded, false);
});

test("scheduled navigation binds pending scopes to the saved Personal policy version", async () => {
  const store = storage();
  const binding = await accountAuditSessionBinding({ account: { tenant: "t", subject: "s" }, csrf: "one" });
  const run = startAccountHibpProgress(binding, scopes, startedAt, store, 2);
  assert.equal(pendingScheduledHibpScope(binding, scopes[1], store), null,
    "a scheduled scope cannot start before Personal has a complete receipt");
  assert.equal(advanceAccountHibpScheduledPolicy(binding, run.startedAt, 2, 3, store)?.scheduledPolicyVersion, 3);
  assert.equal(pendingScheduledHibpScope(binding, scopes[1], store), null,
    "saving the policy alone does not credit Personal coverage");
  assert.equal(recordAccountHibpScope(binding, scopes[0], { ...audit, complete: false }, head, store).recorded, false);
  assert.equal(pendingScheduledHibpScope(binding, scopes[1], store), null,
    "an incomplete Personal receipt cannot start another scope");
  assert.equal(recordAccountHibpScope(binding, scopes[0], audit, head, store).recorded, true);
  assert.deepEqual(pendingScheduledHibpScope(binding, scopes[1], store),
    { version: 3, personalId: "p" });
  assert.equal(advanceAccountHibpScheduledPolicy(binding, run.startedAt, 2, 4, store), null,
    "a stale Personal response cannot change the write guard");
  assert.equal(recordAccountHibpScope(binding, scopes[1], { ...audit, complete: false }, head, store).recorded, false);
  assert.deepEqual(pendingScheduledHibpScope(binding, scopes[1], store),
    { version: 3, personalId: "p" });
  assert.equal(recordAccountHibpScope(binding, scopes[1], audit, head, store).recorded, true);
  assert.equal(pendingScheduledHibpScope(binding, scopes[1], store), null);
  assert.equal(pendingScheduledHibpScope(binding, { kind: "shared", id: "outside" }, store), null);
  assert.equal(recordAccountHibpScope(binding, scopes[0], null, head, store).recorded, false);
  assert.equal(pendingScheduledHibpScope(binding, scopes[2], store), null,
    "loss of Personal coverage stops later scheduled scopes");
  assert.equal([...store.rows.values()].join("").includes("private.example"), false);
});

test("a scheduled scope requires the current Personal coverage head", () => {
  assert.equal(currentScheduledPersonalHead(head, 2), true);
  for (const stale of [null, { ...head, present: false }, { ...head, current: false },
    { ...head, writable: false }, { ...head, version: 3 }, { ...head, digest: null }]) {
    assert.equal(currentScheduledPersonalHead(stale, 2), false);
  }
  assert.equal(currentScheduledPersonalHead(head, 0), false);
});

test("a later sign-in rebuilds only Personal progress from its encrypted receipt", async () => {
  const store = storage();
  const first = await accountAuditSessionBinding({ account: { tenant: "t", subject: "s" }, csrf: "first" });
  const second = await accountAuditSessionBinding({ account: { tenant: "t", subject: "s" }, csrf: "second" });
  const policy = { enabled: true, auditSchedule: "daily", lastAudit: audit };
  const now = Date.parse("2026-12-28T01:02:00.000Z");
  assert.equal(recoverScheduledAccountHibpProgress(first, scopes, policy, 2, head,
    catalog, now, store)?.checked.length, 1);
  recordAccountHibpScope(first, scopes[1], audit, head, store);
  assert.equal(readAccountHibpProgress(first, store).checked.length, 2);
  const resumed = recoverScheduledAccountHibpProgress(second, scopes, policy, 2, head,
    catalog, now, store);
  assert.deepEqual(resumed?.checked.map((scope: { kind: string }) => scope.kind), ["personal"],
    "another sign-in cannot inherit a prior tab's unchecked scope claims");
  assert.equal(resumed?.startedAt, audit.at);
  assert.equal(recoverScheduledAccountHibpProgress(second, scopes, policy, 2, head,
    catalog, now, store)?.checked.length, 1);
  recordAccountHibpScope(second, scopes[1], audit, head, store);
  assert.equal(recoverScheduledAccountHibpProgress(second, scopes, policy, 2, head,
    catalog, now, store)?.checked.length, 2, "a current same-session scope is retained");
  assert.deepEqual(recoverScheduledAccountHibpProgress(second,
    [...scopes, { kind: "shared", id: "new" }], policy, 2, head, catalog, now, store)
    ?.checked.map((scope: { kind: string }) => scope.kind), ["personal"],
  "a changed directory must re-enumerate every scope");
  assert.equal([...store.rows.values()].join("").includes("private.example"), false);
  for (const [invalidPolicy, invalidHead, invalidCatalog] of [
    [{ ...policy, enabled: false }, head, catalog],
    [{ ...policy, auditSchedule: "manual" }, head, catalog],
    [policy, { ...head, current: false }, catalog],
    [policy, head, { ...catalog, fetchedAt: "2026-12-28T01:00:00.000Z" }],
  ] as const) assert.equal(recoverScheduledAccountHibpProgress(second, scopes,
    invalidPolicy, 2, invalidHead, invalidCatalog, now, store), null);
});

test("an older scoped receipt cannot replace the resumed Personal catalog", async () => {
  const store = storage();
  const binding = await accountAuditSessionBinding({ account: { tenant: "t", subject: "s" }, csrf: "new" });
  startAccountHibpProgress(binding, scopes, audit.at, store, 2);
  recordAccountHibpScope(binding, scopes[0], audit, head, store);
  const prior = { ...audit, at: "2026-12-28T01:02:00.000Z",
    catalogAt: "2026-12-27T00:00:00.000Z" };
  assert.equal(creditHistoricalScheduledHibpScope(binding, scopes[1], prior, head, head, store).recorded, false);
  assert.deepEqual(readAccountHibpProgress(binding, store).checked.map((scope: { kind: string }) => scope.kind),
    ["personal"]);
  assert.equal(readAccountHibpProgress(binding, store).catalogAt, catalogAt);
  assert.deepEqual(pendingScheduledHibpScope(binding, scopes[1], store),
    { version: 2, personalId: "p" });
  assert.equal(creditHistoricalScheduledHibpScope(binding, scopes[1], audit, head, head, store).recorded, true);
  assert.equal(creditHistoricalScheduledHibpScope(binding, scopes[1], audit, head,
    { ...head, version: 3 }, store).recorded, false,
  "a changed Personal policy cannot re-credit an existing scoped receipt");
  assert.deepEqual(readAccountHibpProgress(binding, store).checked.map((scope: { kind: string }) => scope.kind),
    ["personal"]);
});

test("a different public catalog invalidates earlier scope progress", async () => {
  const store = storage();
  const binding = await accountAuditSessionBinding({ account: { tenant: "t", subject: "s" }, csrf: "one" });
  startAccountHibpProgress(binding, scopes, startedAt, store);
  recordAccountHibpScope(binding, scopes[0], audit, head, store);
  const later = { ...audit, at: "2026-12-28T01:03:00.000Z",
    catalogAt: "2026-12-28T01:02:00.000Z" };
  const result = recordAccountHibpScope(binding, scopes[1], later, head, store);
  assert.equal(result.catalogChanged, true);
  assert.deepEqual(result.run.checked.map((row: { kind: string }) => row.kind), ["family"]);
  assert.match(accountHibpProgressMessage(result.run), /1 of 3 scopes checked/);
  assert.match(accountHibpProgressMessage(result.run),
    /Personal coverage is pending\. Return to Personal and run a full audit/);
  assert.equal(pendingScheduledHibpScope(binding, scopes[2], store), null,
    "a later scheduled scope cannot continue before Personal is rechecked");
});

test("corrupt or duplicated progress fails closed", async () => {
  const store = storage();
  const binding = await accountAuditSessionBinding({ account: { tenant: "t", subject: "s" }, csrf: "one" });
  assert.throws(() => startAccountHibpProgress(binding, [scopes[0], scopes[0]], startedAt, store));
  startAccountHibpProgress(binding, scopes, startedAt, store);
  const key = [...store.rows.keys()][0]!;
  store.setItem(key, "{broken");
  assert.equal(readAccountHibpProgress(binding, store), null);
  assert.equal(store.rows.size, 0);
});

test("unavailable browser storage cannot interrupt sign-out or credit a scoped audit", async () => {
  const store = storage();
  const binding = await accountAuditSessionBinding({ account: { tenant: "t", subject: "s" }, csrf: "one" });
  startAccountHibpProgress(binding, scopes, startedAt, store);
  const failing = { getItem: store.getItem, setItem: () => { throw new Error("storage disabled"); },
    removeItem: store.removeItem };
  assert.deepEqual(recordAccountHibpScope(binding, scopes[0], audit, head, failing),
    { run: null, recorded: false, reason: "unavailable" });
  assert.equal(store.rows.size, 0);
  assert.doesNotThrow(() => clearAccountHibpProgress({ removeItem: () => {
    throw new Error("storage disabled");
  } }));
});

test("final foreground check re-enumerates scopes and rechecks every current head", async () => {
  const store = storage();
  const binding = await accountAuditSessionBinding({ account: { tenant: "t", subject: "s" }, csrf: "one" });
  const directory = { businesses: [{ id: "studio", employee: true, vaults: [] }],
    household: { vaults: [{ id: "f" }] }, shared: [] };
  const run = startAccountHibpProgress(binding, scopes, startedAt, store);
  assert.equal((await checkAccountHibpProgress(binding, {
    ...currentCatalog,
    readDirectory: async () => { throw new Error("should not read yet"); },
    readHead: async () => head, active: () => true,
  }, store)).reason, "not-checked");
  for (const scope of scopes) recordAccountHibpScope(binding, scope, audit, head, store);
  let directories = 0;
  const visited: string[] = [];
  const result = await checkAccountHibpProgress(binding, {
    ...currentCatalog,
    readDirectory: async () => { directories++; return directory; },
    readHead: async (scope: { kind: string; id: string }) => {
      visited.push(`${scope.kind}:${scope.id}`); return head;
    }, active: () => true,
  }, store);
  assert.deepEqual(result, { complete: true, inventoryChanged: false, pending: [], reason: "complete" });
  assert.equal(directories, 2);
  assert.deepEqual(visited.sort(), scopes.map((scope: { kind: string; id: string }) =>
    `${scope.kind}:${scope.id}`).sort());
  assert.deepEqual(reconcileAccountHibpProgress(readAccountHibpProgress(binding, store), directory,
    new Map(scopes.map((scope: { kind: string; id: string }) => [`${scope.kind}:${scope.id}`, head]))),
  { complete: true, inventoryChanged: false, pending: [] });
  assert.equal(run.checked.length, 0, "the original navigation snapshot is not mutated");
});

test("new scope, changed head, or interrupted finalization cannot produce completion", async () => {
  const store = storage();
  const binding = await accountAuditSessionBinding({ account: { tenant: "t", subject: "s" }, csrf: "one" });
  const directory = { businesses: [{ id: "studio", employee: true, vaults: [] }],
    household: { vaults: [{ id: "f" }] }, shared: [] };
  startAccountHibpProgress(binding, scopes, startedAt, store);
  for (const scope of scopes) recordAccountHibpScope(binding, scope, audit, head, store);
  const changed = await checkAccountHibpProgress(binding, {
    ...currentCatalog,
    readDirectory: async () => directory,
    readHead: async (scope: { kind: string }) => scope.kind === "family"
      ? { ...head, digest: "b".repeat(43) } : head,
    active: () => true,
  }, store);
  assert.equal(changed.complete, false);
  assert.deepEqual(changed.pending, [{ kind: "family", id: "f", reason: "changed" }]);
  let reads = 0;
  const added = await checkAccountHibpProgress(binding, {
    ...currentCatalog,
    readDirectory: async () => ++reads === 1 ? directory :
      { ...directory, shared: [{ id: "new" }] },
    readHead: async () => head, active: () => true,
  }, store);
  assert.equal(added.complete, false);
  assert.equal(added.inventoryChanged, true);
  assert.deepEqual(added.pending, [{ kind: "shared", id: "new", reason: "not-checked" }]);
  const interrupted = await checkAccountHibpProgress(binding, {
    ...currentCatalog,
    readDirectory: async () => directory,
    readHead: async () => { clearAccountHibpProgress(store); return head; },
    active: () => true,
  }, store);
  assert.equal(interrupted.reason, "interrupted");
  assert.equal(interrupted.complete, false);
  startAccountHibpProgress(binding, scopes, startedAt, store);
  for (const scope of scopes) recordAccountHibpScope(binding, scope, audit, head, store);
  const staleCatalog = await checkAccountHibpProgress(binding, {
    ...currentCatalog, now: () => Date.parse("2026-12-31T00:00:00.000Z"),
    readDirectory: async () => directory, readHead: async () => head, active: () => true,
  }, store);
  assert.equal(staleCatalog.reason, "catalog-changed");
  assert.equal(staleCatalog.complete, false);
});
