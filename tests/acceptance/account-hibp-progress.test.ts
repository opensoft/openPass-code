import assert from "node:assert/strict";
import { test } from "node:test";

const { accountAuditSessionBinding, accountHibpProgressMessage, clearAccountHibpProgress,
  readAccountHibpProgress, recordAccountHibpScope, startAccountHibpProgress } = await import(
  new URL("../../src/human-vault/web/account-hibp-progress.mjs", import.meta.url).href);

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
