import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";

const { importVaultKey } = await import(new URL("../../src/human-vault/web/crypto.mjs", import.meta.url).href);
const { defaultBreachMonitoring } = await import(
  new URL("../../src/human-vault/web/breach-monitoring.mjs", import.meta.url).href);
const { runOptedInBreachCycle } = await import(
  new URL("../../src/human-vault/web/breach-monitoring-cycle.mjs", import.meta.url).href);

const now = Date.parse("2026-12-29T12:00:00.000Z");
const vaultId = "personal-1";
const origin = "https://openpass.example.test";
const notice = { Name: "Example", Title: "Example Service", Domain: "example.test",
  BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
  ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"],
  IsVerified: true, IsFabricated: false, IsSensitive: false,
  IsRetired: false, IsSpamList: false, IsMalware: false, IsStealerLog: false };
const entries = [{ id: "site-one", version: 1,
  summary: { type: "login", website: "https://example.test/login" } }];

function fixture() {
  const cached = new Map<string, Response>();
  const incidents = new Map<string, { id: string; version: number; sealed: unknown }>();
  let policyRow: { version: number; sealed: unknown } | undefined;
  let fetches = 0;
  let writes = 0;
  const storage = { open: async () => ({
    match: async (url: string) => cached.get(url)?.clone(),
    put: async (url: string, response: Response) => { cached.set(url, response.clone()); },
  }) };
  const fetcher = async (url: string, options: RequestInit) => {
    fetches++;
    assert.equal(url, "https://haveibeenpwned.com/api/v3/breaches");
    assert.equal(options.method, "GET");
    assert.equal(options.credentials, "omit");
    assert.equal(JSON.stringify(options).includes("example.test"), false);
    return new Response(JSON.stringify([notice]), { headers: { "content-type": "application/json" } });
  };
  const api = async (path: string, options?: { method: string;
    payload: { expectedVersion: number; sealed: unknown } }) => {
    if (path.endsWith("/breach-monitoring")) {
      assert.ok(options);
      assert.equal(options.payload.expectedVersion, policyRow?.version ?? 0);
      assert.equal(JSON.stringify(options).includes("weekly"), false);
      policyRow = { version: (policyRow?.version ?? 0) + 1, sealed: options.payload.sealed };
      writes++;
      return { version: policyRow.version };
    }
    assert.ok(path.includes("/incidents"));
    if (!options) return [...incidents.values()];
    const id = path.split("/").at(-1)!;
    const prior = incidents.get(id);
    assert.equal(options.payload.expectedVersion, prior?.version ?? 0);
    const version = (prior?.version ?? 0) + 1;
    incidents.set(id, { id, version, sealed: options.payload.sealed });
    writes++;
    return { version };
  };
  return { api, fetcher, storage, cached, incidents,
    fetches: () => fetches, writes: () => writes };
}

test("opted-in cycle refreshes daily but records a weekly full audit independently", async () => {
  const key = await importVaultKey(randomBytes(32));
  const f = fixture();
  let current = { version: 0, policy: { ...defaultBreachMonitoring(),
    enabled: true, auditSchedule: "weekly" } };
  const args = { api: f.api, key, vaultId, entries, active: () => true,
    recheck: async () => entries,
    fetcher: f.fetcher, storage: f.storage, origin,
    newId: () => "11111111-1111-4111-8111-111111111111" };
  const first = await runOptedInBreachCycle({ ...args, current, now });
  assert.equal(first.state, "complete");
  assert.equal(first.result.changed, 1);
  assert.equal(first.current.policy.lastCompleteAt, new Date(now).toISOString());
  assert.equal(f.fetches(), 1);
  assert.equal(f.incidents.size, 1);
  assert.equal(f.writes(), 2);
  current = first.current;
  const unchanged = await runOptedInBreachCycle({ ...args, current, now: now + 60_000 });
  assert.equal(unchanged.state, "current");
  assert.equal(f.fetches(), 1);
  const refreshed = await runOptedInBreachCycle({ ...args, current, now: now + 86_400_000 });
  assert.equal(refreshed.state, "matched");
  assert.equal(refreshed.result.changed, 0);
  assert.equal(f.fetches(), 2);
  assert.equal(f.writes(), 2);
  const held = await runOptedInBreachCycle({ ...args, current,
    fetcher: async () => new Response(JSON.stringify([{ ...notice, IsVerified: false }]), {
      headers: { "content-type": "application/json" },
    }), now: now + 2 * 86_400_000 });
  assert.equal(held.state, "incomplete");
  assert.equal(held.result.held, 1);
  assert.equal(held.result.changed, 1, "the earlier case records its source hold encrypted");
  assert.equal(f.writes(), 3);
});

test("off policy and lost access cannot fetch or write", async () => {
  const key = await importVaultKey(randomBytes(32));
  const f = fixture();
  const args = { api: f.api, key, vaultId, entries, recheck: async () => entries,
    fetcher: f.fetcher,
    storage: f.storage, origin, now };
  const off = await runOptedInBreachCycle({ ...args,
    current: { version: 0, policy: defaultBreachMonitoring() }, active: () => true });
  assert.equal(off.state, "off");
  const lost = await runOptedInBreachCycle({ ...args,
    current: { version: 0, policy: { ...defaultBreachMonitoring(), enabled: true } },
    active: () => false });
  assert.equal(lost, undefined);
  assert.equal(f.fetches(), 0);
  assert.equal(f.writes(), 0);
});

test("failed daily refresh retains the last public snapshot and encrypted audit state", async () => {
  const key = await importVaultKey(randomBytes(32));
  const f = fixture();
  const args = { api: f.api, key, vaultId, entries, active: () => true,
    recheck: async () => entries,
    storage: f.storage, origin, newId: () => "11111111-1111-4111-8111-111111111111" };
  const policy = { ...defaultBreachMonitoring(), enabled: true, auditSchedule: "weekly" };
  const first = await runOptedInBreachCycle({ ...args, current: { version: 0, policy },
    fetcher: f.fetcher, now });
  const cachedBefore = await Promise.all([...f.cached.values()].map(response => response.clone().text()));
  await assert.rejects(runOptedInBreachCycle({ ...args, current: first.current,
    fetcher: async () => { throw new Error("source unavailable"); }, now: now + 86_400_000 }));
  assert.deepEqual(await Promise.all([...f.cached.values()].map(response => response.clone().text())), cachedBefore);
  assert.equal(f.writes(), 2);
  assert.equal(first.current.policy.lastCompleteAt, new Date(now).toISOString());
});

test("future-dated public snapshot is replaced before matching", async () => {
  const key = await importVaultKey(randomBytes(32));
  const f = fixture();
  const args = { api: f.api, key, vaultId, entries, active: () => true,
    recheck: async () => entries,
    storage: f.storage, origin, fetcher: f.fetcher,
    newId: () => "11111111-1111-4111-8111-111111111111" };
  const policy = { ...defaultBreachMonitoring(), enabled: true, auditSchedule: "weekly" };
  const first = await runOptedInBreachCycle({ ...args, current: { version: 0, policy }, now });
  const address = [...f.cached.keys()][0]!;
  const snapshot = await f.cached.get(address)!.clone().json() as { fetchedAt: string };
  snapshot.fetchedAt = new Date(now + 60_000).toISOString();
  f.cached.set(address, new Response(JSON.stringify(snapshot)));
  const next = await runOptedInBreachCycle({ ...args, current: first.current, now });
  assert.equal(next.state, "matched");
  assert.equal(next.result.changed, 0);
  assert.equal(f.fetches(), 2, "future snapshot must not be reused for findings");
});

test("loss of unlock during the source fetch discards the reply before any write", async () => {
  const key = await importVaultKey(randomBytes(32));
  const f = fixture();
  let active = true;
  const result = await runOptedInBreachCycle({ api: f.api, key, vaultId, entries,
    recheck: async () => entries,
    current: { version: 0, policy: { ...defaultBreachMonitoring(), enabled: true } },
    active: () => active, fetcher: async (url: string, options: RequestInit) => {
      const response = await f.fetcher(url, options);
      active = false;
      return response;
    }, storage: f.storage, origin, now });
  assert.equal(result, undefined);
  assert.equal(f.cached.size, 0);
  assert.equal(f.writes(), 0);
});

test("scheduled audit does not record a complete cycle after the login scope grows", async () => {
  const key = await importVaultKey(randomBytes(32));
  const f = fixture();
  let scope = entries;
  await assert.rejects(runOptedInBreachCycle({ api: f.api, key, vaultId, entries,
    current: { version: 0, policy: { ...defaultBreachMonitoring(),
      enabled: true, auditSchedule: "daily" } },
    active: () => true, recheck: async () => scope,
    fetcher: async (url: string, options: RequestInit) => {
      scope = [...entries, { id: "new-site", version: 1,
        summary: { type: "login", website: "https://example.test/new" } }];
      return f.fetcher(url, options);
    }, storage: f.storage, origin, now,
  }), /Personal login scope changed during audit/);
  assert.equal(f.writes(), 0, "neither an incident nor a completed policy may be written");
});
