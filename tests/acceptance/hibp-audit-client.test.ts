import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";

const { importVaultKey } = await import(
  new URL("../../src/human-vault/web/crypto.mjs", import.meta.url).href);
const { runManualHibpAudit } = await import(
  new URL("../../src/human-vault/web/hibp-audit-client.mjs", import.meta.url).href);
const { readOwnerIncidentHistory } = await import(
  new URL("../../src/human-vault/web/incident-history-client.mjs", import.meta.url).href);

const now = Date.parse("2026-12-28T00:00:00Z");
const vaultId = "personal-1";
const origin = "https://openpass.example.test";
const breach = {
  Name: "Example", Title: "Example Service", Domain: "example.test",
  BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
  ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"],
  IsVerified: true, IsFabricated: false, IsSensitive: false,
  IsRetired: false, IsSpamList: false, IsMalware: false, IsStealerLog: false,
};

test("manual HIBP audit persists encrypted cases, reuses the snapshot and never sends a saved site", async () => {
  const key = await importVaultKey(randomBytes(32));
  const rows = new Map<string, { id: string; version: number; sealed: unknown }>();
  const cached = new Map<string, Response>();
  const storage = { open: async () => ({
    match: async (url: string) => cached.get(url)?.clone(),
    put: async (url: string, response: Response) => { cached.set(url, response.clone()); },
  }) };
  const calls: string[] = [];
  let latest = [breach];
  const api = async (path: string, options?: { method: string; payload: { expectedVersion: number; sealed: unknown } }) => {
    if (!options) return [...rows.values()];
    const id = path.split("/").at(-1)!;
    const previous = rows.get(id);
    assert.equal(options.payload.expectedVersion, previous?.version ?? 0);
    const version = (previous?.version ?? 0) + 1;
    rows.set(id, { id, version, sealed: options.payload.sealed });
    return { version };
  };
  const fetcher = async (url: string, options: RequestInit) => {
    calls.push(JSON.stringify([url, options]));
    return new Response(JSON.stringify(latest), { headers: { "content-type": "application/json" } });
  };
  const entries = [
    { id: "exact", version: 1, summary: { type: "login", website: "https://example.test/login" } },
    { id: "skipped", version: 1, summary: { type: "login", website: "http://example.test/" } },
    { id: "lookalike", version: 1, summary: { type: "login", website: "https://example.test.evil.test/" } },
  ];
  const args = { api, key, vaultId, entries, active: () => true, recheck: async () => entries,
    fetcher, storage, origin, now,
    newId: () => "11111111-1111-4111-8111-111111111111" };
  const first = await runManualHibpAudit(args);
  assert.deepEqual(first && [first.covered, first.skipped, first.changed, first.held], [2, 1, 1, 0]);
  assert.deepEqual(first?.coveredDomains, ["example.test", "example.test.evil.test"]);
  assert.equal(rows.size, 1);
  assert.equal(cached.size, 1);
  assert.equal(calls.length, 1);
  assert.equal(JSON.stringify(calls).includes("example.test"), false);
  assert.equal(JSON.stringify([...rows.values()]).includes("example.test"), false);
  const second = await runManualHibpAudit(args);
  assert.equal(second?.changed, 0);
  assert.equal(calls.length, 1);
  assert.equal(rows.size, 1);
  latest = [{ ...breach, IsRetired: true, ModifiedDate: "2025-03-05T11:22:33Z" }];
  const retired = await runManualHibpAudit({ ...args, now: now + 2 * 86_400_000 });
  assert.equal(retired?.changed, 1);
  assert.equal(retired?.held, 1);
  const held = await readOwnerIncidentHistory(api, key, vaultId, () => true);
  assert.equal(held[0].view.status, "source-on-hold");
  assert.equal(held[0].view.sourceHold.reason, "retired");
  assert.equal(held[0].record.actions.length, 2);
  assert.equal(JSON.stringify([...rows.values()]).includes("retired"), false);
  assert.equal((await runManualHibpAudit({ ...args, now: now + 2 * 86_400_000 }))?.changed, 0);
  latest = [{ ...breach, ModifiedDate: "2025-03-06T11:22:33Z" }];
  const restored = await runManualHibpAudit({ ...args, now: now + 4 * 86_400_000 });
  assert.equal(restored?.changed, 1);
  assert.equal(restored?.held, 0);
  assert.equal((await readOwnerIncidentHistory(api, key, vaultId, () => true))[0].view.sourceHold, null);
});

test("manual audit drops a result when vault access is lost before persistence", async () => {
  const key = await importVaultKey(randomBytes(32));
  let current = true;
  let writes = 0;
  const result = await runManualHibpAudit({
    api: async () => { writes++; return []; }, key, vaultId,
    entries: [{ id: "exact", version: 1,
      summary: { type: "login", website: "https://example.test/login" } }],
    active: () => current, recheck: async () => [],
    fetcher: async () => { current = false; return new Response(JSON.stringify([breach]), {
      headers: { "content-type": "application/json" },
    }); },
    storage: { open: async () => ({ match: async () => undefined, put: async () => {} }) }, origin, now,
  });
  assert.equal(result, undefined);
  assert.equal(writes, 0);
});

test("Personal audit cannot report completion when a login is added during catalog fetch", async () => {
  const key = await importVaultKey(randomBytes(32));
  const entries = [{ id: "first", version: 1,
    summary: { type: "login", website: "https://example.test/first" } }];
  let current = entries;
  let writes = 0;
  await assert.rejects(runManualHibpAudit({
    api: async (_path: string, options?: unknown) => {
      if (options) writes++;
      return [];
    }, key, vaultId, entries, active: () => true, recheck: async () => current,
    fetcher: async () => {
      current = [...entries, { id: "new", version: 1,
        summary: { type: "login", website: "https://example.test/new" } }];
      return new Response(JSON.stringify([breach]), { headers: { "content-type": "application/json" } });
    },
    storage: { open: async () => ({ match: async () => undefined, put: async () => {} }) }, origin, now,
  }), /Personal login scope changed during audit/);
  assert.equal(writes, 0, "a changed scope cannot write an incident or completed audit");
});

test("Personal audit cannot report completion when a login appears during incident persistence", async () => {
  const key = await importVaultKey(randomBytes(32));
  const entries = [{ id: "first", version: 1,
    summary: { type: "login", website: "https://example.test/first" } }];
  let current = entries;
  const rows = new Map<string, { id: string; version: number; sealed: unknown }>();
  const api = async (path: string, options?: { method: string;
    payload: { expectedVersion: number; sealed: unknown } }) => {
    if (!options) return [...rows.values()];
    const id = path.split("/").at(-1)!;
    rows.set(id, { id, version: 1, sealed: options.payload.sealed });
    current = [...entries, { id: "late", version: 1,
      summary: { type: "login", website: "https://example.test/late" } }];
    return { version: 1 };
  };
  await assert.rejects(runManualHibpAudit({ api, key, vaultId, entries,
    active: () => true, recheck: async () => current,
    fetcher: async () => new Response(JSON.stringify([breach]), {
      headers: { "content-type": "application/json" },
    }),
    storage: { open: async () => ({ match: async () => undefined, put: async () => {} }) },
    origin, now, newId: () => "11111111-1111-4111-8111-111111111111",
  }), /Personal login scope changed during audit/);
  assert.equal(rows.size, 1, "the partial encrypted case remains for retry, without an audit-complete result");
});
