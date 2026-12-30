import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { openHumanVault } from "../../src/human-vault/store.ts";

const { createKey, openIncidentRecord, sealIncidentRecord } = await import(
  new URL("../../src/human-vault/web/crypto.mjs", import.meta.url).href);
const { reconcileValidatedIncident } = await import(
  new URL("../../src/human-vault/web/incident-response.mjs", import.meta.url).href);
const { readOwnerIncidentTimeline } = await import(
  new URL("../../src/human-vault/web/incident-history-client.mjs", import.meta.url).href);

test("incident writes archive encrypted prior versions atomically and page them by owner scope", async t => {
  const store = openHumanVault(":memory:");
  t.after(() => store.close());
  const actor = { issuer: "https://issuer.example.test", tenant: "qa", subject: "owner" };
  const peer = { ...actor, subject: "peer" };
  const vault = randomUUID();
  const incident = randomUUID();
  const { key, ...wrap } = await createKey(vault, "disposable incident archive passphrase");
  store.createVault(actor, vault, wrap, randomUUID());
  const match = { itemId: "login-1", itemVersion: 1, origin: "https://example.test",
    relationship: "affected" };
  let previous: Parameters<typeof reconcileValidatedIncident>[0] = null;
  for (let version = 1; version <= 55; version++) {
    const report = { source: "synthetic-source", notice: "one", revision: version,
      reportedOn: version % 2 ? "2026-12-01" : "2026-12-02", host: "example.test",
      state: "active", types: ["credentials"] };
    const { record } = reconcileValidatedIncident(previous, vault, report, [match]);
    store.writeIncidentHistory(actor, vault, incident, version - 1,
      await sealIncidentRecord(key, vault, incident, version, record), randomUUID());
    previous = record;
  }
  const first = store.readIncidentRevisions(actor, vault, incident, 0, 50, randomUUID());
  assert.equal(first.hasMore, true);
  assert.deepEqual(first.revisions.map(row => row.version), Array.from({ length: 50 }, (_, index) => index + 1));
  const second = store.readIncidentRevisions(actor, vault, incident, 50, 50, randomUUID());
  assert.equal(second.hasMore, false);
  assert.deepEqual(second.revisions.map(row => row.version), [51, 52, 53, 54]);
  const initial = await openIncidentRecord(key, vault, incident, 1, first.revisions[0]!.sealed);
  assert.equal(initial.report.revision, 1);
  assert.equal(initial.sourceEvents[0].kind, "reported");
  const latest = store.readIncidentHistory(actor, vault, randomUUID())[0];
  assert.ok(latest);
  assert.equal(latest.version, 55);
  const latestRecord = await openIncidentRecord(key, vault, incident, latest.version, latest.sealed);
  assert.equal(latestRecord.report.revision, 55);
  const current = { id: incident, version: latest.version, record: latestRecord };
  const api = async (path: string) => {
    const after = Number(path.split("/").at(-1));
    return store.readIncidentRevisions(actor, vault, incident, after, 50, randomUUID());
  };
  const timeline = await readOwnerIncidentTimeline(api, key, vault, current, () => true);
  assert.equal(timeline.complete, true);
  assert.deepEqual(timeline.events.map((event: { revision: number }) => event.revision),
    Array.from({ length: 55 }, (_, index) => index + 1));
  assert.equal(await readOwnerIncidentTimeline(api, key, vault, current, () => false), undefined);
  const incomplete = await readOwnerIncidentTimeline(async (path: string) => {
    const after = Number(path.split("/").at(-1));
    return { revisions: store.readIncidentRevisions(actor, vault, incident,
      Math.max(after, 24), 50, randomUUID()).revisions, hasMore: false };
  }, key, vault, current, () => true);
  assert.equal(incomplete.complete, false, "a pre-archive history must not appear complete");
  assert.equal(incomplete.events.at(-1)?.revision, 55);
  const migrated = await readOwnerIncidentTimeline(async () => ({ revisions: [], hasMore: false }),
    key, vault, { id: incident, version: 1, record: { ...initial, sourceTimelineIncomplete: true } },
    () => true);
  assert.equal(migrated.complete, false, "a migrated first record must retain its missing-history label");
  assert.throws(() => store.writeIncidentHistory(actor, vault, incident, 54, latest.sealed, randomUUID()));
  assert.equal(store.readIncidentRevisions(actor, vault, incident, 50, 50, randomUUID()).revisions.length, 4,
    "failed CAS must not append a revision");
  assert.throws(() => store.readIncidentRevisions(peer, vault, incident, 0, 50, randomUUID()));
  assert.throws(() => store.readIncidentRevisions(actor, vault, randomUUID(), 0, 50, randomUUID()));
});
