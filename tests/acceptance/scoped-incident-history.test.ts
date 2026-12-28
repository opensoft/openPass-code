import assert from "node:assert/strict";
import { randomUUID, type webcrypto } from "node:crypto";
import { test } from "node:test";
// @ts-expect-error Exercise the browser vault key and incident encryption contract.
import { createKey, sealIncidentRecord } from "../../src/human-vault/web/crypto.mjs";
// @ts-expect-error Exercise the browser company incident encryption contract.
import { employeeIncidentVault, sealWork, sealWorkIncident } from "../../src/human-vault/web/employee-crypto.mjs";
// @ts-expect-error Exercise the same response reducer as the unlocked browser.
import { changeIncidentInbox, reconcileValidatedIncident } from "../../src/human-vault/web/incident-response.mjs";
// @ts-expect-error Exercise the browser history clients without a DOM.
import { readEmployeeIncidentHistory, readEmployeeIncidentTimeline, readSharedIncidentHistory, readSharedIncidentTimeline } from "../../src/human-vault/web/scoped-incident-history.mjs";
import { employeeFixture } from "../fixtures/employee.ts";

const report = { source: "synthetic-source", notice: "notice-1", revision: 1,
  reportedOn: "2026-12-01", host: "example.test", state: "active", types: ["credentials"] };
const recordFor = (vault: string, item: string) => reconcileValidatedIncident(null, vault, report,
  [{ itemId: item, itemVersion: 1, origin: "https://example.test", relationship: "affected" }]).record;

test("shared and Family incident readers keep selected-vault ciphertext and item scope", async () => {
  const shared = randomUUID();
  const family = randomUUID();
  const item = randomUUID();
  const id = randomUUID();
  const { key: sharedKey } = await createKey(shared, "fixture shared passphrase");
  const { key: familyKey } = await createKey(family, "fixture family passphrase");
  const sharedCase = recordFor(shared, item);
  const familyCase = recordFor(family, item);
  const sharedRow = { id, item, version: 1,
    sealed: await sealIncidentRecord(sharedKey, shared, id, 1, sharedCase) };
  const familyRow = { id, item, version: 1,
    sealed: await sealIncidentRecord(familyKey, family, id, 1, familyCase) };
  const read = (row: typeof sharedRow, selected: string, key: webcrypto.CryptoKey) =>
    readSharedIncidentHistory(async () => [row], key, selected,
      "/v1/shared-vaults/" + selected, () => true);
  assert.equal((await read(sharedRow, shared, sharedKey))[0].view.report.host, "example.test");
  assert.equal((await read(familyRow, family, familyKey))[0].item, item);
  await assert.rejects(read(sharedRow, family, familyKey));
  await assert.rejects(read({ ...sharedRow, item: randomUUID() }, shared, sharedKey),
    /another item or vault/);
  let active = true;
  const stale = await readSharedIncidentHistory(async () => { active = false; return [sharedRow]; },
    sharedKey, shared, "/v1/shared-vaults/" + shared, () => active);
  assert.equal(stale, undefined);

  const updated = changeIncidentInbox(sharedCase, { kind: "read" });
  const currentRow = { ...sharedRow, version: 2,
    sealed: await sealIncidentRecord(sharedKey, shared, id, 2, updated) };
  const current = (await read(currentRow, shared, sharedKey))[0];
  const page = { revisions: [{ version: 1, sealed: sharedRow.sealed }], hasMore: false };
  const timeline = await readSharedIncidentTimeline(async () => page, sharedKey, shared,
    "/v1/shared-vaults/" + shared, current, () => true);
  assert.equal(timeline.complete, true);
  assert.equal(timeline.events.length, 1);
  await assert.rejects(readSharedIncidentTimeline(async () => ({ ...page,
    revisions: [{ version: 1, sealed: familyRow.sealed }] }), sharedKey, shared,
    "/v1/shared-vaults/" + shared, current, () => true));
  active = true;
  assert.equal(await readSharedIncidentTimeline(async () => { active = false; return page; }, sharedKey,
    shared, "/v1/shared-vaults/" + shared, current, () => active), undefined);

  const archive: Array<{ version: number; sealed: { iv: string; data: string } }> = [];
  for (let version = 1; version <= 55; version++) {
    archive.push({ version, sealed: await sealIncidentRecord(sharedKey, shared, id, version, sharedCase) });
  }
  const newest = (await read({ ...sharedRow, version: 56,
    sealed: await sealIncidentRecord(sharedKey, shared, id, 56, sharedCase) }, shared, sharedKey))[0];
  const paged = (rows: typeof archive) => async (path: string) => {
    const after = Number(path.split("/").at(-1));
    const remaining = rows.filter(row => row.version > after);
    return { revisions: remaining.slice(0, 50), hasMore: remaining.length > 50 };
  };
  const full = await readSharedIncidentTimeline(paged(archive), sharedKey, shared,
    "/v1/shared-vaults/" + shared, newest, () => true);
  assert.equal(full.complete, true);
  assert.equal(full.events.length, 1);
  const gap = await readSharedIncidentTimeline(paged(archive.filter(row => row.version !== 7)),
    sharedKey, shared, "/v1/shared-vaults/" + shared, newest, () => true);
  assert.equal(gap.complete, false);
});

test("Employee incident reader uses the current company grant and clears a stale response", async t => {
  const { signIn } = await employeeFixture(t);
  const studio = await signIn("alice", "studio");
  const other = await signIn("outside", "other");
  const descriptor = await studio.act("unlock");
  await other.act("unlock");
  const item = randomUUID();
  const id = randomUUID();
  await studio.act("save", { item, generation: 0,
    sealed: await sealWork(descriptor, item, 1, { title: "Fixture", website: "https://example.test",
      username: "fixture", password: "synthetic", attachment: null }) });
  const selected = (await studio.act("list")).items[0];
  const initial = recordFor(employeeIncidentVault(descriptor.scope, item), item);
  await studio.act("incidentwrite", { item, generation: selected.generation, case: id,
    expectedVersion: 0, expectedItemRevision: 1, audience: selected.audience,
    sealed: await sealWorkIncident(descriptor, item, id, 1, initial) });
  const changed = changeIncidentInbox(initial, { kind: "read" });
  await studio.act("incidentwrite", { item, generation: selected.generation, case: id,
    expectedVersion: 1, expectedItemRevision: 1, audience: selected.audience,
    sealed: await sealWorkIncident(descriptor, item, id, 2, changed) });
  const current = await readEmployeeIncidentHistory((action: string) => studio.act(action), descriptor.scope, () => true);
  assert.equal(current.length, 1);
  assert.equal(current[0].view.report.host, "example.test");
  const timeline = await readEmployeeIncidentTimeline((action: string, details: object) =>
    studio.act(action, details), descriptor.scope, current[0], () => true);
  assert.equal(timeline.complete, true);
  assert.equal(timeline.events.length, 1);
  assert.deepEqual(await readEmployeeIncidentHistory((action: string) => other.act(action), descriptor.scope, () => true), []);
  let active = true;
  const stale = await readEmployeeIncidentHistory(async (action: string) => {
    const response = await studio.act(action);
    active = false;
    return response;
  }, descriptor.scope, () => active);
  assert.equal(stale, undefined);
});
