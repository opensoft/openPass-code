import assert from "node:assert/strict";
import { randomUUID, type webcrypto } from "node:crypto";
import { test } from "node:test";
// @ts-expect-error Exercise the browser vault key and incident encryption contract.
import { createKey, sealIncidentRecord } from "../../src/human-vault/web/crypto.mjs";
// @ts-expect-error Exercise the browser company incident encryption contract.
import { employeeIncidentVault, sealWork, sealWorkIncident } from "../../src/human-vault/web/employee-crypto.mjs";
// @ts-expect-error Exercise the same response reducer as the unlocked browser.
import { reconcileValidatedIncident } from "../../src/human-vault/web/incident-response.mjs";
// @ts-expect-error Exercise the browser history clients without a DOM.
import { readEmployeeIncidentHistory, readSharedIncidentHistory } from "../../src/human-vault/web/scoped-incident-history.mjs";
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
  await studio.act("incidentwrite", { item, generation: selected.generation, case: id,
    expectedVersion: 0, expectedItemRevision: 1, audience: selected.audience,
    sealed: await sealWorkIncident(descriptor, item, id, 1,
      recordFor(employeeIncidentVault(descriptor.scope, item), item)) });
  const current = await readEmployeeIncidentHistory((action: string) => studio.act(action), descriptor.scope, () => true);
  assert.equal(current.length, 1);
  assert.equal(current[0].view.report.host, "example.test");
  assert.deepEqual(await readEmployeeIncidentHistory((action: string) => other.act(action), descriptor.scope, () => true), []);
  let active = true;
  const stale = await readEmployeeIncidentHistory(async (action: string) => {
    const response = await studio.act(action);
    active = false;
    return response;
  }, descriptor.scope, () => active);
  assert.equal(stale, undefined);
});
