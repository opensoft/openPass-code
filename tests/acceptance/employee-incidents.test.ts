import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { rm } from "node:fs/promises";
import { test } from "node:test";
import { companyVaults, releaseIncidentKey } from "../../src/human-vault/company-keys.ts";
import { employeeFixture } from "../fixtures/employee.ts";
// @ts-expect-error Exercise Personal custody independently of company recovery.
import { createKey, openIncidentRecord, sealLogin } from "../../src/human-vault/web/crypto.mjs";
// @ts-expect-error Exercise the browser crypto contract in Node Web Crypto.
import { employeeIncidentVault, openWorkIncident, sealWork, sealWorkIncident } from "../../src/human-vault/web/employee-crypto.mjs";
// @ts-expect-error Use the same incident reducer as the unlocked browser client.
import { changeIncidentInbox, reconcileValidatedIncident } from "../../src/human-vault/web/incident-response.mjs";

const work = { title: "Synthetic work", username: "fixture", password: "fixture-secret",
  website: "https://example.test", attachment: null };
const report = { source: "synthetic-source", notice: "notice-1", revision: 1,
  reportedOn: "2026-12-01", host: "example.test", state: "active", types: ["credentials"] };

test("Employee incident custody follows current grants, two companies and Super Admin recovery", async t => {
  const { signIn, db, key, restart } = await employeeFixture(t);
  const alice = await signIn("alice", "studio");
  const bob = await signIn("bob", "studio");
  const owner = await signIn("super", "studio");
  const outside = await signIn("outside", "other");
  const studio = await alice.act("unlock");
  const other = await outside.act("unlock");
  await bob.act("unlock");
  await owner.act("unlock");
  const personal = randomUUID();
  const personalItem = randomUUID();
  const personalSecret = randomUUID();
  const { key: personalKey, ...wrapped } = await createKey(personal, randomUUID());
  await alice.request("/v1/vault", 201, "PUT", { id: personal, ...wrapped });
  await alice.request("/v1/vault/" + personal + "/items/" + personalItem, 201, "PUT", {
    expectedVersion: 0,
    envelope: await sealLogin(personalKey, personal, personalItem, 1,
      { ...work, password: personalSecret }),
  });
  await owner.request("/v1/vault/" + personal + "/items/" + personalItem, 403);
  const item = randomUUID();
  const otherItem = randomUUID();
  const caseId = randomUUID();
  await alice.act("save", { item, generation: 0, sealed: await sealWork(studio, item, 1, work) });
  await outside.act("save", { item: otherItem, generation: 0,
    sealed: await sealWork(other, otherItem, 1, work) });
  const caseRecord = (scope: string, selected: string) => reconcileValidatedIncident(null,
    employeeIncidentVault(scope, selected), report,
    [{ itemId: selected, itemVersion: 1, origin: "https://example.test", relationship: "affected" }]).record;
  const first = caseRecord(studio.scope, item);
  const initial = (await alice.act("list")).items[0];
  const create = { item, generation: initial.generation, case: caseId, expectedVersion: 0,
    expectedItemRevision: 1, audience: initial.audience,
    sealed: await sealWorkIncident(studio, item, caseId, 1, first) };
  await alice.act("incidentwrite", { ...create, expectedItemRevision: 2 }, 409);
  const wrongRevision = reconcileValidatedIncident(null, employeeIncidentVault(studio.scope, item),
    report, [{ itemId: item, itemVersion: 2, origin: "https://example.test", relationship: "affected" }]).record;
  await alice.act("incidentwrite", { ...create,
    sealed: await sealWorkIncident(studio, item, caseId, 1, wrongRevision) }, 400);
  assert.deepEqual(await alice.act("incidentwrite", create), { version: 1 });
  await alice.act("incidentwrite", create, 409);
  assert.deepEqual((await bob.act("incidentlist")).cases, []);
  assert.deepEqual((await outside.act("incidentlist")).cases, []);
  const listed = (await alice.act("incidentlist")).cases;
  assert.equal(listed.length, 1);
  assert.deepEqual(await openWorkIncident(studio.scope, item, caseId, 1, listed[0].sealed, listed[0].key), first);
  const companyPolicy = companyVaults([{ id: "studio", tenant: "company-test", superAdmins: ["super"], keys: [key] }])[0]!;
  assert.throws(() => releaseIncidentKey(companyPolicy, other.scope, item, caseId, 1, create.sealed));
  assert.throws(() => releaseIncidentKey(companyPolicy, studio.scope, otherItem, caseId, 1, create.sealed));
  assert.throws(() => releaseIncidentKey(companyPolicy, studio.scope, item, randomUUID(), 1, create.sealed));
  assert.throws(() => releaseIncidentKey(companyPolicy, studio.scope, item, caseId, 2, create.sealed));

  await alice.act("grant", { item, generation: 1, recipient: "user:bob", role: "viewer" });
  const granted = (await alice.act("list")).items[0];
  await alice.act("incidentwrite", { ...create, generation: 2 }, 409);
  const updated = changeIncidentInbox(first, { kind: "read" });
  const second = { ...create, generation: granted.generation, audience: granted.audience,
    expectedVersion: 1, sealed: await sealWorkIncident(studio, item, caseId, 2, updated) };
  assert.deepEqual(await alice.act("incidentwrite", second), { version: 2 });
  await bob.act("incidentwrite", second, 403);
  const bobCase = (await bob.act("incidentlist")).cases[0];
  assert.deepEqual(await openWorkIncident(studio.scope, item, caseId, 2, bobCase.sealed, bobCase.key), updated);
  const page = await bob.act("incidentpage", { item, generation: 2, case: caseId, after: 0 });
  assert.equal(page.hasMore, false);
  assert.equal(page.revisions.length, 1);
  assert.deepEqual(await openWorkIncident(studio.scope, item, caseId, 1,
    page.revisions[0].sealed, page.revisions[0].key), first);
  await alice.act("incidentwrite", { ...second, expectedVersion: 2, sealed: create.sealed }, 400);

  const privateItem = randomUUID();
  const privateCase = randomUUID();
  await alice.act("save", { item: privateItem, generation: 0,
    sealed: await sealWork(studio, privateItem, 1, work) });
  const privateRecord = caseRecord(studio.scope, privateItem);
  const privateSelection = (await alice.act("list")).items.find((row: { id: string }) => row.id === privateItem);
  await alice.act("incidentwrite", { item: privateItem, generation: 1, case: privateCase,
    expectedVersion: 0, expectedItemRevision: 1, audience: privateSelection.audience,
    sealed: await sealWorkIncident(studio, privateItem, privateCase, 1, privateRecord) });
  assert.deepEqual((await bob.act("incidentlist")).cases.map((row: { id: string }) => row.id), [caseId]);
  await bob.act("incidentpage", { item: privateItem, generation: 1, case: privateCase, after: 0 }, 403);
  await alice.act("incidentwrite", { ...second, item: privateItem, case: caseId,
    generation: 1, expectedVersion: 2 }, 409);

  const otherRecord = caseRecord(other.scope, otherItem);
  const otherSelection = (await outside.act("list")).items[0];
  await outside.act("incidentwrite", { item: otherItem, generation: 1, case: caseId,
    expectedVersion: 0, expectedItemRevision: 1, audience: otherSelection.audience,
    sealed: await sealWorkIncident(other, otherItem, caseId, 1, otherRecord) });
  assert.equal((await outside.act("incidentlist")).cases.length, 1);
  assert.equal((await alice.act("incidentlist")).cases.length, 2);
  await owner.act("incidentindex", { reason: "incident" });
  const scopeIndex = await owner.act("incidentindex", { reason: "incident" });
  assert.deepEqual(scopeIndex.cases, [
    { id: caseId, item, version: 2 }, { id: privateCase, item: privateItem, version: 1 },
  ].sort((a, b) => a.id.localeCompare(b.id)));

  await alice.act("grant", { item, generation: 2, recipient: "user:bob", role: "remove" });
  assert.deepEqual((await bob.act("incidentlist")).cases, []);
  await bob.act("incidentpage", { item, generation: 3, case: caseId, after: 0 }, 403);
  await alice.act("incidentwrite", { ...second, expectedVersion: 2 }, 409);
  const recovered = await owner.act("incidentrecover", { item, generation: 3, case: caseId,
    version: 1, reason: "incident" });
  assert.deepEqual(await openWorkIncident(studio.scope, item, caseId, 1,
    recovered.sealed, recovered.key), first);
  assert.equal(JSON.stringify(recovered).includes(personalSecret), false);
  await assert.rejects(openIncidentRecord(personalKey, personal, caseId, 1, recovered.sealed));
  await owner.request("/v1/vault/" + personal + "/items/" + personalItem, 403);
  const current = await owner.act("incidentrecover", { item, generation: 3, case: caseId,
    version: 2, reason: "incident" });
  assert.deepEqual(await openWorkIncident(studio.scope, item, caseId, 2,
    current.sealed, current.key), updated);
  await owner.act("incidentrecover", { item: otherItem, generation: 1, case: caseId,
    version: 1, reason: "incident" }, 403);
  for (const table of ["employee_incidents", "employee_incident_revisions", "employee_events"]) {
    const stored = JSON.stringify(db.prepare(`SELECT * FROM ${table}`).all());
    for (const secret of [work.password, report.host, first.identity]) assert.ok(!stored.includes(secret));
  }
  await restart("super");
  const resumed = await signIn("super", "studio");
  await resumed.act("unlock");
  const retained = await resumed.act("incidentrecover", { item, generation: 3, case: caseId,
    version: 1, reason: "incident" });
  assert.deepEqual(await openWorkIncident(studio.scope, item, caseId, 1,
    retained.sealed, retained.key), first);
  await resumed.act("depart", { subject: "alice", reason: "departure" });
  await alice.act("incidentlist", {}, 401);
  const former = await signIn("alice", "studio");
  await former.act("unlock", {}, 403);
  const queued = (await resumed.act("inventory", { reason: "incident" })).items
    .find((row: { id: string }) => row.id === item);
  const afterDeparture = await resumed.act("incidentrecover", { item, generation: queued.generation,
    case: caseId, version: 1, reason: "incident" });
  assert.deepEqual(await openWorkIncident(studio.scope, item, caseId, 1,
    afterDeparture.sealed, afterDeparture.key), first);
  await rm(key.path);
  await resumed.act("incidentrecover", { item, generation: queued.generation, case: caseId,
    version: 1, reason: "incident" }, 503);
});
