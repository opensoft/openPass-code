import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { employeeFixture } from "../fixtures/employee.ts";
// @ts-expect-error Exercise the browser encryption contract against one disposable service.
import { createKey, openIncidentRecord, sealIncidentRecord, sealLogin } from "../../src/human-vault/web/crypto.mjs";
// @ts-expect-error Exercise the separate company custody contract.
import { employeeIncidentVault, openWorkIncident, sealWork, sealWorkIncident } from "../../src/human-vault/web/employee-crypto.mjs";
// @ts-expect-error Use the same incident identity and inbox transitions as the unlocked clients.
import { changeIncidentInbox, reconcileValidatedIncident } from "../../src/human-vault/web/incident-response.mjs";

const report = { source: "synthetic-source", notice: "one-report", revision: 1,
  reportedOn: "2026-12-01", host: "example.test", state: "active", types: ["credentials"] };
const login = { title: "Same-source fixture", website: "https://example.test/login",
  username: "synthetic@example.test", password: "synthetic-password", attachment: null };
const recordFor = (vault: string, item: string) => reconcileValidatedIncident(null, vault, report,
  [{ itemId: item, itemVersion: 1, origin: "https://example.test", relationship: "affected" }]).record;

test("one report stays in Personal, Family, shared and two separate company scopes", async t => {
  const { signIn } = await employeeFixture(t, true, undefined, true);
  const alice = await signIn("alice", "studio");
  const aliceOther = await signIn("alice", "other");
  const bob = await signIn("bob", "studio");
  const superAdmin = await signIn("super", "studio");
  const studio = await alice.act("unlock");
  const other = await aliceOther.act("unlock");
  await bob.act("unlock");
  await superAdmin.act("unlock");
  const caseId = randomUUID();
  const scopes = ["personal", "family", "shared", "studio", "other"] as const;
  const ids = Object.fromEntries(scopes.map(scope => [scope, randomUUID()])) as Record<typeof scopes[number], string>;
  const items = Object.fromEntries(scopes.map(scope => [scope, randomUUID()])) as Record<typeof scopes[number], string>;
  const personalKey = await createKey(ids.personal, randomUUID());
  const familyKey = await createKey(ids.family, randomUUID());
  const sharedKey = await createKey(ids.shared, randomUUID());

  await alice.request("/v1/vault", 201, "PUT", { id: ids.personal,
    salt: personalKey.salt, wrapped: personalKey.wrapped });
  const personalPath = "/v1/vault/" + ids.personal;
  await alice.request(personalPath + "/items/" + items.personal, 201, "PUT", {
    expectedVersion: 0, envelope: await sealLogin(personalKey.key, ids.personal, items.personal, 1, login),
  });
  const personalRecord = recordFor(ids.personal, items.personal);
  await alice.request(personalPath + "/incidents/" + caseId, 200, "PUT", {
    expectedVersion: 0,
    sealed: await sealIncidentRecord(personalKey.key, ids.personal, caseId, 1, personalRecord),
  });

  const familyPath = "/v1/household-vaults/" + ids.family;
  const directory = await alice.request("/v1/vault-directory");
  assert.deepEqual(directory.household.groups, ["incident-history"]);
  await alice.request(familyPath, 201, "PUT", { salt: familyKey.salt, wrapped: familyKey.wrapped,
    family: "incident-family", group: "incident-history" });
  const family = await alice.request(familyPath);
  await alice.request(familyPath + "/items/" + items.family, 201, "PUT", {
    expectedVersion: 0, audienceVersion: family.audience.version,
    envelope: await sealLogin(familyKey.key, ids.family, items.family, 1, login),
  });
  const familyRecord = recordFor(ids.family, items.family);
  await alice.request(familyPath + "/incidents/" + caseId, 200, "PUT", {
    item: items.family, expectedItemVersion: 1, keyGeneration: 1,
    audienceVersion: family.audience.version, expectedVersion: 0,
    sealed: await sealIncidentRecord(familyKey.key, ids.family, caseId, 1, familyRecord),
  });

  const sharedPath = "/v1/shared-vaults/" + ids.shared;
  await alice.request(sharedPath, 201, "PUT", { salt: sharedKey.salt, wrapped: sharedKey.wrapped });
  await alice.request(sharedPath + "/items/" + items.shared, 201, "PUT", {
    expectedVersion: 0, keyGeneration: 1,
    envelope: await sealLogin(sharedKey.key, ids.shared, items.shared, 1, login),
  });
  const sharedRecord = recordFor(ids.shared, items.shared);
  await alice.request(sharedPath + "/incidents/" + caseId, 200, "PUT", {
    item: items.shared, expectedItemVersion: 1, keyGeneration: 1, expectedVersion: 0,
    sealed: await sealIncidentRecord(sharedKey.key, ids.shared, caseId, 1, sharedRecord),
  });

  await alice.act("save", { item: items.studio, generation: 0,
    sealed: await sealWork(studio, items.studio, 1, login) });
  await aliceOther.act("save", { item: items.other, generation: 0,
    sealed: await sealWork(other, items.other, 1, login) });
  const studioItem = (await alice.act("list")).items.find((row: { id: string }) => row.id === items.studio);
  const otherItem = (await aliceOther.act("list")).items.find((row: { id: string }) => row.id === items.other);
  const studioRecord = recordFor(employeeIncidentVault(studio.scope, items.studio), items.studio);
  const otherRecord = recordFor(employeeIncidentVault(other.scope, items.other), items.other);
  await alice.act("incidentwrite", { item: items.studio, generation: studioItem.generation,
    case: caseId, expectedVersion: 0, expectedItemRevision: 1, audience: studioItem.audience,
    sealed: await sealWorkIncident(studio, items.studio, caseId, 1, studioRecord) });
  await aliceOther.act("incidentwrite", { item: items.other, generation: otherItem.generation,
    case: caseId, expectedVersion: 0, expectedItemRevision: 1, audience: otherItem.audience,
    sealed: await sealWorkIncident(other, items.other, caseId, 1, otherRecord) });

  const personalRow = (await alice.request(personalPath + "/incidents") as any[])[0];
  const familyRow = (await alice.request(familyPath + "/incidents") as any[])[0];
  const sharedRow = (await alice.request(sharedPath + "/incidents") as any[])[0];
  const studioRow = (await alice.act("incidentlist")).cases[0];
  const otherRow = (await aliceOther.act("incidentlist")).cases[0];
  const opened = [
    await openIncidentRecord(personalKey.key, ids.personal, caseId, 1, personalRow.sealed),
    await openIncidentRecord(familyKey.key, ids.family, caseId, 1, familyRow.sealed),
    await openIncidentRecord(sharedKey.key, ids.shared, caseId, 1, sharedRow.sealed),
    await openWorkIncident(studio.scope, items.studio, caseId, 1, studioRow.sealed, studioRow.key),
    await openWorkIncident(other.scope, items.other, caseId, 1, otherRow.sealed, otherRow.key),
  ];
  assert.deepEqual(opened.map(record => [record.report.source, record.report.notice]),
    scopes.map(() => [report.source, report.notice]));
  assert.equal(new Set(opened.map(record => record.identity)).size, 5);
  assert.equal(new Set([personalRow.sealed.data, familyRow.sealed.data, sharedRow.sealed.data,
    studioRow.sealed.data, otherRow.sealed.data]).size, 5);
  await assert.rejects(openIncidentRecord(personalKey.key, ids.personal, caseId, 1, familyRow.sealed));
  await assert.rejects(openIncidentRecord(sharedKey.key, ids.shared, caseId, 1, personalRow.sealed));
  await assert.rejects(openWorkIncident(studio.scope, items.studio, caseId, 1,
    otherRow.sealed, otherRow.key));
  await assert.rejects(openWorkIncident(other.scope, items.other, caseId, 1,
    studioRow.sealed, studioRow.key));

  for (const path of [personalPath, familyPath, sharedPath]) {
    await superAdmin.request(path + "/incidents", 403);
    await bob.request(path + "/incidents", 403);
  }
  assert.deepEqual((await bob.act("incidentlist")).cases, []);
  await alice.request(sharedPath + "/members", 200, "PUT", { subject: "bob", role: "viewer" });
  assert.equal((await bob.request(sharedPath + "/incidents") as any[]).length, 1);
  await alice.act("grant", { item: items.studio, generation: studioItem.generation,
    recipient: "user:bob", role: "viewer" });
  assert.equal((await bob.act("incidentlist")).cases.length, 1);
  await alice.request(sharedPath + "/members", 200, "PUT", { subject: "bob", role: null });
  await alice.act("grant", { item: items.studio, generation: studioItem.generation + 1,
    recipient: "user:bob", role: "remove" });
  await bob.request(sharedPath + "/incidents", 403);
  assert.deepEqual((await bob.act("incidentlist")).cases, []);
  assert.equal((await alice.request(sharedPath + "/incidents") as any[]).length, 1);
  assert.equal((await aliceOther.act("incidentlist")).cases.length, 1);
  const recovered = await superAdmin.act("incidentrecover", { item: items.studio,
    generation: studioItem.generation + 2, case: caseId, version: 1, reason: "incident" });
  assert.deepEqual(await openWorkIncident(studio.scope, items.studio, caseId, 1,
    recovered.sealed, recovered.key), studioRecord);
  await assert.rejects(openIncidentRecord(personalKey.key, ids.personal, caseId, 1,
    recovered.sealed));
  await superAdmin.request(personalPath + "/incidents", 403);
  await superAdmin.act("incidentrecover", { item: items.other,
    generation: otherItem.generation, case: caseId, version: 1, reason: "incident" }, 403);

  const familyRead = changeIncidentInbox(familyRecord, { kind: "read" });
  await alice.request(familyPath + "/incidents/" + caseId, 200, "PUT", {
    item: items.family, expectedItemVersion: 1, keyGeneration: 1,
    audienceVersion: family.audience.version, expectedVersion: 1,
    sealed: await sealIncidentRecord(familyKey.key, ids.family, caseId, 2, familyRead),
  });
  const revisedFamily = (await alice.request(familyPath + "/incidents") as any[])[0];
  assert.equal((await openIncidentRecord(familyKey.key, ids.family, caseId, 2,
    revisedFamily.sealed)).inbox.read, true);
  assert.equal((await openIncidentRecord(personalKey.key, ids.personal, caseId, 1,
    (await alice.request(personalPath + "/incidents") as any[])[0].sealed)).inbox.read, false);
  assert.equal((await openWorkIncident(other.scope, items.other, caseId, 1,
    (await aliceOther.act("incidentlist")).cases[0].sealed,
    (await aliceOther.act("incidentlist")).cases[0].key)).inbox.read, false);

  const invitation = await alice.request("/v1/family/invite", 201, "POST", { subject: "bob" });
  await bob.request("/v1/family/accept", 200, "POST", { id: invitation.id });
  await alice.request(familyPath + "/members", 200, "PUT", { subject: "bob", role: "viewer" });
  assert.equal((await bob.request(familyPath + "/incidents") as any[]).length, 1);
  await alice.request(familyPath + "/members", 200, "PUT", { subject: "bob", role: null });
  await bob.request(familyPath + "/incidents", 403);
  assert.equal((await alice.request(familyPath + "/incidents") as any[]).length, 1);
  assert.equal((await alice.request(familyPath)).rotationRequired, true);
});
