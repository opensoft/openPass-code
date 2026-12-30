import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { employeeFixture } from "../fixtures/employee.ts";
import { releaseEmployeeNoticeChoiceKey } from "../../src/human-vault/company-keys.ts";
// @ts-expect-error Exercise the company-bound browser encryption in the disposable service.
import { openEmployeeNoticeChoice, sealEmployeeNoticeChoice, sealWork } from "../../src/human-vault/web/employee-crypto.mjs";
// @ts-expect-error Verify the same strict target choice used by Personal notices.
import { emptyEmployeeNoticeChoice, employeeNoticeAllowed, setEmployeeNoticeTarget } from
  "../../src/human-vault/web/employee-notice-choice.mjs";

const login = { title: "Synthetic work login", username: "test@example.test",
  password: "synthetic-secret", website: "https://example.test", attachment: null };

test("Employee installation consent is encrypted per person and retired on grant withdrawal", async t => {
  const { signIn, db, key } = await employeeFixture(t);
  const alice = await signIn("alice", "studio");
  const bob = await signIn("bob", "studio");
  const other = await signIn("alice", "other");
  const aliceAccess = await alice.act("unlock");
  const bobAccess = await bob.act("unlock");
  const otherAccess = await other.act("unlock");
  const item = randomUUID();
  await alice.act("save", { item, generation: 0, sealed: await sealWork(aliceAccess, item, 1, login) });
  const target = { id: randomUUID(), channel: "browser" };
  const optedIn = setEmployeeNoticeTarget(emptyEmployeeNoticeChoice(), target, true);
  assert.equal(employeeNoticeAllowed(optedIn, target), true);
  assert.equal(await bob.act("noticechoice", {}, 403).then(result => result.code), "access_refused");
  const sealed = await sealEmployeeNoticeChoice(aliceAccess, 1, optedIn);
  assert.equal(typeof releaseEmployeeNoticeChoiceKey({ tenant: "company-test", id: "studio",
    superAdmins: ["super"], keys: [key] }, aliceAccess.scope, aliceAccess.principal, 1, sealed), "string");
  assert.deepEqual(await alice.act("noticewrite", { expectedVersion: 0, sealed }), { version: 1 });
  const saved = await alice.act("noticechoice");
  assert.deepEqual(await openEmployeeNoticeChoice(aliceAccess.scope, aliceAccess.principal,
    saved.version, saved.sealed, saved.key), optedIn);
  await assert.rejects(openEmployeeNoticeChoice(otherAccess.scope, aliceAccess.principal,
    saved.version, saved.sealed, saved.key), "another company cannot decrypt consent");
  await assert.rejects(openEmployeeNoticeChoice(aliceAccess.scope, bobAccess.principal,
    saved.version, saved.sealed, saved.key), "another person cannot decrypt consent");
  assert.equal(await alice.act("noticewrite", { expectedVersion: 0,
    sealed: await sealEmployeeNoticeChoice(aliceAccess, 1, optedIn) }, 409).then(result => result.code), "conflict");
  assert.equal(JSON.stringify(db.prepare("SELECT * FROM employee_notice_choices").all()).includes(target.id), false);

  await alice.act("grant", { item, generation: 1, recipient: "user:bob", role: "viewer" });
  const bobSealed = await sealEmployeeNoticeChoice(bobAccess, 1, optedIn);
  assert.deepEqual(await bob.act("noticewrite", { expectedVersion: 0, sealed: bobSealed }), { version: 1 });
  assert.equal((await bob.act("noticechoice")).version, 1);
  await alice.act("grant", { item, generation: 2, recipient: "user:bob", role: "remove" });
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM employee_notice_choices").get()?.n, 1,
    "only the owner's company choice remains");
  assert.equal(await bob.act("noticechoice", {}, 403).then(result => result.code), "access_refused");
  await alice.act("grant", { item, generation: 3, recipient: "user:bob", role: "viewer" });
  assert.equal(await bob.act("noticechoice"), null, "regrant does not restore old consent");
  assert.equal((await alice.act("noticechoice")).version, 1);
});

test("directory deactivation retires an Employee installation choice in the same transaction", async t => {
  const { signIn, db, provision } = await employeeFixture(t);
  await provision(true, 1);
  const alice = await signIn("alice");
  const worker = await signIn("provisioned");
  const aliceAccess = await alice.act("unlock");
  const workerAccess = await worker.act("unlock");
  const item = randomUUID();
  await alice.act("save", { item, generation: 0, sealed: await sealWork(aliceAccess, item, 1, login) });
  await alice.act("grant", { item, generation: 1, recipient: "user:provisioned", role: "viewer" });
  const choice = setEmployeeNoticeTarget(emptyEmployeeNoticeChoice(),
    { id: randomUUID(), channel: "android" }, true);
  await worker.act("noticewrite", { expectedVersion: 0,
    sealed: await sealEmployeeNoticeChoice(workerAccess, 1, choice) });
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM employee_notice_choices").get()?.n, 1);
  await provision(false, 2);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM employee_notice_choices").get()?.n, 0);
  assert.equal(await worker.act("noticechoice", {}, 401).then(result => result.code), "unauthenticated");
  assert.equal((await alice.act("list")).items.length, 1, "company item remains with its custodian");
});
