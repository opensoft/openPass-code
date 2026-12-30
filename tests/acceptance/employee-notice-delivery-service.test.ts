import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { employeeFixture } from "../fixtures/employee.ts";
// @ts-expect-error Exercise the company-bound browser ciphertext in the disposable service.
import { openEmployeeNoticeDelivery, sealEmployeeNoticeDelivery, sealWork } from "../../src/human-vault/web/employee-crypto.mjs";
import { claimEmployeeDelivery, emptyEmployeeDeliveryLedger,
  recordEmployeeDelivery } from "../../src/human-vault/web/employee-notice-delivery.mjs";
// @ts-expect-error Exercise the browser's scoped return gate.
import { canOpenEmployeeIncidentReview } from "../../src/human-vault/web/employee-incident-delivery.mjs";

const login = { title: "Synthetic work login", username: "test@example.test",
  password: "synthetic-secret", website: "https://example.test", attachment: null };
const deliveryKey = JSON.stringify(["synthetic-source", "notice-1", 1, "example.test"]);

test("old Employee notice returns only to a current delivered company case", async () => {
  const target = { id: randomUUID(), channel: "browser" };
  const key = deliveryKey;
  const token = randomUUID();
  const claimed = claimEmployeeDelivery(emptyEmployeeDeliveryLedger(), key, token, target.id);
  const delivered = recordEmployeeDelivery(claimed, key, token, target.id, randomUUID(),
    "2026-12-30T12:00:00.000Z");
  let policy = 4;
  let current = { state: "current", candidates: [{ key }], ledger: delivered };
  let open = true;
  const options = { call: async () => null, access: { scope: "company" }, target,
    active: () => open, policyGate: async () => policy,
    readCurrent: async () => current };
  assert.equal(await canOpenEmployeeIncidentReview(options), true);
  current = { ...current, ledger: claimed };
  assert.equal(await canOpenEmployeeIncidentReview(options), false,
    "an interrupted send without a receipt cannot open history");
  current = { ...current, ledger: delivered, candidates: [] };
  assert.equal(await canOpenEmployeeIncidentReview(options), false,
    "a changed or revoked item cannot reuse an old delivery receipt");
  current = { ...current, candidates: [{ key }], state: "audit-stale" };
  assert.equal(await canOpenEmployeeIncidentReview(options), false);
  current = { ...current, state: "current" };
  let reads = 0;
  assert.equal(await canOpenEmployeeIncidentReview({ ...options,
    policyGate: async () => ++reads === 1 ? 4 : 5 }), false,
  "a policy change during the return cannot open history");
  policy = 0;
  assert.equal(await canOpenEmployeeIncidentReview(options), false,
    "withdrawn Personal monitoring blocks the company return");
  policy = 4;
  open = false;
  assert.equal(await canOpenEmployeeIncidentReview(options), false,
    "closing the company during the return blocks history");
});

test("Employee notice claims and receipts are separate company-encrypted records per person", async t => {
  const { signIn, db } = await employeeFixture(t);
  const alice = await signIn("alice", "studio");
  const bob = await signIn("bob", "studio");
  const other = await signIn("alice", "other");
  const aliceAccess = await alice.act("unlock");
  const bobAccess = await bob.act("unlock");
  const otherAccess = await other.act("unlock");
  const item = randomUUID();
  await alice.act("save", { item, generation: 0, sealed: await sealWork(aliceAccess, item, 1, login) });
  await alice.act("grant", { item, generation: 1, recipient: "user:bob", role: "viewer" });
  assert.equal(await alice.act("noticedelivery"), null);
  assert.equal(await bob.act("noticedelivery"), null);
  const aliceToken = randomUUID();
  const aliceTarget = randomUUID();
  const bobToken = randomUUID();
  const aliceClaim = claimEmployeeDelivery(emptyEmployeeDeliveryLedger(),
    deliveryKey, aliceToken, aliceTarget);
  const bobClaim = claimEmployeeDelivery(emptyEmployeeDeliveryLedger(),
    deliveryKey, bobToken, randomUUID());
  await alice.act("deliverywrite", { expectedVersion: 0,
    sealed: await sealEmployeeNoticeDelivery(aliceAccess, 1, aliceClaim) });
  await bob.act("deliverywrite", { expectedVersion: 0,
    sealed: await sealEmployeeNoticeDelivery(bobAccess, 1, bobClaim) });
  const first = await alice.act("noticedelivery");
  const second = await bob.act("noticedelivery");
  assert.equal(first.version, 1);
  assert.equal(second.version, 1);
  assert.deepEqual(await openEmployeeNoticeDelivery(aliceAccess.scope, aliceAccess.principal,
    first.version, first.sealed, first.key), aliceClaim);
  assert.deepEqual(await openEmployeeNoticeDelivery(bobAccess.scope, bobAccess.principal,
    second.version, second.sealed, second.key), bobClaim);
  await assert.rejects(openEmployeeNoticeDelivery(otherAccess.scope, aliceAccess.principal,
    first.version, first.sealed, first.key), "another company cannot decrypt the claim");
  await assert.rejects(openEmployeeNoticeDelivery(aliceAccess.scope, bobAccess.principal,
    first.version, first.sealed, first.key), "another person cannot decrypt the claim");
  assert.equal(JSON.stringify(db.prepare("SELECT * FROM employee_notice_deliveries").all())
    .includes("example.test"), false, "the service stores no site or incident name");
  assert.equal(await alice.act("deliverywrite", { expectedVersion: 0,
    sealed: await sealEmployeeNoticeDelivery(aliceAccess, 1, aliceClaim) }, 409)
    .then(result => result.code), "conflict");

  const aliceReceipt = recordEmployeeDelivery(aliceClaim, deliveryKey,
    aliceToken, aliceTarget, randomUUID(), "2026-12-30T12:00:00.000Z");
  await alice.act("deliverywrite", { expectedVersion: 1,
    sealed: await sealEmployeeNoticeDelivery(aliceAccess, 2, aliceReceipt) });
  assert.equal((await alice.act("noticedelivery")).version, 2);
  assert.equal((await bob.act("noticedelivery")).version, 1,
    "another person's claim and receipt are independent");

  await alice.act("grant", { item, generation: 2, recipient: "user:bob", role: "remove" });
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM employee_notice_deliveries").get()?.n, 1);
  assert.equal(await bob.act("noticedelivery", {}, 403).then(result => result.code), "access_refused");
  await alice.act("grant", { item, generation: 3, recipient: "user:bob", role: "viewer" });
  assert.equal(await bob.act("noticedelivery"), null, "regrant cannot expose an old claim");
  assert.equal((await alice.act("noticedelivery")).version, 2);
});

test("directory deactivation retires Employee notice claims in the same transaction", async t => {
  const { signIn, db, provision } = await employeeFixture(t);
  await provision(true, 1);
  const alice = await signIn("alice");
  const worker = await signIn("provisioned");
  const aliceAccess = await alice.act("unlock");
  const workerAccess = await worker.act("unlock");
  const item = randomUUID();
  await alice.act("save", { item, generation: 0, sealed: await sealWork(aliceAccess, item, 1, login) });
  await alice.act("grant", { item, generation: 1, recipient: "user:provisioned", role: "viewer" });
  const ledger = claimEmployeeDelivery(emptyEmployeeDeliveryLedger(),
    deliveryKey, randomUUID(), randomUUID());
  await worker.act("deliverywrite", { expectedVersion: 0,
    sealed: await sealEmployeeNoticeDelivery(workerAccess, 1, ledger) });
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM employee_notice_deliveries").get()?.n, 1);
  await provision(false, 2);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM employee_notice_deliveries").get()?.n, 0);
  assert.equal(await worker.act("noticedelivery", {}, 401).then(result => result.code), "unauthenticated");
});
