import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { familyBenefitFixture } from "../fixtures/family-benefit.ts";

test("self-service family pairing is scoped, expiring, single-use and independent of vault access", async t => {
  let offset = 0;
  const clock = () => Date.now() + offset;
  const organizer = {
    subject: "organizer", tenant: "household", family: { id: "house", bootstrapOrganizer: true },
  };
  const { primary, work, dbPath, signIn, reconcile: updateDirectory } = await familyBenefitFixture(t, issuer => {
    const employee = {
      subject: "employee", tenant: "company", organization: { id: "company", role: "member" as const },
      directory: { connector: "work", externalId: "employee-directory" },
      signIn: { allowPrimary: false, bindings: [{ issuer, subject: "work-subject" }] },
    };
    return [employee, { ...employee, subject: "second-employee",
      directory: { connector: "work", externalId: "second-directory" },
      signIn: { allowPrimary: false, bindings: [{ issuer, subject: "second-work-subject" }] } },
      organizer, { subject: "relative", tenant: "household", family: { id: "house" } },
      { subject: "administrator", tenant: "company", organization: { id: "company", role: "administrator" } }];
  }, clock);
  const reconcile = (revision: number, active: boolean, externalId = "employee-directory") =>
    updateDirectory(externalId, revision, active);

  const endpoint = "/v1/family-benefit";
  let personal = (await signIn(organizer.subject, primary))!;
  const relative = (await signIn("relative", primary))!;
  const admin = (await signIn("administrator", primary))!;
  await reconcile(1, true);
  await signIn("employee", primary, 401);
  let worker = (await signIn("work-subject", work))!;
  assert.deepEqual(await worker(endpoint, 200), { side: "work", phase: "unpaired" });
  assert.deepEqual(await personal(endpoint, 200), { side: "personal", phase: "unpaired" });
  await relative(endpoint, 403);
  await admin(endpoint, 403);
  await worker(endpoint + "/pair", 403, "POST", {}, "wrong-csrf");
  const first = await worker<{ code: string; expiresAt: number }>(endpoint + "/pair", 201, "POST", {});
  assert.match(first.code, /^[A-Za-z0-9_-]{43}$/);
  const second = await worker<{ code: string; expiresAt: number }>(endpoint + "/pair", 201, "POST", {});
  assert.notEqual(first.code, second.code);
  await personal(endpoint + "/pair/redeem", 403, "POST", { code: first.code });
  await relative(endpoint + "/pair/redeem", 403, "POST", { code: second.code });
  await admin(endpoint + "/pair/redeem", 403, "POST", { code: second.code });
  await worker(endpoint + "/pair/redeem", 403, "POST", { code: second.code });
  offset = 11 * 60_000;
  personal = (await signIn(organizer.subject, primary))!;
  worker = (await signIn("work-subject", work))!;
  await personal(endpoint + "/pair/redeem", 403, "POST", { code: second.code });
  const current = await worker<{ code: string }>(endpoint + "/pair", 201, "POST", {});
  {
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const rows = db.prepare("SELECT * FROM vault_family_pair_requests").all();
      assert.equal(rows.length, 1);
      assert.ok(!JSON.stringify(rows).includes(current.code));
    } finally { db.close(); }
  }
  await personal(endpoint + "/pair/redeem", 201, "POST", { code: current.code });
  await personal(endpoint + "/pair/redeem", 403, "POST", { code: current.code });
  await reconcile(1, true, "second-directory");
  const secondWorker = (await signIn("second-work-subject", work))!;
  const other = await secondWorker<{ code: string }>(endpoint + "/pair", 201, "POST", {});
  await personal(endpoint + "/pair/redeem", 403, "POST", { code: other.code });
  await reconcile(2, false, "second-directory");
  assert.deepEqual(await personal(endpoint, 200), { side: "personal", phase: "available", pairing: "self-service" });
  await worker(endpoint + "/pair", 403, "POST", {});
  await worker(endpoint + "/offer", 201, "POST", {});
  const pending = await personal<{ id: string; expiresAt: number }>(endpoint, 200);
  assert.ok(pending.id);
  assert.ok(pending.expiresAt > clock());
  await personal(endpoint + "/accept", 200, "POST", { id: pending.id });
  assert.deepEqual(await worker(endpoint, 200), { side: "work", phase: "active", id: pending.id, pairing: "self-service" });

  const personalVault = randomUUID();
  const item = randomUUID();
  const enc = (bytes: number) => Buffer.alloc(bytes).toString("base64url");
  const sealed = { iv: enc(12), data: enc(32) };
  const itemPath = "/v1/vault/" + personalVault + "/items/" + item;
  await personal("/v1/vault", 201, "PUT", { id: personalVault, salt: enc(16), wrapped: { iv: enc(12), data: enc(48) } });
  await personal(itemPath, 201, "PUT", { expectedVersion: 0, envelope: { summary: sealed, secret: sealed } });
  const saved = await personal(itemPath, 200);
  await worker(itemPath, 403);
  organizer.family.bootstrapOrganizer = false;
  assert.deepEqual(await personal(endpoint, 200), { side: "personal", phase: "ended", pairing: "self-service" });
  await worker(endpoint + "/offer", 403, "POST", {});
  await personal(endpoint + "/pair/unlink", 200, "POST", {});
  organizer.family.bootstrapOrganizer = true;
  {
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      assert.equal(db.prepare("SELECT phase FROM vault_family_benefits WHERE id = ?").get(pending.id)!.phase, "ended");
    } finally { db.close(); }
  }
  assert.deepEqual(await worker(endpoint, 200), { side: "work", phase: "unpaired" });
  assert.deepEqual(await personal(endpoint, 200), { side: "personal", phase: "unpaired" });
  await worker(endpoint + "/offer", 403, "POST", {});
  assert.deepEqual(await personal(itemPath, 200), saved);
  const fresh = await worker<{ code: string }>(endpoint + "/pair", 201, "POST", {});
  await reconcile(2, false);
  await personal(endpoint + "/pair/redeem", 403, "POST", { code: fresh.code });
  await reconcile(3, true);
  await personal(endpoint + "/pair/redeem", 403, "POST", { code: fresh.code });
  worker = (await signIn("work-subject", work))!;
  const again = await worker<{ code: string }>(endpoint + "/pair", 201, "POST", {});
  await personal(endpoint + "/pair/redeem", 201, "POST", { code: again.code });
  assert.deepEqual(await worker(endpoint, 200), { side: "work", phase: "ended", pairing: "self-service" });
  await worker(endpoint + "/pair/unlink", 200, "POST", {});
  assert.deepEqual(await personal(endpoint, 200), { side: "personal", phase: "unpaired" });

  const audit = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const entries = audit.prepare("SELECT action FROM vault_family_pair_audit ORDER BY rowid").all();
    assert.deepEqual(entries.map(row => row.action), ["issue", "issue", "issue", "redeem", "issue", "unpair", "issue",
      "issue", "redeem", "unpair"]);
    assert.ok(audit.prepare("SELECT 1 FROM vault_family_benefit_audit WHERE action = 'unpair'").get());
    assert.ok(!JSON.stringify(entries).includes(current.code));
    assert.equal(audit.prepare("SELECT COUNT(*) AS n FROM vault_family_pairs").get()!.n, 0);
  } finally { audit.close(); }
});
