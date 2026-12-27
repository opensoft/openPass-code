import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { familyBenefitPolicy } from "../../src/human-vault/family-benefits.ts";
import type { VaultAccount } from "../../src/human-vault/recovery-scope.ts";
import { familyBenefitFixture } from "../fixtures/family-benefit.ts";

const organizer: VaultAccount = {
  subject: "personal-owner", tenant: "household", family: { id: "hearts", bootstrapOrganizer: true, sharedGroups: ["utilities"] },
};
const employee = (issuer: string): VaultAccount => ({
  subject: "employment", tenant: "company",
  organization: { id: "company", role: "member" },
  directory: { connector: "work", externalId: "directory-employee" },
  signIn: { allowPrimary: false, bindings: [{ issuer, subject: "work-oidc-subject" }] },
  familyBenefit: { personalSubject: organizer.subject },
});

test("family benefit policy rejects a shared work identity, work fallback and duplicate pairings", () => {
  const issuer = "https://personal.example";
  const worker = employee("https://work.example");
  for (const accounts of [
    [{ ...worker, signIn: undefined }, organizer],
    [worker, { ...organizer, tenant: worker.tenant }],
    [worker, { ...organizer, signIn: worker.signIn }],
    [worker, { ...organizer, family: { id: "hearts" } }],
    [worker, { ...worker, subject: "second-worker" }, organizer],
  ]) {
    assert.throws(() => familyBenefitPolicy(accounts, issuer), /Invalid family benefit account pairing/);
  }
});

test("independent personal consent and directory offboarding constrain standalone family sponsorship", async t => {
  let clockOffset = 0;
  const clock = () => Date.now() + clockOffset;
  const { primary, work, dbPath, request, signIn, reconcile: updateDirectory } = await familyBenefitFixture(t, issuer =>
    [employee(issuer), organizer, { subject: "relative", tenant: "household",
      family: { id: "hearts", sharedGroups: ["utilities"] } },
      { subject: "admin", tenant: "company", organization: { id: "company", role: "administrator" } }], clock);
  const reconcile = (revision: number, active: boolean) => updateDirectory("directory-employee", revision, active);

  const benefit = "/v1/family-benefit";
  const personal = (await signIn(organizer.subject, primary))!;
  const relative = (await signIn("relative", primary))!;
  const admin = (await signIn("admin", primary))!;
  await request(benefit).then(response => assert.equal(response.status, 401));
  assert.deepEqual(await personal(benefit, 200), { side: "personal", phase: "unavailable" });
  await admin(benefit, 403);
  await relative(benefit, 403);
  await signIn("work-oidc-subject", work, 401);
  await reconcile(1, true);
  await signIn("employment", primary, 401);
  const worker = (await signIn("work-oidc-subject", work))!;
  assert.deepEqual(await worker(benefit, 200), { side: "work", phase: "available" });
  await personal(benefit + "/offer", 403, "POST", {});
  await worker(benefit + "/offer", 403, "POST", {}, "invalid");
  await worker(benefit + "/offer", 201, "POST", {});
  await worker(benefit + "/offer", 409, "POST", {});
  async function pending() {
    const row = await personal<{ phase: string; id: string; expiresAt: number }>(benefit, 200);
    assert.deepEqual(row, { side: "personal", phase: "pending", id: row.id, expiresAt: row.expiresAt });
    assert.ok(row.expiresAt > Date.now());
    return { id: row.id };
  }
  const canceled = await pending();
  await worker(benefit + "/accept", 403, "POST", canceled);
  await relative(benefit + "/accept", 403, "POST", canceled);
  await admin(benefit + "/unlink", 403, "POST", canceled);
  await worker(benefit + "/unlink", 200, "POST", canceled);
  await personal(benefit + "/accept", 409, "POST", canceled);
  await worker(benefit + "/offer", 201, "POST", {});
  const accepted = await pending();
  await personal(benefit + "/accept", 403, "POST", canceled);
  await personal(benefit + "/accept", 200, "POST", accepted);
  assert.deepEqual(await worker(benefit, 200), { side: "work", phase: "active", ...accepted });

  const personalVault = randomUUID();
  const item = randomUUID();
  const enc = (bytes: number) => Buffer.alloc(bytes).toString("base64url");
  const sealed = { iv: enc(12), data: enc(32) };
  const itemPath = "/v1/vault/" + personalVault + "/items/" + item;
  await personal("/v1/vault", 201, "PUT", { id: personalVault, salt: enc(16), wrapped: { iv: enc(12), data: enc(48) } });
  await personal(itemPath, 201, "PUT", { expectedVersion: 0, envelope: { summary: sealed, secret: sealed } });
  const saved = await personal(itemPath, 200);
  await worker(itemPath, 403);
  const { id: invitation } = await personal<{ id: string }>("/v1/family/invite", 201, "POST", { subject: "relative" });
  await relative("/v1/family/accept", 200, "POST", { id: invitation });
  const household = await personal("/v1/family", 200);
  const familyPath = "/v1/household-vaults/" + randomUUID();
  await personal(familyPath, 201, "PUT", {
    family: "hearts", group: "utilities", salt: enc(16), wrapped: { iv: enc(12), data: enc(48) },
  });
  await personal(familyPath + "/members", 200, "PUT", { subject: "relative", role: "viewer" });
  const familyVault = await personal<{ audience: { version: string } }>(familyPath, 200);
  await personal(familyPath + "/items/" + randomUUID(), 201, "PUT", {
    expectedVersion: 0, envelope: { summary: sealed, secret: sealed }, audienceVersion: familyVault.audience.version,
  });
  const sharedLogin = await relative(familyPath + "/items", 200);
  await worker(familyPath, 403);
  await admin(familyPath + "/items", 403);
  await relative(itemPath, 403);

  await reconcile(2, false);
  await reconcile(2, false);
  await worker("/v1/session", 401);
  await worker(benefit, 401);
  await signIn("work-oidc-subject", work, 401);
  assert.deepEqual(await personal(benefit, 200), { side: "personal", phase: "ended" });
  assert.deepEqual(await personal("/v1/family", 200), household);
  assert.deepEqual(await personal(itemPath, 200), saved);
  assert.deepEqual(await personal(familyPath, 200), familyVault);
  assert.deepEqual(await relative(familyPath + "/items", 200), sharedLogin);
  await reconcile(3, true);
  await worker(benefit, 401);
  const next = (await signIn("work-oidc-subject", work))!;
  assert.deepEqual(await next(benefit, 200), { side: "work", phase: "ended" });
  await next(familyPath, 403);
  await personal(benefit + "/accept", 409, "POST", accepted);
  await next(benefit + "/offer", 201, "POST", {});
  const expiring = await pending();
  assert.notEqual(expiring.id, accepted.id);
  clockOffset = 49 * 60 * 60 * 1000;
  const reopened = (await signIn(organizer.subject, primary))!;
  assert.deepEqual(await reopened(benefit, 200), { side: "personal", phase: "ended" });
  await reopened(benefit + "/accept", 409, "POST", expiring);

  const audit = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const events = audit.prepare("SELECT side, action FROM vault_family_benefit_audit ORDER BY rowid").all();
    assert.deepEqual(events.map(Object.values), [["work", "offer"], ["work", "unlink"], ["work", "offer"],
      ["personal", "accept"], ["directory", "offboard"], ["work", "offer"]]);
  } finally {
    audit.close();
  }
});
