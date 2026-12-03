import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { test } from "node:test";
import { Problem } from "../../src/api/problems.ts";
import { recoveryRequestLifetimeMs } from "../../src/human-vault/recovery-requests.ts";
import { recoveryScope } from "../../src/human-vault/recovery-scope.ts";
import type { RecoveryScope } from "../../src/human-vault/recovery-scope.ts";
import { openHumanVault } from "../../src/human-vault/store.ts";
import type { VaultKey } from "../../src/human-vault/store.ts";

const fixture = { issuer: "https://fixture.invalid", tenant: "household-fixture" };
const owner = { ...fixture, subject: "owner" };
const organizer = { ...fixture, subject: "organizer" };
const scope = { kind: "household", id: "home" } as const;
const forbidden = (error: unknown) => error instanceof Problem && error.status === 403;

test("recovery approvals expire and are invalidated by approver removal or a new key generation", async t => {
  let now = Date.UTC(2026, 11, 3);
  const membership = new Map<string, RecoveryScope>([
    [owner.subject, { ...scope, role: "member" }], [organizer.subject, { ...scope, role: "approver" }],
  ]);
  const db = openHumanVault(":memory:", () => now, actor => membership.get(actor.subject));
  t.after(db.close);
  const {
    createKey, enrollVaultRotation, prepareRecoveryKit, prepareVaultRecovery, prepareVaultRotation,
  } = await import(new URL("../../src/human-vault/web/crypto.mjs", import.meta.url).href);
  const id = randomUUID();
  const passphrase = randomBytes(24).toString("base64url");
  const next = randomBytes(24).toString("base64url");
  const { key, ...wrap } = await createKey(id, passphrase);
  const rotation = await enrollVaultRotation(key, id);
  db.createVault(owner, id, { ...wrap, rotation: { ...rotation, generation: 1 } } as VaultKey, randomUUID());
  const { code, request: kit } = await prepareRecoveryKit(id, db.getVault(owner)!.key, passphrase);
  const saved = db.updateRecoveryKit(owner, id, kit.expectedGeneration, kit.kit, kit.signature, randomUUID());
  const original = db.submitRecoveryRequest(owner, randomUUID());
  membership.set(owner.subject, { ...scope, role: "approver" });
  assert.deepEqual(db.recoveryStatus(owner).pending, []);
  assert.throws(() => db.approveRecoveryRequest(owner, original.id, randomUUID()), forbidden);
  db.approveRecoveryRequest(organizer, original.id, randomUUID());

  const approval = await prepareVaultRecovery(id, saved, code, next, original.id);
  now = original.expiresAt - 1;
  assert.equal(db.recoveryStatus(owner).own?.state, "approved");
  now += 1;
  assert.equal(db.recoveryStatus(owner).own, null);
  assert.throws(() => db.recoveryMaterial(owner, original.id, randomUUID()), forbidden);
  assert.throws(() => db.completeRecovery(owner, id, approval.expectedGeneration, approval,
    approval.kitSignature, approval.vaultSignature, randomUUID(), original.id), forbidden);

  const fresh = db.submitRecoveryRequest(owner, randomUUID());
  assert.notEqual(fresh.id, original.id);
  assert.equal(fresh.expiresAt, now + recoveryRequestLifetimeMs);
  db.approveRecoveryRequest(organizer, fresh.id, randomUUID());
  const replacement = await prepareVaultRecovery(id, saved, code, next, fresh.id);
  membership.set(organizer.subject, { ...scope, role: "member" });
  assert.equal(db.recoveryStatus(owner).own, null);
  assert.throws(() => db.recoveryMaterial(owner, fresh.id, randomUUID()), forbidden);
  assert.throws(() => db.completeRecovery(owner, id, replacement.expectedGeneration, replacement,
    replacement.kitSignature, replacement.vaultSignature, randomUUID(), fresh.id), forbidden);

  membership.set(organizer.subject, { ...scope, role: "approver" });
  const changed = await prepareVaultRotation(id, saved, passphrase, next);
  db.rotateVaultKey(owner, id, changed.expectedGeneration, changed, changed.signature, randomUUID());
  assert.equal(db.recoveryStatus(owner).own, null);
  assert.throws(() => db.approveRecoveryRequest(organizer, fresh.id, randomUUID()), forbidden);
});

test("recovery scope configuration accepts only explicit bounded memberships", () => {
  assert.equal(recoveryScope(undefined), undefined);
  assert.deepEqual(recoveryScope({ ...scope, role: "member" }), { ...scope, role: "member" });
  for (const value of [null, { ...scope, role: "owner" }, { ...scope, id: "home\n", role: "approver" },
    { ...scope, kind: "team", role: "approver" }, { ...scope, role: "member", tenant: "override" }]) {
    assert.throws(() => recoveryScope(value), TypeError);
  }
});
