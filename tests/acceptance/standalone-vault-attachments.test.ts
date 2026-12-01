import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { Problem } from "../../src/api/problems.ts";
import { maxAttachmentCiphertext, maxRetainedAttachments, openHumanVault } from "../../src/human-vault/store.ts";

test("retained attachment quota rolls back a failed revision and includes files in trash", t => {
  const db = openHumanVault(":memory:");
  t.after(db.close);
  const actor = { issuer: "https://fixture.invalid", tenant: "fixture", subject: "owner" };
  const vault = randomUUID();
  const item = randomUUID();
  const attachment = { iv: "opaque-iv", data: Buffer.alloc(maxAttachmentCiphertext, 5).toString("base64url") };
  const envelope = { summary: { iv: "opaque-iv", data: "summary" }, secret: { iv: "opaque-iv", data: "secret" } };
  db.createVault(actor, vault, { salt: "salt", wrapped: envelope.secret }, randomUUID());

  const allowed = Math.floor(maxRetainedAttachments / maxAttachmentCiphertext);
  for (let revision = 0; revision < allowed; revision++) {
    assert.equal(db.put(actor, vault, item, revision, envelope, attachment, randomUUID()), revision + 1);
  }
  const quotaConflict = (error: unknown) => error instanceof Problem && error.status === 409;
  assert.throws(() => db.put(actor, vault, item, allowed, envelope, attachment, randomUUID()), quotaConflict);
  assert.equal(db.history(actor, vault, item).length, allowed);

  assert.equal(db.put(actor, vault, item, allowed, null, undefined, randomUUID()), allowed + 1);
  assert.equal(db.history(actor, vault, item)[0]?.hasAttachment, undefined);
  assert.deepEqual(db.readAttachment(actor, vault, item, 1), attachment);
  assert.throws(() => db.put(actor, vault, item, allowed + 1, envelope, attachment, randomUUID()), quotaConflict);
  assert.equal(db.history(actor, vault, item).length, allowed + 1);
});
