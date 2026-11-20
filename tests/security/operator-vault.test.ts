import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import { pilot } from "../fixtures/pilot.ts";

test("operator metadata and mutations require an enrolled session and same-origin CSRF proof", { timeout: 8000 }, async t => {
  const h = await pilot();
  t.after(h.close);
  assert.equal((await h.send("/v1/operator/items")).status, 401);
  const nonce = randomUUID();
  for (const override of [{ tenant_id: "other" }, { role: "agent" }, { nonce: "different" }]) {
    await assert.rejects(h.app.openOperatorSession(await h.identities.signOperator({ nonce, ...override }), nonce),
      { name: "IdentityError", message: "identity_invalid" });
  }
  const body = { label: "Synthetic operator item", secret: h.secret };
  assert.equal((await h.operator("/v1/operator/items", "POST", body, { "X-CSRF-Token": "" })).status, 403);
  assert.equal((await h.operator("/v1/operator/items", "POST", body, { Origin: "https://other.invalid" })).status, 403);
  assert.equal(h.custody.writeAttempts.length, 0);
  const response = await h.operator("/v1/operator/items", "POST", body);
  assert.equal(response.status, 201);
  assert.equal(response.text.includes(h.secret), false);
  assert.equal((await h.operator("/v1/operator/audit")).text.includes(h.secret), false);
});
