import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { createKey, sealSecurityProgress } from "../../../../src/human-vault/web/crypto.mjs";
import { createSecurityProgressClient } from "../../../../src/human-vault/web/security-progress-client.mjs";
import { applyProgressEvent, beginProgress, emptyProgressLedger, visibleProgress } from
  "../../../../src/human-vault/mobile/security-fixes/progress.ts";

async function fixture() {
  const vaultId = randomUUID();
  const { key } = await createKey(vaultId, "disposable progress test passphrase");
  const login = { vaultId, id: randomUUID(), revision: 1 };
  let saved = null;
  let writes = 0;
  let afterWrite;
  let beforeWrite;
  let authorized = true;
  async function api(path, options) {
    assert.equal(path, "/v1/vault/" + vaultId + "/security-progress");
    if (!authorized) throw Object.assign(new Error("Access withdrawn"), { statusCode: 403 });
    if (!options) return saved;
    writes++;
    if (beforeWrite) await beforeWrite();
    if (saved?.version !== options.payload.expectedVersion &&
        !(saved === null && options.payload.expectedVersion === 0)) {
      throw Object.assign(new Error("Stale progress version"), { statusCode: 409 });
    }
    saved = { version: options.payload.expectedVersion + 1, sealed: options.payload.sealed };
    if (afterWrite) await afterWrite();
    return { version: saved.version };
  }
  const client = createSecurityProgressClient({ api, key, vaultId, emptyLedger: emptyProgressLedger });
  return { client, key, vaultId, login, get saved() { return saved; }, get writes() { return writes; },
    set afterWrite(callback) { afterWrite = callback; },
    set beforeWrite(callback) { beforeWrite = callback; },
    set authorized(value) { authorized = value; },
    set saved(value) { saved = value; } };
}

test("T002 client reads back a lost reply and never credits an unconfirmed action", async () => {
  const context = await fixture();
  const started = await context.client.commit(ledger =>
    beginProgress(ledger, 7, "operation-a", context.login));
  assert.equal(started.state, "confirmed");
  assert.equal(started.version, 1);
  context.afterWrite = () => { throw new Error("Reply lost after commit"); };
  const site = await context.client.commit(ledger => applyProgressEvent(ledger, {
    kind: "site", scopeRevision: 7, operationId: "operation-a", login: context.login,
    outcome: "accepted", receiptId: "site-receipt-a",
  }));
  assert.equal(site.state, "confirmed", "The exact submitted envelope was read back");
  assert.equal(site.version, 2);
  assert.equal(visibleProgress(site.ledger, 7, [context.login]).completed, 0);
  assert.equal(visibleProgress(site.ledger, 7, [context.login]).pending, 1);
  const unchanged = await context.client.commit(ledger => applyProgressEvent(ledger, {
    kind: "notice-dismissed", scopeRevision: 7,
  }));
  assert.equal(unchanged.state, "unchanged");
  assert.equal(context.writes, 2, "Dismissal does not create a write or completion");
});

test("T002 client returns a conflicting version for reconciliation without overwriting it", async () => {
  const context = await fixture();
  await context.client.commit(ledger => beginProgress(ledger, 8, "operation-a", context.login));
  const competing = applyProgressEvent((await context.client.read()).ledger, {
    kind: "site", scopeRevision: 8, operationId: "operation-a", login: context.login,
    outcome: "rejected", receiptId: "site-rejection",
  });
  context.beforeWrite = async () => {
    context.saved = { version: 2,
      sealed: await sealSecurityProgress(context.key, context.vaultId, 2, competing) };
  };
  const result = await context.client.commit(ledger => applyProgressEvent(ledger, {
    kind: "site", scopeRevision: 8, operationId: "operation-a", login: context.login,
    outcome: "accepted", receiptId: "site-acceptance",
  }));
  assert.equal(result.state, "reconcile");
  assert.equal(result.version, 2);
  assert.deepEqual(result.ledger, competing);
  assert.equal(context.writes, 2, "The client did not replay after a conflict");
  assert.equal(visibleProgress(result.ledger, 8, [context.login]).completed, 0);
});

test("T002 client hides progress after access withdrawal or an unreadable reply", async () => {
  const context = await fixture();
  await context.client.commit(ledger => beginProgress(ledger, 9, "operation-a", context.login));
  context.afterWrite = () => { context.authorized = false;
    throw new Error("Access withdrawn before reply"); };
  const result = await context.client.commit(ledger => applyProgressEvent(ledger, {
    kind: "site", scopeRevision: 9, operationId: "operation-a", login: context.login,
    outcome: "accepted", receiptId: "site-receipt",
  }));
  assert.deepEqual(result, { state: "unresolved" }, "No protected row is returned after withdrawal");
  await assert.rejects(context.client.read());
});

test("T002 client rejects unsealed secret fields before writing", async () => {
  const context = await fixture();
  await assert.rejects(context.client.commit(ledger => ({ ...ledger, password: "must not persist" })));
  assert.equal(context.writes, 0);
});
