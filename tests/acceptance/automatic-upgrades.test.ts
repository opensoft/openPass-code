import assert from "node:assert/strict";
import { test } from "node:test";

const { bindApprovedUpgradeBatch, revalidateUpgradeTarget, reviewPendingUpgrade } = await import(
  new URL("../../src/human-vault/web/automatic-upgrades.mjs", import.meta.url).href);
const { importVaultKey, sealUpgradePending } = await import(
  new URL("../../src/human-vault/web/crypto.mjs", import.meta.url).href);

const adapter = { id: "synthetic-site", version: "1", origin: "https://example.test" };
const adapters = new Map([[adapter.origin, adapter]]);
const login = (id = "item-1", version = 1, username = "owner@example.test",
  website = "https://example.test/account") => ({ id, version, envelope: {}, archived: false,
  summary: { type: "login", username, website, title: "Synthetic login", password: "not-in-approval" } });

test("an approved batch binds the vault, account, revision, site and adapter without secrets", () => {
  const first = login();
  const second = login("item-2", 4, "other@example.test");
  const batch = bindApprovedUpgradeBatch("vault-1", [first, second], ["item-1", "item-2"], adapters);
  assert.equal(batch.targets.length, 2);
  assert.deepEqual(batch.targets[0], { id: "item-1", version: 1, account: "owner@example.test",
    origin: adapter.origin, adapterId: adapter.id, adapterVersion: adapter.version });
  assert.equal(JSON.stringify(batch).includes("not-in-approval"), false);
  assert.equal(revalidateUpgradeTarget(batch, "item-1", first, "vault-1", adapter, adapter.origin), batch.targets[0]);
});

test("approval refuses stale revisions, changed accounts, origins, adapters and vaults", () => {
  const batch = bindApprovedUpgradeBatch("vault-1", [login()], ["item-1"], adapters);
  const cases = [
    [login("item-1", 2), "vault-1", adapter, adapter.origin],
    [login("item-1", 1, "someone@example.test"), "vault-1", adapter, adapter.origin],
    [login("item-1", 1, "owner@example.test", "https://sub.example.test"), "vault-1", adapter, adapter.origin],
    [login(), "vault-2", adapter, adapter.origin],
    [login(), "vault-1", { ...adapter, version: "2" }, adapter.origin],
    [login(), "vault-1", adapter, "https://neighbor.test"],
  ] as const;
  for (const [entry, vault, currentAdapter, origin] of cases) {
    assert.throws(() => revalidateUpgradeTarget(batch, "item-1", entry, vault, currentAdapter, origin), TypeError);
  }
});

test("only active exact-origin logins with distinct accounts can enter an approved batch", () => {
  for (const entry of [
    { ...login(), archived: true },
    { ...login(), envelope: null },
    { ...login(), summary: { ...login().summary, type: "secure-note" } },
    login("item-1", 1, "owner@example.test", "http://example.test"),
    login("item-1", 1, "owner@example.test", "https://someone@example.test"),
    login("item-1", 1, "owner@example.test", "https://example.test.evil.test"),
  ]) assert.throws(() => bindApprovedUpgradeBatch("vault-1", [entry], ["item-1"], adapters), TypeError);
  assert.throws(() => bindApprovedUpgradeBatch("vault-1", [login()], ["item-1", "item-1"], adapters), TypeError);
  assert.throws(() => bindApprovedUpgradeBatch("vault-1", [login(), login()], ["item-1"], adapters), TypeError);
  assert.throws(() => bindApprovedUpgradeBatch("vault-1", [login()], ["unknown"], adapters), TypeError);
  assert.throws(() => bindApprovedUpgradeBatch("vault-1", [login(), login("item-2")],
    ["item-1", "item-2"], adapters), TypeError);
  assert.throws(() => bindApprovedUpgradeBatch("vault-1", [login()], ["item-1"],
    new Map([[adapter.origin, { ...adapter, origin: "https://other.test" }]])), TypeError);
});

test("unlocked pending review reports scope and uncertainty without exposing passwords", async () => {
  const key = await importVaultKey(crypto.getRandomValues(new Uint8Array(32)));
  const entry = login();
  const bound = bindApprovedUpgradeBatch("vault-1", [entry], [entry.id], adapters).targets[0];
  const previousPassword = "previous-synthetic-password";
  const candidatePassword = "candidate-synthetic-password-123";
  const sealed = await sealUpgradePending(key, "vault-1", bound,
    { previousPassword, candidatePassword, stage: "submitted-unverified" });
  const record = { item: entry.id, expectedVersion: entry.version, stateVersion: 2,
    requiresVerification: false, sealed };
  const review = await reviewPendingUpgrade(key, "vault-1", record, [entry]);
  assert.deepEqual(review, { itemId: entry.id, title: "Synthetic login", itemChanged: false,
    needsSiteCheck: true, stage: "submitted-unverified" });
  for (const secret of [previousPassword, candidatePassword, entry.summary.username]) {
    assert.equal(JSON.stringify(review).includes(secret), false);
  }
  assert.equal(await reviewPendingUpgrade(key, "vault-1", null, [entry]), null);
  assert.equal((await reviewPendingUpgrade(key, "vault-1",
    { ...record, requiresVerification: true }, [entry])).needsSiteCheck, true);
  await assert.rejects(reviewPendingUpgrade(key, "other-vault", record, [entry]));
  await assert.rejects(reviewPendingUpgrade(key, "vault-1", { ...record, expectedVersion: 2 }, [entry]));
});

test("pending review marks changed, archived and missing logins unsafe to resume", async () => {
  const key = await importVaultKey(crypto.getRandomValues(new Uint8Array(32)));
  const entry = login();
  const bound = bindApprovedUpgradeBatch("vault-1", [entry], [entry.id], adapters).targets[0];
  const record = { item: entry.id, expectedVersion: entry.version, stateVersion: 1,
    requiresVerification: false, sealed: await sealUpgradePending(key, "vault-1", bound,
      { previousPassword: "previous-synthetic-password", candidatePassword: "candidate-synthetic-password-123" }) };
  assert.equal((await reviewPendingUpgrade(key, "vault-1", record, [entry])).needsSiteCheck, false);
  for (const changed of [
    { ...entry, version: 2 },
    { ...entry, archived: true },
    { ...entry, summary: { ...entry.summary, username: "another@example.test" } },
    { ...entry, summary: { ...entry.summary, website: "https://different.test" } },
  ]) assert.equal((await reviewPendingUpgrade(key, "vault-1", record, [changed])).itemChanged, true);
  assert.equal((await reviewPendingUpgrade(key, "vault-1", record, [])).itemChanged, true);
  await assert.rejects(reviewPendingUpgrade(key, "vault-1", { ...record, sealed: { ...record.sealed,
    data: "invalid" } }, [entry]));
});
