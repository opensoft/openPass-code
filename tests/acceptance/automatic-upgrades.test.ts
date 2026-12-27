import assert from "node:assert/strict";
import { test } from "node:test";

const { bindApprovedUpgradeBatch, revalidateUpgradeTarget } = await import(
  new URL("../../src/human-vault/web/automatic-upgrades.mjs", import.meta.url).href);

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
