import assert from "node:assert/strict";
import { test } from "node:test";

const { bindApprovedUpgradeBatch, checkUpgradeSiteScope, prepareApprovedUpgradeAttempt,
  revalidateUpgradeTarget, reviewPendingUpgrade, reviewUpgradeLogins } = await import(
  new URL("../../src/human-vault/web/automatic-upgrades.mjs", import.meta.url).href);
const { importVaultKey, openUpgradePending, sealLogin, sealUpgradePending } = await import(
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

test("each adapter step stays on the approved account and exact HTTPS origin", () => {
  const entry = login();
  const batch = bindApprovedUpgradeBatch("vault-1", [entry], [entry.id], adapters);
  const step = { kind: "account-check", documentUrl: "https://example.test/settings/password",
    account: "owner@example.test" };
  for (const kind of ["account-check", "submit-change", "verify-outcome"]) {
    assert.equal(checkUpgradeSiteScope(batch, entry.id, entry, "vault-1", adapter,
      { ...step, kind }), batch.targets[0]);
  }
  for (const documentUrl of ["http://example.test/settings/password",
    "https://other.test/settings/password", "https://example.test.evil.test/settings/password",
    "https://someone@example.test/settings/password", "invalid-url"]) {
    assert.throws(() => checkUpgradeSiteScope(batch, entry.id, entry, "vault-1", adapter,
      { ...step, documentUrl }), TypeError);
  }
  for (const changed of [
    { ...step, account: "other@example.test" },
    { ...step, kind: "unqualified-step" },
    { ...step, kind: "mfa-response" },
  ]) assert.throws(() => checkUpgradeSiteScope(batch, entry.id, entry, "vault-1", adapter, changed), TypeError);
  assert.throws(() => checkUpgradeSiteScope(batch, entry.id, login("item-1", 2),
    "vault-1", adapter, step), TypeError);
  assert.throws(() => checkUpgradeSiteScope(batch, entry.id, entry,
    "vault-2", adapter, step), TypeError);
  assert.throws(() => checkUpgradeSiteScope(batch, entry.id, entry,
    "vault-1", { ...adapter, version: "2" }, step), TypeError);
});

test("MFA continuation requires an unconsumed, current challenge for the same approved target", () => {
  const entry = login();
  const batch = bindApprovedUpgradeBatch("vault-1", [entry], [entry.id], adapters);
  const step = { kind: "mfa-response", documentUrl: "https://example.test/mfa",
    account: "owner@example.test", challengeId: "site-challenge-1" };
  const activeChallenge = { id: step.challengeId, origin: adapter.origin, account: step.account,
    vaultId: "vault-1", itemId: entry.id, itemVersion: entry.version,
    adapterId: adapter.id, adapterVersion: adapter.version, documentUrl: step.documentUrl,
    consumed: false, expiresAt: Date.now() + 60_000 };
  assert.equal(checkUpgradeSiteScope(batch, entry.id, entry, "vault-1", adapter,
    { ...step, activeChallenge }), batch.targets[0]);
  for (const altered of [
    { id: "other-challenge" }, { origin: "https://other.test" }, { account: "other@example.test" },
    { vaultId: "vault-2" }, { itemId: "other-item" }, { itemVersion: 2 },
    { adapterId: "other-adapter" }, { adapterVersion: "2" },
    { documentUrl: "https://example.test/other-mfa" }, { consumed: true },
    { expiresAt: Date.now() - 1 },
  ]) assert.throws(() => checkUpgradeSiteScope(batch, entry.id, entry, "vault-1", adapter,
    { ...step, activeChallenge: { ...activeChallenge, ...altered } }), TypeError);
  assert.throws(() => checkUpgradeSiteScope(batch, entry.id, entry, "vault-1", adapter,
    { ...step, documentUrl: "https://other.test/mfa", activeChallenge }), TypeError);
  assert.equal(JSON.stringify(batch).includes("site-challenge"), false);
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

test("upgrade review prioritizes evidence and keeps unqualified or ambiguous accounts guided", () => {
  const exposed = login("exposed", 1, "exposed@example.test");
  const weak = login("weak", 1, "weak@example.test");
  const advisory = login("advisory", 1, "advisory@example.test");
  const ordinary = login("ordinary", 1, "ordinary@example.test");
  const duplicate = login("duplicate", 1, "ordinary@example.test");
  const invalid = login("invalid", 1, "invalid@example.test", "http://example.test");
  const rows: Array<{ id: string; eligible: boolean; reason: string; handoffOrigin: string }> = reviewUpgradeLogins([
    ordinary, advisory, weak, exposed, duplicate, invalid,
    { ...login("archived"), archived: true },
    { ...login("note"), summary: { ...login().summary, type: "secure-note" } }], [
    { id: exposed.id, flags: ["exposed"] }, { id: weak.id, flags: ["weak"] },
    { id: advisory.id, flags: ["breach"] },
  ], adapters);
  assert.deepEqual(rows.map(row => row.id), ["exposed", "weak", "advisory", "duplicate", "invalid", "ordinary"]);
  assert.deepEqual(rows.filter(row => row.eligible).map(row => row.id), ["exposed", "weak", "advisory"]);
  assert.match(rows.find(row => row.id === "ordinary")?.reason ?? "", /Multiple saved logins/);
  assert.match(rows.find(row => row.id === "invalid")?.reason ?? "", /exact HTTPS/);
  assert.equal(rows.find(row => row.id === "invalid")?.handoffOrigin, "");
  assert.equal(rows.find(row => row.id === "duplicate")?.handoffOrigin, adapter.origin);
  assert.equal(JSON.stringify(rows).includes("not-in-approval"), false);
  const guided: Array<{ eligible: boolean; handoffOrigin: string }> = reviewUpgradeLogins([weak], [], new Map());
  assert.deepEqual(guided.map(row => row.eligible), [false]);
  assert.equal(guided[0]?.handoffOrigin, adapter.origin);
  const unsafe: Array<{ handoffOrigin: string }> = reviewUpgradeLogins([
    login("http", 1, "owner@example.test", "http://example.test"),
    login("userinfo", 1, "other@example.test", "https://someone@example.test"),
    login("malformed", 1, "third@example.test", "invalid-url"),
  ], [], new Map());
  assert.deepEqual(unsafe.map(row => row.handoffOrigin), ["", "", ""]);
  assert.throws(() => reviewUpgradeLogins([weak], [], {}), TypeError);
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

const siteAdapter = { ...adapter, passwordRules: {
  maximumLength: 24, minimumLength: 16,
  allowedCharacters: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
  requiredGroups: ["abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"],
} };

async function preparedFixture() {
  const key = await importVaultKey(crypto.getRandomValues(new Uint8Array(32)));
  const previousPassword = "old-synthetic-password";
  const item = login();
  item.envelope = await sealLogin(key, "vault-1", item.id, item.version,
    { title: item.summary.title, username: item.summary.username,
      website: item.summary.website, password: previousPassword });
  const batch = bindApprovedUpgradeBatch("vault-1", [item], [item.id],
    new Map([[siteAdapter.origin, siteAdapter]]));
  return { key, previousPassword, item, batch };
}

test("approved attempt persists a site-rule password before a site callback receives secrets", async () => {
  const { key, previousPassword, item, batch } = await preparedFixture();
  const order: string[] = [];
  let stored: any;
  const result = await prepareApprovedUpgradeAttempt({
    batch, id: item.id, entry: item, vaultId: "vault-1", adapter: siteAdapter,
    currentOrigin: siteAdapter.origin, key, active: () => true,
    begin: async (record: any) => {
      order.push("pending");
      stored = record;
      assert.equal(record.item, item.id);
      assert.equal(record.expectedVersion, item.version);
      assert.equal(JSON.stringify(record).includes(previousPassword), false);
      return { attempt: "synthetic-attempt", stateVersion: 1 };
    },
    proceed: async (change: any) => {
      order.push("site");
      assert.ok(stored);
      assert.equal(change.previousPassword, previousPassword);
      assert.equal(change.candidatePassword.length, 24);
      assert.notEqual(change.candidatePassword, previousPassword);
      assert.equal(change.target.account, item.summary.username);
    },
  });
  assert.deepEqual(order, ["pending", "site"]);
  assert.deepEqual(result, { item: item.id, attempt: "synthetic-attempt", stateVersion: 1 });
  const opened = await openUpgradePending(key, "vault-1", item.id, stored.sealed);
  assert.equal(opened.previousPassword, previousPassword);
  assert.equal(opened.candidatePassword.length, 24);
  assert.equal(JSON.stringify(result).includes(opened.candidatePassword), false);
});

test("stale approval, rejected pending write and lock never reach the site callback", async () => {
  const { key, item, batch } = await preparedFixture();
  let siteCalls = 0;
  let pendingCalls = 0;
  const options = {
    batch, id: item.id, entry: item, vaultId: "vault-1", adapter: siteAdapter,
    currentOrigin: siteAdapter.origin, key, active: () => true,
    begin: async () => { pendingCalls++; return { attempt: "synthetic-attempt", stateVersion: 1 }; },
    proceed: async () => { siteCalls++; },
  };
  await assert.rejects(prepareApprovedUpgradeAttempt({ ...options,
    entry: { ...item, version: 2 } }), TypeError);
  await assert.rejects(prepareApprovedUpgradeAttempt({ ...options,
    adapter: { ...siteAdapter, passwordRules: undefined } }), TypeError);
  await assert.rejects(prepareApprovedUpgradeAttempt({ ...options,
    adapter: { ...siteAdapter, passwordRules: {} } }), TypeError);
  assert.equal(pendingCalls, 0);
  await assert.rejects(prepareApprovedUpgradeAttempt({ ...options,
    begin: async () => { pendingCalls++; throw new Error("write uncertain"); } }), /write uncertain/);
  assert.equal(siteCalls, 0);
  await assert.rejects(prepareApprovedUpgradeAttempt({ ...options,
    begin: async () => { pendingCalls++; return { attempt: "synthetic-attempt", stateVersion: 1 }; },
    active: (() => {
      let calls = 0;
      return () => ++calls < 4;
    })(),
  }), { name: "AbortError" });
  assert.equal(siteCalls, 0);
  assert.equal(pendingCalls, 2);
});
