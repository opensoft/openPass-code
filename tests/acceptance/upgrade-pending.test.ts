import assert from "node:assert/strict";
import { test } from "node:test";

const { importVaultKey, openUpgradePending, sealUpgradePending } = await import(
  new URL("../../src/human-vault/web/crypto.mjs", import.meta.url).href);

const target = { id: "login-1", version: 3, account: "owner@example.test",
  origin: "https://example.test", adapterId: "synthetic-site", adapterVersion: "2" };
const passwords = { previousPassword: "old-synthetic-secret", candidatePassword: "new-synthetic-secret-123" };
const newKey = async () => importVaultKey(crypto.getRandomValues(new Uint8Array(32)));

test("pending upgrade encrypts both passwords and its account, origin and stage across serialization", async () => {
  const key = await newKey();
  const sealed = await sealUpgradePending(key, "vault-1", target, passwords);
  const stored = JSON.stringify(sealed);
  for (const value of [...Object.values(passwords), target.account, target.origin, "prepared"]) {
    assert.equal(stored.includes(value), false);
  }
  assert.deepEqual(await openUpgradePending(key, "vault-1", target.id, JSON.parse(stored)),
    { format: "openpass-upgrade-pending-v1", target, ...passwords, stage: "prepared" });

  const uncertain = await sealUpgradePending(key, "vault-1", target,
    { ...passwords, stage: "submitted-unverified" });
  assert.equal((await openUpgradePending(key, "vault-1", target.id, uncertain)).stage, "submitted-unverified");
});

test("pending upgrade refuses the wrong vault, item, key and changed ciphertext", async () => {
  const key = await newKey();
  const sealed = await sealUpgradePending(key, "vault-1", target, passwords);
  await assert.rejects(openUpgradePending(key, "vault-2", target.id, sealed));
  await assert.rejects(openUpgradePending(key, "vault-1", "login-2", sealed));
  await assert.rejects(openUpgradePending(await newKey(), "vault-1", target.id, sealed));
  const changed = { ...sealed, data: (sealed.data.startsWith("A") ? "B" : "A") + sealed.data.slice(1) };
  await assert.rejects(openUpgradePending(key, "vault-1", target.id, changed));
});

test("pending upgrade refuses invalid target, stage and passwords before storage", async () => {
  const key = await newKey();
  for (const [bound, values] of [
    [{ ...target, origin: "https://example.test/path" }, passwords],
    [{ ...target, origin: "http://example.test" }, passwords],
    [{ ...target, version: 0 }, passwords],
    [target, { ...passwords, stage: "accepted" }],
    [target, { ...passwords, candidatePassword: passwords.previousPassword }],
  ] as const) {
    assert.throws(() => sealUpgradePending(key, "vault-1", bound, values), TypeError);
  }
});
