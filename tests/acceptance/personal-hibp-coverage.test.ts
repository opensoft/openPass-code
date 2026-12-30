import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { openHumanVault } from "../../src/human-vault/store.ts";
import { employeeFixture } from "../fixtures/employee.ts";
const { readOwnerBreachMonitoringHead, saveOwnerBreachMonitoring } = await import(
  new URL("../../src/human-vault/web/breach-monitoring-client.mjs", import.meta.url).href);
// @ts-expect-error Exercise production encrypted Personal audit settings.
import { defaultBreachMonitoring, recordBreachAudit } from "../../src/human-vault/web/breach-monitoring.mjs";
// @ts-expect-error Exercise production vault encryption against disposable keys.
import { createKey, sealBreachMonitoring, sealLogin } from "../../src/human-vault/web/crypto.mjs";

test("opening a prior standalone store preserves monitoring ciphertext as historical", async t => {
  const directory = await mkdtemp(join(tmpdir(), "openpass-audit-upgrade-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, "vault.sqlite");
  const old = new DatabaseSync(path);
  old.exec("CREATE TABLE breach_monitoring (vault TEXT PRIMARY KEY, version INTEGER, sealed TEXT)");
  old.prepare("INSERT INTO breach_monitoring VALUES (?, ?, ?)")
    .run("legacy-vault", 1, '{"iv":"old","data":"ciphertext"}');
  old.close();
  const upgraded = openHumanVault(path);
  upgraded.close();
  const check = new DatabaseSync(path);
  try {
    const row = check.prepare("SELECT version, sealed, inventory_digest FROM breach_monitoring WHERE vault = ?")
      .get("legacy-vault");
    assert.equal(row?.version, 1);
    assert.equal(row?.sealed, '{"iv":"old","data":"ciphertext"}');
    assert.equal(row?.inventory_digest, null, "older coverage cannot become current by migration");
  } finally { check.close(); }
});

test("Personal audit head requires an atomic current inventory and never reveals coverage", async t => {
  const { signIn } = await employeeFixture(t);
  const alice = await signIn("alice", "studio");
  const bob = await signIn("bob", "studio");
  const vault = randomUUID();
  const unlocked = await createKey(vault, "disposable-audit-passphrase");
  await alice.request("/v1/vault", 201, "PUT", { id: vault,
    salt: unlocked.salt, wrapped: unlocked.wrapped });
  const path = "/v1/vault/" + vault + "/breach-monitoring";
  const api = (url: string, options?: { method: string; payload: object }) =>
    alice.request(url, 200, options?.method ?? "GET", options?.payload);
  const head = () => readOwnerBreachMonitoringHead(api, vault, () => true);
  const first = await head();
  assert.equal(first.present, false);
  assert.equal(first.current, false);
  assert.match(first.digest, /^[A-Za-z0-9_-]{43}$/);
  await bob.request(path + "/head", 403);

  const settings = defaultBreachMonitoring();
  const savedSettings = await saveOwnerBreachMonitoring(api, unlocked.key, vault,
    { version: 0 }, settings, () => true);
  assert.equal((await head()).current, false, "settings-only ciphertext is not an audit receipt");
  const item = randomUUID();
  await alice.request("/v1/vault/" + vault + "/items/" + item, 201, "PUT", {
    expectedVersion: 0, envelope: await sealLogin(unlocked.key, vault, item, 1, {
      title: "Disposable login", username: "synthetic@example.test",
      website: "https://example.test/login", password: "synthetic-secret", attachment: null,
    }),
  });
  const initial = await alice.request("/v1/vault/" + vault + "/items") as any[];
  const at = Date.now() - 1000;
  const result = { covered: 1, skipped: 0, held: 0, fetchedAt: new Date(at - 1000).toISOString(),
    coveredDomains: ["example.test"] };
  const policy = recordBreachAudit(settings, result, at);
  const savedAudit = await saveOwnerBreachMonitoring(api, unlocked.key, vault,
    savedSettings, policy, () => true, initial);
  assert.equal(savedAudit.version, 2);
  const current = await head();
  assert.equal(current.current, true);
  assert.equal(current.version, 2);
  assert.equal(JSON.stringify(current).includes("example.test"), false);
  assert.equal(JSON.stringify(await alice.request(path)).includes("example.test"), false);

  const added = randomUUID();
  await alice.request("/v1/vault/" + vault + "/items/" + added, 201, "PUT", {
    expectedVersion: 0, envelope: await sealLogin(unlocked.key, vault, added, 1, {
      title: "Second login", username: "second@example.test",
      website: "https://example.test/other", password: "another-synthetic-secret", attachment: null,
    }),
  });
  assert.equal((await head()).current, false, "a new item invalidates the earlier receipt");
  const nextPolicy = recordBreachAudit(policy, { ...result, covered: 2 }, at + 2);
  await alice.request(path, 409, "PUT", { expectedVersion: 2,
    sealed: await sealBreachMonitoring(unlocked.key, vault, 3, nextPolicy),
    inventory: initial.map(row => ({ id: row.id, version: row.version, archived: Boolean(row.archived) })) });
  assert.equal((await head()).version, 2, "stale final inventory cannot advance the receipt");
  const fresh = await alice.request("/v1/vault/" + vault + "/items") as any[];
  await saveOwnerBreachMonitoring(api, unlocked.key, vault,
    savedAudit, nextPolicy, () => true, fresh);
  assert.equal((await head()).current, true);
  await alice.request("/v1/vault/" + vault + "/items/" + item + "/archive", 200, "PUT",
    { expectedVersion: 1, archived: true });
  assert.equal((await head()).current, false, "archiving an item invalidates current coverage");
  const archived = await alice.request("/v1/vault/" + vault + "/items") as any[];
  const afterArchive = recordBreachAudit(nextPolicy, result, at + 3);
  await saveOwnerBreachMonitoring(api, unlocked.key, vault,
    { version: 3 }, afterArchive, () => true, archived);
  assert.equal((await head()).current, true);
  await saveOwnerBreachMonitoring(api, unlocked.key, vault,
    { version: 4 }, { ...afterArchive, enabled: true }, () => true);
  assert.equal((await head()).current, false, "an unproven settings write cannot preserve current status");
});
