import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { rm } from "node:fs/promises";
import { keyFile, employeeFixture, employeeStores } from "../fixtures/employee.ts";
import { test } from "node:test";
import { companyVaults, recoveryDescriptor, releaseKey } from "../../src/human-vault/company-keys.ts";
// @ts-expect-error Client module is exercised directly on the Node Web Crypto runtime.
import { sealWork, openWork } from "../../src/human-vault/web/employee-crypto.mjs";

// @ts-expect-error Use the actual Personal client to verify the private baseline.
import { createKey, sealLogin, unlockKey, openItemSecret } from "../../src/human-vault/web/crypto.mjs";

const work = { title: "Synthetic work", username: "fixture", password: "fixture-only-secret", website: "https://example.test",
  attachment: { name: "sample.txt", data: "aGVsbG8=" } };
test("Employee activity and repeated unlock cannot restart the original sign-in window", async t => {
  const { signIn, advance, db } = await employeeFixture(t);
  const user = await signIn("alice", "studio");
  const start = await user.act("unlock");
  for (let i = 0; i < 14; i++) {
    advance(20_000);
    await user.act("list");
  }
  advance(19_000);
  assert.equal((await user.act("unlock")).until, start.until);
  await user.act("list");
  advance(1000);
  await user.act("list", {}, 403);
  await user.act("unlock", {}, 403);
  await user.request("/v1/session", 200);
  await user.request("/v1/vault-directory", 200);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM employee_items").get()?.n, 0);
  const renewed = await signIn("alice", "studio");
  assert.equal((await renewed.act("unlock")).until - start.until, 300_000);
});

test("Employee handles remain company-specific in one signed-in session", async t => {
  const { signIn, advance } = await employeeFixture(t);
  const alice = await signIn("alice");
  const studio = await alice.act("unlock");
  const other = await alice.request("/v1/employee/unlock", 200, "POST",
    { company: "other", details: {} });
  assert.notEqual(studio.handle, other.handle);
  await alice.act("list");
  await alice.request("/v1/employee/list", 200, "POST",
    { company: "other", handle: other.handle, details: {} });
  await alice.request("/v1/employee/list", 403, "POST",
    { company: "other", handle: studio.handle, details: {} });
  await alice.request("/v1/employee/lock", 200, "POST",
    { company: "other", handle: other.handle, details: {} });
  await alice.request("/v1/employee/list", 403, "POST",
    { company: "other", handle: other.handle, details: {} });
  await alice.act("list");
  const reopened = await alice.request("/v1/employee/unlock", 200, "POST",
    { company: "other", details: {} });
  assert.notEqual(reopened.handle, other.handle);
  await alice.request("/v1/employee/list", 403, "POST",
    { company: "other", handle: other.handle, details: {} });
  await alice.request("/v1/employee/list", 200, "POST",
    { company: "other", handle: reopened.handle, details: {} });
  assert.equal(reopened.until, studio.until, "A second company cannot renew sign-in assurance");
  advance(300_000);
  await alice.act("list", {}, 403);
  await alice.request("/v1/employee/list", 403, "POST",
    { company: "other", handle: reopened.handle, details: {} });
});

test("company recovery binds each sealed revision to one tenant, company, item and current key", async t => {
  const key = await keyFile(t);
  const config = { id: "studio", tenant: "test", superAdmins: ["custodian"], keys: [key] };
  const policy = companyVaults([config])[0]!;
  assert.throws(() => companyVaults([config, { ...config, id: "other" }]));
  const scope = "test-scope";
  const id = randomUUID();
  const descriptor = recoveryDescriptor(policy, scope);
  const sealed = await sealWork(descriptor, id, 1, work);
  const release = () => releaseKey(policy, scope, id, 1, sealed);
  const opened = await openWork(scope, id, 1, sealed, release());
  assert.deepEqual(opened, work);
  const next = await keyFile(t);
  const rotated = companyVaults([{ ...config, keys: [next, key] }])[0]!;
  const updated = await sealWork(recoveryDescriptor(rotated, scope), id, 2, work);
  assert.equal(updated.kid, next.id);
  assert.ok(releaseKey(rotated, scope, id, 1, sealed) === release());
  assert.deepEqual(await openWork(scope, id, 2, updated, releaseKey(rotated, scope, id, 2, updated)), work);
  assert.throws(() => releaseKey(policy, scope, id, 2, sealed));
  assert.throws(() => releaseKey(policy, "elsewhere", id, 1, sealed));
  assert.throws(() => releaseKey(policy, scope, randomUUID(), 1, sealed));
  assert.throws(() => releaseKey(policy, scope, id, 1, { ...sealed, data: "AAAA" }));
  await rm(key.path);
  assert.throws(release);
});

const reason = "continuity";
test("Employee needs signed fresh assurance independently of access to Personal", async t => {
  const fixture = await employeeFixture(t, false);
  const alice = await fixture.signIn("alice");
  await alice.request("/v1/vault-directory");
  await alice.act("unlock", {}, 403);
  await alice.request("/v1/session");
});

test("unshared company work, retained revisions, scope, audit and key outage", async t => {
  const { key, db, signIn, advance } = await employeeFixture(t);
  const alice = await signIn("alice");
  const admin = await signIn("admin");
  const owner = await signIn("super");
  const bob = await signIn("bob");
  const outside = await signIn("outside", "other");
  const item = randomUUID();
  const directory = await alice.request("/v1/vault-directory");
  assert.deepEqual(directory.businesses.map((b: { id: string; employee: boolean }) => [b.id, b.employee]),
    [["studio", true], ["other", true]]);
  await alice.act("list", {}, 403);
  const encryption = await alice.act("unlock");
  const recovery = await owner.act("unlock");
  await bob.act("unlock");
  await outside.act("unlock");
  assert.equal((await admin.act("unlock")).superAdmin, false);
  await admin.act("inventory", { reason }, 403);
  await owner.act("inventory", {}, 400);
  await owner.act("inventory", { reason: "free text" }, 403);
  const foreign = await sealWork(encryption, item, 1, { ...work, passkey: "unsupported" });
  await alice.act("save", { item, generation: 0, sealed: foreign }, 400);
  const first = await sealWork(encryption, item, 1, work);
  await alice.act("save", { item, generation: 0, sealed: { ...first, extra: true } }, 400);
  const { data, iv, kid, wrapped } = first;
  await alice.act("save", { item, generation: 0, sealed: { data, iv, kid } }, 400);
  await alice.act("save", { item, generation: 0, sealed: { data, iv, kid, other: wrapped } }, 400);
  await alice.act("save", { item, generation: 0, sealed: { wrapped, kid, iv, data } });
  const second = await sealWork(encryption, item, 2, { ...work, password: "fixture-next" });
  await alice.act("save", { item, generation: 1, sealed: first }, 400);
  await alice.act("save", { item, generation: 1, sealed: second });
  const snapshot = (await alice.act("list")).items[0];
  assert.equal(snapshot.holder, "user:alice");
  assert.equal(snapshot.creator, "alice");
  assert.equal(snapshot.revision, 2);
  const request = { item, generation: 2, revision: 1 };
  for (const user of [admin, bob, owner]) {
    assert.deepEqual((await user.act("list")).items, []);
    await user.act("read", request, 403);
  }
  await outside.act("recover", { ...request, reason }, 409);
  await admin.act("recover", { ...request, reason }, 403);
  await owner.act("recover", { ...request, item: randomUUID(), reason }, 409);
  const inventory = await owner.act("inventory", { reason });
  assert.equal(inventory.items.length, 1);
  assert.equal(JSON.stringify(inventory).includes(work.title), false);
  const previous = await owner.act("recover", { ...request, reason });
  assert.deepEqual(await openWork(recovery.scope, item, 1, previous.sealed, previous.key), work);
  db.exec("CREATE TRIGGER no_release BEFORE INSERT ON employee_events WHEN NEW.outcome='released' BEGIN SELECT RAISE(ABORT, 'no audit'); END;");
  await owner.act("recover", { ...request, reason }, 503);
  db.exec("DROP TRIGGER no_release");
  const third = await sealWork(encryption, item, 3, work);
  await rm(key.path);
  await alice.act("save", { item, generation: 2, sealed: third }, 503);
  await owner.act("recover", { ...request, reason }, 503);
  assert.equal((await alice.act("list")).items[0].revision, 2);
  for (const table of ["employee_items", "employee_history", "employee_events"]) {
    const text = JSON.stringify(db.prepare("SELECT * FROM " + table).all());
    for (const excluded of [work.password, work.title, work.attachment.name, previous.key]) assert.ok(!text.includes(excluded));
  }
  const emergency = await signIn("super");
  assert.equal((await emergency.act("unlock")).unavailable, true);
  await emergency.act("depart", { reason: "departure", subject: "alice" });
  await alice.act("list", {}, 403);
  assert.equal((await emergency.act("inventory", { reason })).items[0].holder, null);
  const stale = await signIn("super", "other");
  await stale.act("unlock", {}, 403);
  advance(301_000);
  await owner.act("inventory", { reason }, 403);
});

type Store = Awaited<ReturnType<typeof employeeFixture>>;
type Member = Awaited<ReturnType<Store["signIn"]>>;

async function seedPersonal(alice: Member, versions = 1) {
  const personal = randomUUID();
  const personalItem = randomUUID();
  const pass = randomUUID();
  const { key: personalKey, ...wrapped } = await createKey(personal, pass);
  await alice.request("/v1/vault", 201, "PUT", { id: personal, ...wrapped });
  const path = "/v1/vault/" + personal + "/items/" + personalItem;
  const passwords: string[] = [];
  for (let version = 1; version <= versions; version++) {
    const password = randomUUID();
    passwords.push(password);
    const envelope = await sealLogin(personalKey, personal, personalItem, version, { ...work, password });
    await alice.request(path, 201, "PUT", { expectedVersion: version - 1, envelope });
  }
  const privateVault = await alice.request("/v1/vault");
  const before = await alice.request(path);
  assert.equal(before.length, versions);
  async function verifyPersonal(member: Member) {
    assert.deepEqual(await member.request("/v1/vault"), privateVault);
    const after = await member.request(path);
    assert.ok(Array.isArray(after));
    assert.deepEqual(after, before);
    const privateKey = await unlockKey(personal, privateVault.key, pass);
    for (const revision of after) {
      const original = await openItemSecret(privateKey, personal, personalItem, revision, "login");
      assert.equal(original.password, passwords[revision.version - 1]);
    }
  }
  return { personal, personalItem, path, before, verifyPersonal };
}

async function prepareRollback(store: Store) {
  const { db, signIn, restart } = store;
  const legacy = await signIn("alice");
  await legacy.act("unlock", {}, 403);
  const { personal, verifyPersonal } = await seedPersonal(legacy, 2);
  const binding = db.prepare("SELECT issuer, tenant, subject FROM vaults WHERE id=?").get(personal);
  assert.ok(binding);
  // Count even transient writes that a later update might otherwise hide.
  db.exec("CREATE TABLE legacy_writes (op TEXT)");
  for (const table of ["vaults", "revisions", "attachments"]) {
    for (const op of ["INSERT", "UPDATE", "DELETE"]) {
      db.exec(`CREATE TRIGGER watch_${table}_${op} AFTER ${op} ON ${table}
        BEGIN INSERT INTO legacy_writes VALUES ('${op}'); END;`);
    }
  }
  await restart("super");
  const alice = await signIn("alice");
  await verifyPersonal(alice);
  const key = await alice.act("unlock");
  assert.deepEqual((await alice.act("list")).items, []);
  const item = randomUUID();
  const versions = [1, 2].map(() => ({ ...work, password: randomUUID() }));
  for (const [generation, login] of versions.entries()) {
    const sealed = await sealWork(key, item, generation + 1, login);
    await alice.act("save", { item, generation, sealed });
  }
  const owner = await signIn("super");
  await owner.act("unlock");
  await owner.act("depart", { subject: "alice", reason: "departure" });
  const queue = (await owner.act("inventory", { reason })).items;
  assert.equal(queue.length, 1);
  assert.equal(queue[0].id, item);
  assert.equal(queue[0].holder, null);
  assert.equal(queue[0].rotate, true);
  const generation = queue[0].generation;
  await owner.act("preview", { item, generation, recipient: "user:bob", reason });
  const history = db.prepare("SELECT * FROM employee_history ORDER BY revision").all();
  const events = db.prepare("SELECT * FROM employee_events ORDER BY rowid").all();
  assert.equal(history.length, 2);
  assert.ok(events.length > 0);
  return { store, binding, personal, verifyPersonal, owner, queue, history, events, versions, item, generation };
}

test("switching two services and rolling Employee back preserves each Personal and interrupted recovery", async t => {
  const [first, second] = await employeeStores(t);
  assert.ok(first && second);
  assert.notEqual(first.origin, second.origin);
  assert.notEqual(first.key.id, second.key.id);
  const a = await prepareRollback(first);
  const b = await prepareRollback(second);
  assert.deepEqual(a.binding, b.binding);
  assert.notEqual(a.personal, b.personal);
  for (const { store, owner, verifyPersonal } of [a, b]) {
    await store.restart(null);
    await owner.act("inventory", { reason }, 401);
    const independent = await store.signIn("alice");
    await independent.act("unlock", {}, 403);
    await verifyPersonal(independent);
  }
  for (const { store, item, generation, queue, versions, history, events, verifyPersonal } of [b, a]) {
    await store.restart("super");
    const member = await store.signIn("alice");
    await member.act("unlock", {}, 403);
    await verifyPersonal(member);
    const owner = await store.signIn("super");
    const key = await owner.act("unlock");
    assert.deepEqual((await owner.act("inventory", { reason })).items, queue);
    for (const [index, expected] of versions.entries()) {
      const revision = index + 1;
      const value = await owner.act("recover", { item, generation, revision, reason });
      assert.deepEqual(await openWork(key.scope, item, revision, value.sealed, value.key), expected);
    }
    assert.deepEqual(store.db.prepare("SELECT * FROM employee_history ORDER BY revision").all(), history);
    assert.deepEqual(store.db.prepare("SELECT * FROM employee_events ORDER BY rowid LIMIT ?").all(events.length), events);
    assert.deepEqual(store.db.prepare("SELECT * FROM legacy_writes").all(), []);
  }
});

test("departure queues work and retry preserves history, other grants, Personal and unrelated memberships", async t => {
  const { signIn, db, restart } = await employeeFixture(t);
  const alice = await signIn("alice");
  const bob = await signIn("bob");
  const chris = await signIn("chris");
  const admin = await signIn("admin");
  const owner = await signIn("super");
  const other = await signIn("alice", "other");
  const key = await alice.act("unlock");
  await Promise.all([bob.act("unlock"), chris.act("unlock"), owner.act("unlock"), admin.act("unlock"), other.act("unlock")]);
  const { personalItem, path, before, verifyPersonal } = await seedPersonal(alice);
  await owner.act("recover", { item: personalItem, generation: 1, revision: 1, reason }, 409);
  await owner.request(path, 403);
  await owner.act("preview", { item: personalItem, generation: 1, recipient: "user:bob", reason }, 409);
  const first = randomUUID();
  const second = randomUUID();
  for (const item of [first, second]) {
    const sealed = await sealWork(key, item, 1, work);
    await alice.act("save", { item, generation: 0, sealed });
  }
  const group = "owners";
  const membership = (subject: string, active: boolean) =>
    admin.request("/v1/organization/membership", 200, "PUT", { group, subject, active });
  await admin.request("/v1/organization/group", 201, "POST", { group });
  await membership("bob", true);
  await alice.act("grant", { item: first, generation: 1, recipient: "user:chris", role: "viewer" });
  await alice.act("grant", { item: first, generation: 2, recipient: "group:owners", role: "editor" });
  await alice.act("grant", { item: first, generation: 3, recipient: "user:outside", role: "editor" }, 403);
  const update = { item: first, generation: 3, sealed: await sealWork(key, first, 2, work) };
  await chris.act("save", update, 403);
  await bob.act("save", update);
  await alice.act("grant", { item: first, generation: 4, recipient: "group:owners", role: "remove" });
  assert.deepEqual((await bob.act("list")).items, []);
  assert.equal((await chris.act("list")).items[0].revision, 2);
  await admin.act("depart", { subject: "alice", reason }, 403);
  await owner.act("depart", { subject: "alice", reason: "departure" });
  await alice.act("list", {}, 403);
  await alice.act("unlock", {}, 403);
  await other.act("list");
  await verifyPersonal(alice);
  await alice.request("/v1/session");
  assert.deepEqual((await alice.request("/v1/vault-directory")).businesses.map((b: { id: string }) => b.id), ["other"]);
  const queue = (await owner.act("inventory", { reason })).items;
  assert.equal(queue.length, 2);
  for (const row of queue) {
    assert.equal(row.holder, null);
    assert.equal(row.rotate, true);
    assert.equal(row.creator, "alice");
  }
  const generation = (id: string) => queue.find((row: { id: string }) => row.id === id).generation;
  const select = { item: first, generation: generation(first), recipient: "user:bob", reason };
  await owner.act("preview", { ...select, recipient: "user:outside" }, 403);
  await owner.act("preview", { ...select, recipient: "user:alice" }, 403);
  const preview = await owner.act("preview", select);
  assert.deepEqual(preview.audience, ["bob"]);
  assert.deepEqual(preview.retained, [{ recipient: "user:chris", role: "viewer" }]);
  const transfer = { ...select, operation: randomUUID(), proof: preview.proof };
  db.exec("CREATE TRIGGER fail_transfer BEFORE INSERT ON employee_events WHEN NEW.outcome='transferred' BEGIN SELECT RAISE(ABORT, 'audit'); END;");
  await owner.act("transfer", transfer, 503);
  db.exec("DROP TRIGGER fail_transfer");
  assert.deepEqual((await owner.act("inventory", { reason })).items, queue);
  for (let retry = 0; retry < 2; retry++) {
    assert.deepEqual(await owner.act("transfer", transfer), { transferred: true });
  }
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM employee_events WHERE outcome='transferred'").get()?.count, 1);
  await owner.act("transfer", { ...transfer, recipient: "user:chris" }, 409);
  const held = (await bob.act("list")).items[0];
  assert.equal(held.role, "custodian");
  assert.equal(held.creator, "alice");
  assert.equal(held.revision, 2);
  const read = { item: first, generation: held.generation, revision: 1 };
  const { key: material, sealed } = await bob.act("read", read);
  assert.deepEqual(await openWork(key.scope, first, 1, sealed, material), work);
  await chris.act("read", read);
  await owner.act("recover", { ...read, reason });
  const groupSelection = { item: second, generation: generation(second), recipient: "group:owners", reason };
  const groupPreview = await owner.act("preview", groupSelection);
  await membership("chris", true);
  const operation = randomUUID();
  await owner.act("transfer", { ...groupSelection, proof: groupPreview.proof, operation }, 409);
  assert.equal((await owner.act("inventory", { reason })).items.find((row: { id: string }) => row.id === second).holder, null);
  const revised = await owner.act("preview", groupSelection);
  await owner.act("transfer", { ...groupSelection, proof: revised.proof, operation });
  await membership("chris", false);
  await membership("bob", false);
  await membership("bob", true);
  assert.equal((await owner.act("inventory", { reason })).items.find((row: { id: string }) => row.id === second).holder, null);
  const fresh = await sealWork(key, first, 3, { ...work, password: "post-removal" });
  await bob.act("save", { item: first, generation: held.generation, sealed: fresh });
  assert.equal(db.prepare("SELECT COUNT(DISTINCT key_id) AS total FROM employee_history WHERE id=?").get(first)?.total, 3);
  await bob.act("lock");
  await bob.act("list", {}, 403);
  // Disabling managed writes must not resurrect a former Business membership.
  await restart(null);
  const independent = await signIn("alice");
  const directory = await independent.request("/v1/vault-directory");
  assert.deepEqual(directory.businesses.map((b: { id: string }) => b.id), ["other"]);
  assert.equal(directory.businesses[0].employee, undefined);
  await independent.act("unlock", {}, 403);
  assert.deepEqual(await independent.request(path), before);
  await restart("chris", "alice");
  await owner.act("inventory", { reason }, 401);
  const retired = await signIn("super");
  await retired.act("unlock");
  await retired.act("inventory", { reason }, 403);
  await retired.act("recover", { ...read, reason }, 403);
  const next = await signIn("chris");
  await next.act("unlock");
  const items = (await next.act("inventory", { reason })).items;
  assert.equal(items.length, 2);
  for (const row of items) {
    assert.equal(row.creator, "alice");
    const value = await next.act("recover", { item: row.id, generation: row.generation, revision: 1, reason });
    assert.deepEqual(await openWork(key.scope, row.id, 1, value.sealed, value.key), work);
  }
});

test("a suspended directory member cannot regain custody by signing in again", async t => {
  const { provision, signIn } = await employeeFixture(t);
  await provision(true, 1);
  const user = await signIn("provisioned");
  const owner = await signIn("super");
  const descriptor = await user.act("unlock");
  await owner.act("unlock");
  const item = randomUUID();
  const sealed = await sealWork(descriptor, item, 1, work);
  await user.act("save", { item, sealed, generation: 0 });
  const request = { item, generation: 1, recipient: "user:bob", reason };
  const { proof } = await owner.act("preview", request);
  await provision(false, 2);
  await user.act("list", {}, 401);
  await provision(true, 3);
  const rejoined = await signIn("provisioned");
  await rejoined.act("unlock");
  assert.deepEqual((await rejoined.act("list")).items, []);
  await owner.act("transfer", { ...request, operation: randomUUID(), proof }, 409);
  const [row] = (await owner.act("inventory", { reason })).items;
  assert.equal(row.holder, null);
  assert.equal(row.rotate, true);
  const restored = await owner.act("recover", { item, generation: row.generation, revision: 1, reason });
  assert.deepEqual(await openWork(descriptor.scope, item, 1, restored.sealed, restored.key), work);
});

test("one encrypted revision follows two groups and each grant can end independently", async t => {
  const { db, signIn } = await employeeFixture(t);
  const admin = await signIn("admin");
  const author = await signIn("alice");
  const reader = await signIn("bob");
  const descriptor = await author.act("unlock");
  await reader.act("unlock");
  const item = randomUUID();
  await author.act("save", { item, generation: 0, sealed: await sealWork(descriptor, item, 1, work) });
  let generation = 1;
  for (const [group, role] of [["review", "viewer"], ["edit", "editor"]]) {
    await admin.request("/v1/organization/group", 201, "POST", { group });
    await admin.request("/v1/organization/membership", 200, "PUT", { group, subject: "bob", active: true });
    await author.act("grant", { item, recipient: "group:" + group, role, generation: generation++ });
  }
  const merged = (await reader.act("list")).items;
  assert.equal(merged.length, 1);
  assert.equal(merged[0].role, "editor");
  const sealed = await sealWork(descriptor, item, 2, { ...work, username: "updated" });
  await reader.act("save", { item, generation: generation++, sealed });
  await author.act("grant", { item, recipient: "group:edit", role: "remove", generation: generation++ });
  const [limited] = (await reader.act("list")).items;
  assert.equal(limited.role, "viewer");
  assert.equal(limited.revision, 2);
  await reader.act("save", { item, generation, sealed }, 403);
  await reader.act("grant", { item, generation, recipient: "user:chris", role: "viewer" }, 403);
  await author.act("grant", { item, recipient: "group:review", role: "remove", generation: generation++ });
  await reader.act("read", { item, generation, revision: 2 }, 403);
  assert.equal(db.prepare("SELECT COUNT(*) AS total FROM employee_history WHERE id=?").get(item)?.total, 2);
});

test("company toolbar confirmation binds the handle, effective recipients and revision", async t => {
  const { db, signIn } = await employeeFixture(t);
  const author = await signIn("alice");
  const admin = await signIn("admin");
  const reader = await signIn("bob");
  const descriptor = await author.act("unlock");
  const item = randomUUID();
  const initial = { ...work, website: "https://example.test:9443/account?private=true" };
  const first = { item, generation: 0, audience: null, sealed: await sealWork(descriptor, item, 1, initial) };
  await author.act("confirm", first);
  await author.act("confirm", first, 409);
  const summary = await author.act("summary", { item, generation: 1 });
  assert.deepEqual(summary, { title: work.title, username: work.username, website: "https://example.test:9443" });
  await admin.act("unlock");
  await admin.act("summary", { item, generation: 1 }, 403);
  db.exec("CREATE TRIGGER deny_search BEFORE INSERT ON employee_events WHEN NEW.outcome='summarized' BEGIN SELECT RAISE(ABORT,'audit'); END;");
  await author.act("summary", { item, generation: 1 }, 503);
  db.exec("DROP TRIGGER deny_search");
  const group = "reviewers";
  const include = (subject: string, active: boolean) =>
    admin.request("/v1/organization/membership", 200, "PUT", { group, subject, active });
  await admin.request("/v1/organization/group", 201, "POST", { group });
  await include("bob", true);
  await author.act("grant", { item, generation: 1, recipient: "group:" + group, role: "viewer" });
  const current = async (client = author) => (await client.act("list")).items[0];
  const before = await current();
  assert.equal(before.readers, 2);
  const sealed = await sealWork(descriptor, item, 2, { ...work, password: "synthetic-replacement" });
  await reader.act("unlock");
  const viewOnly = await current(reader);
  await reader.act("confirm", { item, generation: viewOnly.generation, audience: viewOnly.audience, sealed }, 403);
  await author.act("summary", { item, generation: 1 }, 409);
  await include("chris", true);
  await include("bob", false);
  const changed = await current();
  const update = { item, generation: changed.generation, audience: before.audience, sealed };
  assert.equal(before.readers, changed.readers);
  assert.notEqual(before.audience, changed.audience);
  await author.act("confirm", update, 409);
  await author.act("unlock");
  await author.act("confirm", { ...update, audience: changed.audience }, 409);
  const valid = { ...update, audience: (await current()).audience };
  await author.act("confirm", valid);
  await author.act("confirm", valid, 409);
  assert.equal(db.prepare("SELECT COUNT(*) AS total FROM employee_history WHERE id=?").get(item)?.total, 2);
  const released = await author.act("read", { item, generation: changed.generation + 1, revision: 2 });
  const value = await openWork(descriptor.scope, item, 2, released.sealed, released.key);
  assert.deepEqual(value.attachment, work.attachment);
});

test("interrupted Employee batch retries each transfer once and survives deleting the departed account", async t => {
  const { signIn, restart, db } = await employeeFixture(t);
  const employee = await signIn("alice");
  const key = await employee.act("unlock");
  const owner = await signIn("super");
  await owner.act("unlock");
  const ids = [randomUUID(), randomUUID()];
  for (const item of ids) {
    await employee.act("save", { item, generation: 0, sealed: await sealWork(key, item, 1, work) });
  }
  const reason = "departure";
  await owner.act("depart", { reason, subject: "alice" });
  const pending = (await owner.act("inventory", { reason })).items;
  assert.equal(pending.length, 2);
  const batch: { item: string; generation: number; reason: string; recipient: string; proof: string; operation: string }[] = [];
  for (const row of pending) {
    assert.equal(row.holder, null);
    const target = { item: row.id, generation: row.generation, reason, recipient: "user:bob" };
    const { proof } = await owner.act("preview", target);
    batch.push({ ...target, proof, operation: randomUUID() });
  }
  await owner.act("transfer", batch[0]!);
  db.exec("CREATE TRIGGER unavailable BEFORE INSERT ON employee_events WHEN NEW.outcome='transferred' BEGIN SELECT RAISE(ABORT,'audit'); END;");
  await owner.act("transfer", batch[1]!, 503);
  db.exec("DROP TRIGGER unavailable");
  const inventory = async () => (await owner.act("inventory", { reason })).items;
  const partial = await inventory();
  assert.equal(partial[0].holder, "user:bob");
  assert.equal(partial[1].holder, null);
  assert.equal(partial[1].generation, batch[1]!.generation);
  for (const target of batch) await owner.act("transfer", target);
  const history = () => db.prepare("SELECT * FROM employee_history ORDER BY id").all();
  const before = history();
  const events = db.prepare("SELECT * FROM employee_events WHERE outcome='transferred' ORDER BY item").all();
  assert.deepEqual(events.map(row => row.operation), batch.map(target => target.operation));
  assert.equal(db.prepare("SELECT count(*) AS n FROM employee_events WHERE outcome='released'").get()?.n, 0);
  const serialized = JSON.stringify(db.prepare("SELECT * FROM employee_events").all());
  for (const value of [work.password, work.attachment.name, work.attachment.data, work.username, work.title, ...batch.map(b => b.proof)]) {
    assert.ok(!serialized.includes(value), "The audit retained protected input");
  }
  await restart("super", "alice");
  await employee.act("list", {}, 401);
  const recipient = await signIn("bob");
  const descriptor = await recipient.act("unlock");
  const assigned = (await recipient.act("list")).items;
  assert.equal(assigned.length, 2);
  for (const row of assigned) {
    assert.equal(row.creator, "alice");
    assert.equal(row.holder, "user:bob");
    assert.equal(row.rotate, true);
    const result = await recipient.act("read", { item: row.id, generation: row.generation, revision: 1 });
    assert.deepEqual(await openWork(descriptor.scope, row.id, 1, result.sealed, result.key), work);
  }
  assert.deepEqual(history(), before);
});
