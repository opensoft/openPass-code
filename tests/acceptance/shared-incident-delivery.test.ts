import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { employeeFixture } from "../fixtures/employee.ts";
const { createKey, openBreachMonitoring, openIncidentRecord, sealBreachMonitoring,
  sealIncidentRecord, sealLogin } =
  await import(new URL("../../src/human-vault/web/crypto.mjs", import.meta.url).href);
const { parseHibpCatalog } =
  await import(new URL("../../src/human-vault/web/hibp-catalog.mjs", import.meta.url).href);
const { defaultBreachMonitoring, recordBreachAudit, setBreachAlertTarget, setBreachMonitoringChoice } =
  await import(new URL("../../src/human-vault/web/breach-monitoring.mjs", import.meta.url).href);
const { planHibpAudit } =
  await import(new URL("../../src/human-vault/web/hibp-audit.mjs", import.meta.url).href);
const { canOpenSharedIncidentReview, deliverSharedIncidentNotice } =
  await import(new URL("../../src/human-vault/web/shared-incident-delivery.mjs", import.meta.url).href);

const notice = { Name: "Example", Title: "Example Service", Domain: "example.test",
  BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
  ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"],
  IsVerified: true, IsFabricated: false, IsSensitive: false, IsRetired: false,
  IsSpamList: false, IsMalware: false, IsStealerLog: false };

async function preparedVault(t: Parameters<typeof employeeFixture>[0], family: boolean) {
  const fixture = await employeeFixture(t, true, undefined, family);
  const alice = await fixture.signIn("alice");
  const id = randomUUID();
  const item = randomUUID();
  const target = { id: randomUUID(), channel: "browser" };
  const path = `/v1/${family ? "household" : "shared"}-vaults/${id}`;
  const key = await createKey(id, randomUUID());
  await alice.request(path, 201, "PUT", { salt: key.salt, wrapped: key.wrapped,
    ...(family && { family: "incident-family", group: "incident-history" }) });
  const vault = await alice.request(path);
  await alice.request(path + "/items/" + item, 201, "PUT", {
    expectedVersion: 0, ...(family
      ? { audienceVersion: vault.audience.version } : { keyGeneration: vault.keyGeneration }),
    envelope: await sealLogin(key.key, id, item, 1, { title: "Synthetic login",
      website: "https://example.test/login", username: "synthetic@example.test",
      password: "synthetic-secret", attachment: null }),
  });
  const policy = setBreachAlertTarget(
    setBreachMonitoringChoice(defaultBreachMonitoring(), true, "manual"), target, true);
  await alice.request(path + "/breach-monitoring", 200, "PUT", {
    expectedVersion: 0, keyGeneration: vault.keyGeneration,
    ...(family && { audienceVersion: vault.audience.version }),
    inventory: [{ id: item, version: 1 }],
    sealed: await sealBreachMonitoring(key.key, id, 1, policy),
  });
  const now = Date.now();
  const snapshot = parseHibpCatalog(JSON.stringify([notice]), now);
  const entry = { id: item, version: 1,
    summary: { type: "login", website: "https://example.test/login" } };
  const record = planHibpAudit(snapshot, [entry], [], id, now,
    { queueExternal: true }).changes[0].record;
  const caseId = randomUUID();
  await alice.request(path + "/incidents/" + caseId, 200, "PUT", {
    item, expectedItemVersion: 1, keyGeneration: vault.keyGeneration,
    ...(family && { audienceVersion: vault.audience.version }),
    expectedVersion: 0, sealed: await sealIncidentRecord(key.key, id, caseId, 1, record),
  });
  const api = (actor: typeof alice) => (url: string, method = "GET", payload?: object) =>
    actor.request(url, 200, method, payload);
  return { fixture, alice, id, item, caseId, path, key: key.key, target, snapshot, now,
    current: { ...vault, key: key.key }, api };
}

test("shared and Family notices require an encrypted claim and receipt before counting delivery", async t => {
  for (const family of [false, true]) {
    const state = await preparedVault(t, family);
    let sends = 0;
    const options = { api: state.api(state.alice), current: state.current, path: state.path,
      itemId: state.item, target: state.target, active: () => true, recheck: async () => true,
      readSnapshot: async () => state.snapshot, now: () => state.now,
      registration: async () => ({}),
      browser: async (_token: string, { allowed }: { allowed: () => boolean }) => {
        assert.equal(allowed(), true);
        sends++;
        return { state: "accepted", receipt: "receipt_123" };
      } };
    assert.deepEqual(await deliverSharedIncidentNotice(options), { state: "delivered" });
    assert.equal(sends, 1);
    const row = (await state.alice.request(state.path + "/incidents"))[0];
    assert.equal(row.version, 3, "claim and receipt are separate encrypted writes");
    const record = await openIncidentRecord(state.key, state.id,
      state.caseId, row.version, row.sealed);
    assert.equal(record.externalDelivery[0].state, "delivered");
    assert.equal(record.externalDelivery[0].target, state.target.id);
    assert.equal(record.externalDelivery[0].receipt, "receipt_123");
    assert.deepEqual(await deliverSharedIncidentNotice(options), { state: "current" });
    assert.equal(sends, 1, "a delivered site notice cannot be sent twice");
  }
});

test("Family and shared return require current coverage, permission and affected scope", async t => {
  for (const family of [false, true]) {
    const state = await preparedVault(t, family);
    const api = state.api(state.alice);
    const current = await api(state.path);
    const first = await api(state.path + "/breach-monitoring");
    const policy = await openBreachMonitoring(state.key, state.id,
      first.version, first.sealed);
    const complete = recordBreachAudit(policy, { covered: 1, skipped: 0, changed: 1,
      held: 0, total: 1, coveredDomains: ["example.test"],
      fetchedAt: state.snapshot.fetchedAt, source: state.snapshot.source }, state.now);
    await state.alice.request(state.path + "/breach-monitoring", 200, "PUT", {
      expectedVersion: first.version, keyGeneration: current.keyGeneration,
      ...(family && { audienceVersion: current.audience.version }),
      inventory: [{ id: state.item, version: 1 }],
      sealed: await sealBreachMonitoring(state.key, state.id, first.version + 1, complete),
    });
    const delivery = { api, current: state.current, path: state.path, itemId: state.item,
      target: state.target, active: () => true, recheck: async () => true,
      readSnapshot: async () => state.snapshot, now: () => state.now,
      registration: async () => ({}), browser: async () => ({ state: "accepted", receipt: "receipt_123" }) };
    assert.deepEqual(await deliverSharedIncidentNotice(delivery), { state: "delivered" });
    let permitted = true;
    const review = { api, current: state.current, path: state.path, target: state.target,
      active: () => true, recheck: async () => true, readSnapshot: async () => state.snapshot,
      permissionStatus: async () => permitted ? "granted" : "denied", now: () => state.now };
    assert.equal(await canOpenSharedIncidentReview(review), true);
    permitted = false;
    assert.equal(await canOpenSharedIncidentReview(review), false);
    permitted = true;
    await state.alice.request(state.path + "/items/" + state.item, 201, "PUT", {
      expectedVersion: 1, keyGeneration: current.keyGeneration,
      ...(family && { audienceVersion: current.audience.version }),
      envelope: await sealLogin(state.key, state.id, state.item, 2,
        { title: "Unrelated login", website: "https://unrelated.test/login",
          username: "synthetic@example.test", password: "synthetic-replacement", attachment: null }),
    });
    assert.equal(await canOpenSharedIncidentReview(review), false,
      "the old receipt cannot open history after the affected site leaves this vault");
  }
});

test("two item-bound cases share one scoped claim after complete inventory coverage", async t => {
  const state = await preparedVault(t, false);
  const secondItem = randomUUID();
  const secondCase = randomUUID();
  const vault = await state.alice.request(state.path);
  await state.alice.request(state.path + "/items/" + secondItem, 201, "PUT", {
    expectedVersion: 0, keyGeneration: vault.keyGeneration,
    envelope: await sealLogin(state.key, state.id, secondItem, 1, {
      title: "Second synthetic login", website: "https://example.test/other",
      username: "second@example.test", password: "second-synthetic-secret", attachment: null,
    }),
  });
  const secondRecord = planHibpAudit(state.snapshot, [{ id: secondItem, version: 1,
    summary: { type: "login", website: "https://example.test/other" } }], [], state.id,
  state.now, { queueExternal: true }).changes[0].record;
  await state.alice.request(state.path + "/incidents/" + secondCase, 200, "PUT", {
    item: secondItem, expectedItemVersion: 1, keyGeneration: vault.keyGeneration,
    expectedVersion: 0,
    sealed: await sealIncidentRecord(state.key, state.id, secondCase, 1, secondRecord),
  });
  let sends = 0;
  const result = await deliverSharedIncidentNotice({ api: state.api(state.alice),
    current: state.current, path: state.path, itemId: state.item, target: state.target,
    active: () => true, recheck: async () => true,
    readSnapshot: async () => state.snapshot, now: () => state.now,
    registration: async () => ({}),
    browser: async () => { sends++; return { state: "accepted", receipt: "unexpected" }; },
  });
  assert.deepEqual(result, { state: "inactive" });
  assert.equal(sends, 0);
  const history = await state.alice.request(state.path + "/incidents");
  assert.equal(history.length, 2);
  assert.ok(history.every((row: { version: number }) => row.version === 1),
    "duplicate-case refusal does not claim or alter either incident");
  const coverage = await state.alice.request(state.path + "/breach-monitoring");
  const policy = await openBreachMonitoring(state.key, state.id,
    coverage.version, coverage.sealed);
  await state.alice.request(state.path + "/breach-monitoring", 200, "PUT", {
    expectedVersion: coverage.version, keyGeneration: vault.keyGeneration,
    inventory: [state.item, secondItem].sort().map(id => ({ id, version: 1 })),
    sealed: await sealBreachMonitoring(state.key, state.id, 2, policy),
  });
  const firstRequest = { api: state.api(state.alice),
    current: state.current, path: state.path, itemId: state.item, target: state.target,
    active: () => true, recheck: async () => true,
    readSnapshot: async () => state.snapshot, now: () => state.now,
    registration: async () => ({}),
    browser: async () => { sends++; return { state: "accepted", receipt: "receipt_123" }; },
  };
  const secondRequest = { api: state.api(state.alice),
    current: state.current, path: state.path, itemId: secondItem, target: state.target,
    active: () => true, recheck: async () => true,
    readSnapshot: async () => state.snapshot, now: () => state.now,
    registration: async () => ({}),
    browser: async () => { sends++; return { state: "accepted", receipt: "receipt_123" }; },
  };
  const [first, second] = await Promise.all([
    deliverSharedIncidentNotice(firstRequest), deliverSharedIncidentNotice(secondRequest),
  ]);
  assert.deepEqual([first.state, second.state].sort(), ["current", "delivered"]);
  assert.equal(sends, 1);
  const updated = await state.alice.request(state.path + "/incidents");
  assert.deepEqual(updated.map((row: { version: number }) => row.version).sort(), [1, 3]);
  assert.deepEqual(await deliverSharedIncidentNotice({ api: state.api(state.alice),
    current: state.current, path: state.path, itemId: secondItem, target: state.target,
    active: () => true, recheck: async () => true,
    readSnapshot: async () => state.snapshot, now: () => state.now,
    registration: async () => ({}),
    browser: async () => { sends++; return { state: "accepted", receipt: "unexpected" }; },
  }), { state: "current" });
  assert.equal(sends, 1, "repeated scans of the second item cannot send again");
});

test("two installations competing for one shared case produce one OS send", async t => {
  const state = await preparedVault(t, false);
  const otherTarget = { id: randomUUID(), channel: "browser" };
  const coverage = await state.alice.request(state.path + "/breach-monitoring");
  const policy = await openBreachMonitoring(state.key, state.id,
    coverage.version, coverage.sealed);
  const vault = await state.alice.request(state.path);
  await state.alice.request(state.path + "/breach-monitoring", 200, "PUT", {
    expectedVersion: coverage.version, keyGeneration: vault.keyGeneration,
    inventory: [{ id: state.item, version: 1 }],
    sealed: await sealBreachMonitoring(state.key, state.id, coverage.version + 1,
      setBreachAlertTarget(policy, otherTarget, true)),
  });
  let sends = 0;
  const api = async (url: string, method = "GET", payload?: object) => {
    try {
      return await state.alice.request(url, 200, method, payload);
    } catch (error) {
      if (method === "PUT" && url === state.path + "/incidents/" + state.caseId &&
          (error as { actual?: number }).actual === 409) {
        throw Object.assign(new Error("Claim conflict"), { code: 409 });
      }
      throw error;
    }
  };
  const request = (target: typeof state.target) => ({
    api, current: state.current, path: state.path,
    itemId: state.item, target, active: () => true, recheck: async () => true,
    readSnapshot: async () => state.snapshot, now: () => state.now,
    registration: async () => ({}),
    browser: async () => { sends++; return { state: "accepted", receipt: "receipt_123" }; },
  });
  const results = await Promise.all([
    deliverSharedIncidentNotice(request(state.target)),
    deliverSharedIncidentNotice(request(otherTarget)),
  ]);
  assert.deepEqual(results.map(result => result.state).sort(),
    ["delivered", "inactive"], "the losing claim is a safe no-send result");
  assert.equal(sends, 1, "a losing installation cannot call its OS adapter");
  const row = (await state.alice.request(state.path + "/incidents"))[0];
  assert.equal(row.version, 3, "one claim and one receipt were committed");
  const record = await openIncidentRecord(state.key, state.id,
    state.caseId, row.version, row.sealed);
  assert.equal(record.externalDelivery.length, 1);
  assert.equal(record.externalDelivery[0].state, "delivered");
  assert.ok([state.target.id, otherTarget.id].includes(record.externalDelivery[0].target));
  assert.deepEqual(await deliverSharedIncidentNotice(request(
    record.externalDelivery[0].target === state.target.id ? otherTarget : state.target)),
  { state: "current" });
  assert.equal(sends, 1);
});

test("an interrupted scoped audit hold prevents delivery until a full receipt replaces it", async t => {
  const state = await preparedVault(t, false);
  let sends = 0;
  const options = { api: state.api(state.alice), current: state.current,
    path: state.path, itemId: state.item, target: state.target,
    active: () => true, recheck: async () => true,
    readSnapshot: async () => state.snapshot, now: () => state.now,
    registration: async () => ({}),
    browser: async () => { sends++; return { state: "accepted", receipt: "receipt_123" }; } };
  const coverage = await state.alice.request(state.path + "/breach-monitoring");
  const policy = await openBreachMonitoring(state.key, state.id,
    coverage.version, coverage.sealed);
  const vault = await state.alice.request(state.path);
  await state.alice.request(state.path + "/breach-monitoring", 200, "PUT", {
    expectedVersion: coverage.version, keyGeneration: vault.keyGeneration,
    inventory: [{ id: state.item, version: 1 }],
    sealed: await sealBreachMonitoring(state.key, state.id, 2,
      { ...policy, auditInProgress: true }),
  });
  assert.deepEqual(await deliverSharedIncidentNotice(options), { state: "inactive" });
  assert.equal(sends, 0);
  assert.equal((await state.alice.request(state.path + "/incidents"))[0].version, 1);
  await state.alice.request(state.path + "/breach-monitoring", 200, "PUT", {
    expectedVersion: 2, keyGeneration: vault.keyGeneration,
    inventory: [{ id: state.item, version: 1 }],
    sealed: await sealBreachMonitoring(state.key, state.id, 3,
      { ...policy, auditInProgress: false }),
  });
  assert.deepEqual(await deliverSharedIncidentNotice(options), { state: "delivered" });
  assert.equal(sends, 1);
});

test("shared editor cannot send without custody of archived notice cases", async t => {
  const state = await preparedVault(t, false);
  await state.alice.request(state.path + "/members", 200, "PUT",
    { subject: "bob", role: "editor" });
  const bob = await state.fixture.signIn("bob");
  let sends = 0;
  const options = { api: state.api(bob), current: { ...await bob.request(state.path), key: state.key },
    path: state.path, itemId: state.item, target: state.target,
    active: () => true, recheck: async () => true,
    readSnapshot: async () => state.snapshot, now: () => state.now,
    registration: async () => ({}),
    browser: async () => { sends++; return { state: "accepted", receipt: "receipt_123" }; } };
  assert.deepEqual(await deliverSharedIncidentNotice(options), { state: "inactive" });
  assert.equal(sends, 0);
  await state.alice.request(state.path + "/members", 200, "PUT",
    { subject: "bob", role: null });
  await bob.request(state.path + "/incidents", 403);
  const ownerRow = (await state.alice.request(state.path + "/incidents"))[0];
  assert.equal(ownerRow.version, 1);
});

test("owner session loss after the claim blocks the OS send", async t => {
  const state = await preparedVault(t, false);
  let active = true;
  let sends = 0;
  const api = async (url: string, method = "GET", payload?: object) => {
    const result = await state.api(state.alice)(url, method, payload);
    if (method === "PUT" && url.includes("/incidents/")) active = false;
    return result;
  };
  const options = { api, current: state.current,
    path: state.path, itemId: state.item, target: state.target,
    active: () => active, recheck: async () => active,
    readSnapshot: async () => state.snapshot, now: () => state.now,
    registration: async () => ({}),
    browser: async () => { sends++; return { state: "accepted", receipt: "receipt_123" }; } };
  assert.deepEqual(await deliverSharedIncidentNotice(options), { state: "inactive" });
  assert.equal(sends, 0);
  const row = (await state.alice.request(state.path + "/incidents"))[0];
  assert.equal(row.version, 2, "the claim remains unconfirmed after session loss");
});

test("shared authorization is checked after browser worker registration", async t => {
  const state = await preparedVault(t, false);
  let active = true;
  let sends = 0;
  const options = { api: state.api(state.alice), current: state.current,
    path: state.path, itemId: state.item, target: state.target,
    active: () => active, recheck: async () => active,
    readSnapshot: async () => state.snapshot, now: () => state.now,
    registration: async () => { active = false; return {}; },
    browser: async () => { sends++; return { state: "accepted", receipt: "receipt_123" }; } };
  assert.deepEqual(await deliverSharedIncidentNotice(options), { state: "inactive" });
  assert.equal(sends, 0);
  const row = (await state.alice.request(state.path + "/incidents"))[0];
  assert.equal(row.version, 2);
});

test("withdrawing the shared installation choice during worker setup prevents a send", async t => {
  const state = await preparedVault(t, false);
  let sends = 0;
  const options = { api: state.api(state.alice), current: state.current,
    path: state.path, itemId: state.item, target: state.target,
    active: () => true, recheck: async () => true,
    readSnapshot: async () => state.snapshot, now: () => state.now,
    registration: async () => {
      const coverage = await state.alice.request(state.path + "/breach-monitoring");
      const policy = await openBreachMonitoring(state.key, state.id,
        coverage.version, coverage.sealed);
      const withdrawn = setBreachAlertTarget(policy, state.target, false);
      await state.alice.request(state.path + "/breach-monitoring", 200, "PUT", {
        expectedVersion: coverage.version, keyGeneration: (await state.alice.request(state.path)).keyGeneration,
        inventory: [{ id: state.item, version: 1 }],
        sealed: await sealBreachMonitoring(state.key, state.id, coverage.version + 1, withdrawn),
      });
      return {};
    },
    browser: async () => { sends++; return { state: "accepted", receipt: "unexpected" }; } };
  assert.deepEqual(await deliverSharedIncidentNotice(options), { state: "off" });
  assert.equal(sends, 0);
  assert.equal((await state.alice.request(state.path + "/incidents"))[0].version, 2);
});

test("shared delivery retries a lost receipt with the same opaque replacement token", async t => {
  const state = await preparedVault(t, false);
  let receiptLost = true;
  const tokens: string[] = [];
  const api = async (url: string, method = "GET", payload?: object) => {
    if (receiptLost && method === "PUT" && url.includes("/incidents/") &&
        (payload as { expectedVersion?: number })?.expectedVersion === 2) {
      receiptLost = false;
      throw new Error("Receipt write interrupted");
    }
    return state.api(state.alice)(url, method, payload);
  };
  const options = { api, current: state.current, path: state.path,
    itemId: state.item, target: state.target, active: () => true,
    recheck: async () => true, readSnapshot: async () => state.snapshot,
    now: () => state.now, registration: async () => ({}),
    browser: async (token: string) => {
      tokens.push(token);
      return { state: "accepted", receipt: "receipt_123" };
    } };
  await assert.rejects(deliverSharedIncidentNotice(options), /Receipt write interrupted/);
  const claimed = (await state.alice.request(state.path + "/incidents"))[0];
  assert.equal(claimed.version, 2);
  const record = await openIncidentRecord(state.key, state.id,
    state.caseId, claimed.version, claimed.sealed);
  assert.equal(record.externalDelivery[0].state, "claimed");
  assert.equal(record.externalDelivery[0].receipt, null);
  assert.deepEqual(await deliverSharedIncidentNotice(options), { state: "delivered" });
  assert.deepEqual(tokens, [record.externalDelivery[0].token, record.externalDelivery[0].token]);
  const delivered = (await state.alice.request(state.path + "/incidents"))[0];
  assert.equal(delivered.version, 3);
});
