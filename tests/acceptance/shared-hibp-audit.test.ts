import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { employeeFixture } from "../fixtures/employee.ts";
// @ts-expect-error Exercise the production browser audit against disposable HTTPS services.
import { runManualSharedHibpAudit, saveSharedIncidentNoticeChoice } from "../../src/human-vault/web/shared-hibp-audit.mjs";
// @ts-expect-error Use the production vault encryption and incident binding.
import { createKey, openBreachMonitoring, openIncidentRecord, sealLogin } from "../../src/human-vault/web/crypto.mjs";
// @ts-expect-error Exercise the browser rotation against the disposable protected service.
import { rotateSharedIncidentVault } from "../../src/human-vault/web/shared-incident-rotation.mjs";
// @ts-expect-error Exercise the encrypted per-installation choice.
import { breachAlertAllowed } from "../../src/human-vault/web/breach-monitoring.mjs";

const now = Date.parse("2026-12-29T12:00:00Z");
const origin = "https://openpass.example.test";
const breach = { Name: "Example", Title: "Example Service", Domain: "example.test",
  BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
  ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"],
  IsVerified: true, IsFabricated: false, IsSensitive: false, IsRetired: false,
  IsSpamList: false, IsMalware: false, IsStealerLog: false };
const login = (website: string) => ({ title: "Synthetic login", website,
  username: "synthetic@example.test", password: "synthetic-work-secret", attachment: null });

function snapshotCache() {
  const data = new Map<string, Response>();
  return { open: async () => ({
    match: async (url: string) => data.get(url)?.clone(),
    put: async (url: string, response: Response) => { data.set(url, response.clone()); },
  }) };
}

test("manual Family and independent shared audits keep encrypted cases in each selected vault", async t => {
  const { signIn, db } = await employeeFixture(t, true, undefined, true);
  const alice = await signIn("alice", "studio");
  let storage = snapshotCache();
  let sourceRows = [breach];
  const requests: string[] = [];
  const fetcher = async (url: string, options: RequestInit) => {
    requests.push(JSON.stringify([url, options.method, options.credentials]));
    return new Response(JSON.stringify(sourceRows), { headers: { "content-type": "application/json" } });
  };
  const makeVault = async (family: boolean, websites: string[]) => {
    const id = randomUUID();
    const code = randomUUID();
    const key = await createKey(id, code);
    const path = (family ? "/v1/household-vaults/" : "/v1/shared-vaults/") + id;
    await alice.request(path, 201, "PUT", { salt: key.salt, wrapped: key.wrapped,
      ...(family && { family: "incident-family", group: "incident-history" }) });
    const current = { ...await alice.request(path), key: key.key } as {
      id: string; key: any; role: string; rotationRequired: boolean;
      keyGeneration: number; audience: { version: string }; rotationEpoch: number; family?: string;
    };
    const items = [];
    for (const website of websites) {
      const item = randomUUID();
      await alice.request(path + "/items/" + item, 201, "PUT", {
        expectedVersion: 0, ...(!family && { keyGeneration: 1 }),
        ...(family && { audienceVersion: current.audience.version }),
        envelope: await sealLogin(key.key, id, item, 1, login(website)),
      });
      items.push(item);
    }
    const api = (url: string, method = "GET", body?: object) => alice.request(url, 200, method, body);
    const recheck = async () => {
      const fresh = await alice.request(path);
      current.role = fresh.role;
      current.rotationRequired = fresh.rotationRequired;
      current.audience = fresh.audience;
      current.rotationEpoch = fresh.rotationEpoch;
      return fresh.keyGeneration === current.keyGeneration;
    };
    return { id, path, current, items, api, recheck };
  };
  const shared = await makeVault(false, ["https://example.test/a", "https://example.test/b"]);
  const family = await makeVault(true, ["https://example.test/family"]);
  for (const vault of [shared, family]) {
    const head = await alice.request(vault.path + "/breach-monitoring/head");
    assert.equal(head.present, false);
    assert.equal(head.current, false);
    assert.equal(head.writable, true);
    assert.match(head.digest, /^[A-Za-z0-9_-]{43}$/);
  }
  const audit = (vault: Awaited<ReturnType<typeof makeVault>>) => runManualSharedHibpAudit({
    ...vault, active: () => true, storage, origin, now, fetcher,
  });
  let observedHold = 0;
  const first = await runManualSharedHibpAudit({ ...shared,
    active: () => true, storage, origin, now, fetcher,
    api: async (url: string, method = "GET", body?: object) => {
      if (method === "PUT" && url.includes("/incidents/")) {
        const held = await alice.request(shared.path + "/breach-monitoring");
        const policy = await openBreachMonitoring(shared.current.key, shared.id,
          held.version, held.sealed);
        assert.equal(policy.auditInProgress, true,
          "the encrypted hold precedes every item-bound case write");
        observedHold++;
      }
      return shared.api(url, method, body);
    },
  });
  assert.deepEqual(first && [first.covered, first.changed], [2, 2]);
  assert.equal(observedHold, 2);
  assert.equal(first?.coverageVersion, 2, "foreground progress binds to the saved receipt");
  assert.deepEqual(first?.coveredDomains, ["example.test"], "two logins share one audited domain");
  assert.equal((await audit(shared))?.changed, 0);
  assert.equal((await audit(family))?.changed, 1);
  for (const vault of [shared, family]) {
    const coverage = await alice.request(vault.path + "/breach-monitoring") as any;
    assert.equal(coverage.version, vault === shared ? 4 : 2);
    const policy = await openBreachMonitoring(vault.current.key, vault.id, coverage.version, coverage.sealed);
    assert.equal(policy.lastAudit.complete, true);
    assert.deepEqual(policy.lastAudit.coveredDomains, ["example.test"]);
    const head = await alice.request(vault.path + "/breach-monitoring/head");
    assert.equal(head.present, true);
    assert.equal(head.current, true);
    assert.equal(head.version, coverage.version);
    assert.equal("complete" in head, false, "scope metadata cannot claim encrypted audit completion");
    assert.equal(JSON.stringify(head).includes("example.test"), false);
  }
  assert.equal(requests.length, 1, "one public snapshot can be reused without sending any vault identifier");
  for (const value of [shared.id, family.id, "example.test/a", "synthetic@example.test", "synthetic-work-secret"]) {
    assert.equal(requests.join(" ").includes(value), false);
  }
  const sharedCases = await alice.request(shared.path + "/incidents") as any[];
  const familyCases = await alice.request(family.path + "/incidents") as any[];
  assert.equal(sharedCases.length, 2);
  assert.equal(familyCases.length, 1);
  assert.deepEqual(new Set(sharedCases.map(row => row.item)), new Set(shared.items));
  assert.equal(familyCases[0].item, family.items[0]);
  for (const [vault, rows] of [[shared, sharedCases], [family, familyCases]] as const) {
    for (const row of rows) {
      const record = await openIncidentRecord(vault.current.key, vault.id, row.id, row.version, row.sealed);
      assert.equal(record.vaultId, vault.id);
      assert.deepEqual(record.matches.map((match: { itemId: string }) => match.itemId), [row.item]);
    }
  }
  assert.notEqual(sharedCases[0].sealed.data, familyCases[0].sealed.data);
  sourceRows = [{ ...breach, IsRetired: true, ModifiedDate: "2025-03-05T11:22:33Z" }];
  storage = snapshotCache();
  const held = await audit(shared);
  assert.deepEqual(held && [held.changed, held.held], [2, 2]);
  const heldCases = await alice.request(shared.path + "/incidents") as any[];
  for (const row of heldCases) {
    const record = await openIncidentRecord(shared.current.key, shared.id, row.id, row.version, row.sealed);
    assert.equal(record.sourceHold.reason, "retired");
    assert.equal(record.report.state, "active");
  }
  sourceRows = [breach];
  storage = snapshotCache();
  const stale = await audit(shared);
  assert.deepEqual(stale && [stale.changed, stale.held], [0, 2],
    "an older source revision must leave both shared cases held");
  sourceRows = [{ ...breach, ModifiedDate: "2025-03-06T11:22:33Z" }];
  storage = snapshotCache();
  const restored = await audit(shared);
  assert.deepEqual(restored && [restored.changed, restored.held], [2, 0]);
  for (const row of await alice.request(shared.path + "/incidents") as any[]) {
    const record = await openIncidentRecord(shared.current.key, shared.id, row.id, row.version, row.sealed);
    assert.equal(record.sourceHold, null);
  }
  const stored = JSON.stringify(db.prepare("SELECT * FROM shared_incident_history").all());
  assert.equal(stored.includes("example.test"), false);
  assert.equal(stored.includes("synthetic-work-secret"), false);
  const coverageStored = JSON.stringify(db.prepare("SELECT * FROM shared_breach_coverage").all());
  assert.equal(coverageStored.includes("example.test"), false);
  assert.equal(coverageStored.includes("synthetic-work-secret"), false);
  const added = randomUUID();
  await alice.request(shared.path + "/items/" + added, 201, "PUT", { expectedVersion: 0,
    keyGeneration: 1, envelope: await sealLogin(shared.current.key, shared.id, added, 1,
      login("https://new.example.test/")) });
  assert.equal((await alice.request(shared.path + "/breach-monitoring/head")).current, false,
    "a new login makes the previous encrypted receipt historical");
  await alice.request(shared.path + "/members", 200, "PUT", { subject: "bob", role: "viewer" });
  assert.equal((await alice.request(shared.path + "/breach-monitoring/head")).current, false,
    "a key-rotation hold cannot credit the old shared audit");
  const bob = await signIn("bob", "studio");
  await bob.request(family.path + "/breach-monitoring/head", 403);
  const viewer = await bob.request(shared.path + "/breach-monitoring/head");
  assert.equal(viewer.present, true);
  assert.equal(viewer.current, false);
  assert.equal(viewer.writable, false);
  assert.equal(viewer.digest, null);
  await alice.request(shared.path + "/members", 200, "PUT", { subject: "bob", role: null });
  await bob.request(shared.path + "/breach-monitoring/head", 403);
});

test("a Family or shared notice choice cannot certify an unaudited inventory", async t => {
  const { signIn, db } = await employeeFixture(t, true, undefined, true);
  const alice = await signIn("alice");
  for (const family of [false, true]) {
    const id = randomUUID();
    const item = randomUUID();
    const key = await createKey(id, randomUUID());
    const path = `/v1/${family ? "household" : "shared"}-vaults/${id}`;
    await alice.request(path, 201, "PUT", { salt: key.salt, wrapped: key.wrapped,
      ...(family && { family: "incident-family", group: "incident-history" }) });
    const current = { ...await alice.request(path), key: key.key } as {
      id: string; key: any; role: string; rotationRequired: boolean;
      keyGeneration: number; audience: { version: string }; rotationEpoch: number;
      family?: string;
    };
    await alice.request(path + "/items/" + item, 201, "PUT", {
      expectedVersion: 0, ...(family
        ? { audienceVersion: current.audience.version } : { keyGeneration: current.keyGeneration }),
      envelope: await sealLogin(key.key, id, item, 1, login("https://example.test/login")),
    });
    const api = (url: string, method = "GET", body?: object) =>
      alice.request(url, 200, method, body);
    const audit = () => runManualSharedHibpAudit({ api, current, path,
      active: () => true, recheck: async () => true, storage: snapshotCache(), origin,
      now, fetcher: async () => new Response(JSON.stringify([breach]),
        { headers: { "content-type": "application/json" } }),
    });
    await audit();
    assert.equal((await alice.request(path + "/breach-monitoring/head")).current, true);
    const before = (await alice.request(path + "/incidents") as any[])[0];
    const beforeRecord = await openIncidentRecord(key.key, id, before.id, before.version, before.sealed);
    assert.deepEqual(beforeRecord.externalDelivery, [],
      "an audit before installation consent cannot queue an external notice");
    const target = { id: randomUUID(), channel: "browser" };
    const enabled = await saveSharedIncidentNoticeChoice({ api, current, path,
      active: () => true, recheck: async () => true, target, allowed: true });
    assert.ok(enabled);
    assert.equal(breachAlertAllowed(enabled.policy, target), true);
    assert.equal((await alice.request(path + "/breach-monitoring/head")).current, false,
      "a settings-only write must not count as a completed audit");
    assert.equal((await alice.request(path + "/breach-monitoring/head")).version, enabled.version);
    await audit();
    assert.equal((await alice.request(path + "/breach-monitoring/head")).current, true);
    const queued = (await alice.request(path + "/incidents") as any[])[0];
    const queuedRecord = await openIncidentRecord(key.key, id, queued.id, queued.version, queued.sealed);
    assert.equal(queuedRecord.externalDelivery.length, 1);
    assert.equal(queuedRecord.externalDelivery[0].state, "pending",
      "the full audit queues a generic notice only after explicit consent");
    const disabled = await saveSharedIncidentNoticeChoice({ api, current, path,
      active: () => true, recheck: async () => true, target, allowed: false });
    assert.equal(breachAlertAllowed(disabled.policy, target), false);
    assert.equal((await alice.request(path + "/breach-monitoring/head")).current, false);
    assert.equal(JSON.stringify(db.prepare("SELECT * FROM shared_breach_coverage WHERE vault = ?")
      .get(id)).includes(target.id), false, "the installation choice stays encrypted");
  }
});

test("shared audit cannot save a complete receipt when a login appears during final persistence", async t => {
  const { signIn } = await employeeFixture(t);
  const alice = await signIn("alice");
  const id = randomUUID();
  const item = randomUUID();
  const added = randomUUID();
  const key = await createKey(id, randomUUID());
  const path = "/v1/shared-vaults/" + id;
  await alice.request(path, 201, "PUT", { salt: key.salt, wrapped: key.wrapped });
  const current = { ...await alice.request(path), key: key.key };
  await alice.request(path + "/items/" + item, 201, "PUT", { expectedVersion: 0,
    keyGeneration: 1, envelope: await sealLogin(key.key, id, item, 1, login("https://example.test/first")) });
  let intercepted = false;
  const api = async (url: string, method = "GET", body?: object) => {
    if (method === "PUT" && url === path + "/breach-monitoring" && !intercepted) {
      intercepted = true;
      await alice.request(path + "/items/" + added, 201, "PUT", { expectedVersion: 0,
        keyGeneration: 1, envelope: await sealLogin(key.key, id, added, 1, login("https://example.test/new")) });
      return alice.request(url, 409, method, body);
    }
    return alice.request(url, 200, method, body);
  };
  await assert.rejects(runManualSharedHibpAudit({ api, current, path,
    active: () => true, recheck: async () => true, storage: snapshotCache(), origin, now,
    fetcher: async () => new Response(JSON.stringify([breach]), {
      headers: { "content-type": "application/json" },
    }),
  }));
  assert.equal(intercepted, true);
  assert.equal(await alice.request(path + "/breach-monitoring"), null);
});

test("shared audit stops when an item changes during the public catalog request", async t => {
  const { signIn } = await employeeFixture(t);
  const alice = await signIn("alice");
  const id = randomUUID();
  const item = randomUUID();
  const key = await createKey(id, randomUUID());
  const path = "/v1/shared-vaults/" + id;
  await alice.request(path, 201, "PUT", { salt: key.salt, wrapped: key.wrapped });
  const current = { ...await alice.request(path), key: key.key };
  await alice.request(path + "/items/" + item, 201, "PUT", { expectedVersion: 0, keyGeneration: 1,
    envelope: await sealLogin(key.key, id, item, 1, login("https://example.test/first")) });
  await assert.rejects(runManualSharedHibpAudit({
    api: (url: string, method = "GET", body?: object) => alice.request(url, 200, method, body),
    current, path, active: () => true, recheck: async () => true,
    storage: snapshotCache(), origin, now,
    fetcher: async () => {
      await alice.request(path + "/items/" + item, 201, "PUT", { expectedVersion: 1, keyGeneration: 1,
        envelope: await sealLogin(key.key, id, item, 2, login("https://changed.test/second")) });
      return new Response(JSON.stringify([breach]), { headers: { "content-type": "application/json" } });
    },
  }), /access changed/);
  assert.deepEqual(await alice.request(path + "/incidents"), []);
});

test("shared audit cannot finish when a login appears during incident persistence", async t => {
  const { signIn } = await employeeFixture(t);
  const alice = await signIn("alice");
  const id = randomUUID();
  const item = randomUUID();
  const added = randomUUID();
  const key = await createKey(id, randomUUID());
  const path = "/v1/shared-vaults/" + id;
  await alice.request(path, 201, "PUT", { salt: key.salt, wrapped: key.wrapped });
  const current = { ...await alice.request(path), key: key.key };
  await alice.request(path + "/items/" + item, 201, "PUT", { expectedVersion: 0, keyGeneration: 1,
    envelope: await sealLogin(key.key, id, item, 1, login("https://example.test/first")) });
  let addedDuringWrite = false;
  const api = async (url: string, method = "GET", body?: object) => {
    const result = await alice.request(url, 200, method, body);
    if (method === "PUT" && url.includes("/incidents/") && !addedDuringWrite) {
      addedDuringWrite = true;
      await alice.request(path + "/items/" + added, 201, "PUT", {
        expectedVersion: 0, keyGeneration: 1,
        envelope: await sealLogin(key.key, id, added, 1, login("https://example.test/new")),
      });
    }
    return result;
  };
  await assert.rejects(runManualSharedHibpAudit({ api, current, path,
    active: () => true, recheck: async () => true, storage: snapshotCache(), origin, now,
    fetcher: async () => new Response(JSON.stringify([breach]), {
      headers: { "content-type": "application/json" },
    }),
  }), /access changed/);
  assert.equal(addedDuringWrite, true);
  assert.equal((await alice.request(path + "/incidents") as any[]).length, 1,
    "the partial encrypted case remains for retry, without an audit-complete result");
});

for (const family of [false, true]) test((family ? "Family" : "shared") +
  " audit stops on member removal and resumes only after key rotation", async t => {
  const { signIn } = await employeeFixture(t, true, undefined, true);
  const alice = await signIn("alice");
  const id = randomUUID();
  const item = randomUUID();
  const key = await createKey(id, randomUUID());
  const path = (family ? "/v1/household-vaults/" : "/v1/shared-vaults/") + id;
  await alice.request(path, 201, "PUT", { salt: key.salt, wrapped: key.wrapped,
    ...(family && { family: "incident-family", group: "incident-history" }) });
  const bob = await signIn("bob");
  if (family) {
    const invitation = await alice.request("/v1/family/invite", 201, "POST", { subject: "bob" });
    await bob.request("/v1/family/accept", 200, "POST", { id: invitation.id });
  }
  await alice.request(path + "/members", 200, "PUT", { subject: "bob", role: "editor" });
  const before = await alice.request(path);
  await alice.request(path + "/items/" + item, 201, "PUT", { expectedVersion: 0,
    ...(family ? { audienceVersion: before.audience.version } : { keyGeneration: 1 }),
    envelope: await sealLogin(key.key, id, item, 1, login("https://example.test/login")) });
  const current = { ...await alice.request(path), key: key.key } as {
    key: any; role: string; rotationRequired: boolean;
    keyGeneration: number; rotationEpoch: number; audience?: { version: string };
  };
  const recheck = async () => {
    const fresh = await alice.request(path);
    current.role = fresh.role;
    current.rotationRequired = fresh.rotationRequired;
    current.rotationEpoch = fresh.rotationEpoch;
    current.audience = fresh.audience;
    return fresh.keyGeneration === current.keyGeneration;
  };
  let removed = false;
  await assert.rejects(runManualSharedHibpAudit({
    api: (url: string, method = "GET", body?: object) => alice.request(url, 200, method, body),
    current, path, active: () => true, recheck, storage: snapshotCache(), origin, now,
    fetcher: async () => {
      await alice.request(path + "/members", 200, "PUT", { subject: "bob", role: null });
      removed = true;
      return new Response(JSON.stringify([breach]), { headers: { "content-type": "application/json" } });
    },
  }), /access changed/);
  assert.equal(removed, true);
  assert.equal((await alice.request(path)).rotationRequired, true);
  assert.deepEqual(await alice.request(path + "/incidents"), []);
  assert.equal(await alice.request(path + "/breach-monitoring"), null);
  await bob.request(path + "/breach-monitoring/head", 403);
  const held = await alice.request(path);
  const replacementCode = randomUUID() + randomUUID();
  const rotated = await rotateSharedIncidentVault(
    (url: string, method = "GET", body?: object) => alice.request(url, 200, method, body),
    { id, key: key.key, keyGeneration: held.keyGeneration, rotationEpoch: held.rotationEpoch },
    path, replacementCode, replacementCode, () => alice.request(path + "/items"), () => true);
  assert.equal(rotated.keyGeneration, 2);
  const reopened = { ...await alice.request(path), key: rotated.key } as {
    key: any; role: string; rotationRequired: boolean;
    keyGeneration: number; rotationEpoch: number; audience?: { version: string };
  };
  assert.equal(reopened.rotationRequired, false);
  const result = await runManualSharedHibpAudit({
    api: (url: string, method = "GET", body?: object) => alice.request(url, 200, method, body),
    current: reopened, path, active: () => true,
    recheck: async () => {
      const fresh = await alice.request(path);
      reopened.role = fresh.role;
      reopened.rotationRequired = fresh.rotationRequired;
      reopened.rotationEpoch = fresh.rotationEpoch;
      reopened.audience = fresh.audience;
      return fresh.keyGeneration === reopened.keyGeneration;
    },
    storage: snapshotCache(), origin, now,
    fetcher: async () => new Response(JSON.stringify([breach]),
      { headers: { "content-type": "application/json" } }),
  });
  assert.equal(result?.changed, 1);
  const cases = await alice.request(path + "/incidents") as any[];
  assert.equal(cases.length, 1);
  await assert.rejects(openIncidentRecord(key.key, id, cases[0].id, cases[0].version, cases[0].sealed));
  assert.deepEqual((await openIncidentRecord(rotated.key, id, cases[0].id,
    cases[0].version, cases[0].sealed)).matches.map((match: { itemId: string }) => match.itemId), [item]);
  assert.equal((await alice.request(path + "/breach-monitoring/head")).current, true);
  await bob.request(path + "/breach-monitoring/head", 403);
});
