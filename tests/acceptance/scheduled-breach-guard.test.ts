import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { employeeFixture } from "../fixtures/employee.ts";
// @ts-expect-error Exercise the production browser audit and policy clients against a disposable service.
import { runManualSharedHibpAudit } from "../../src/human-vault/web/shared-hibp-audit.mjs";
// @ts-expect-error Exercise the production Employee audit against the same disposable service.
import { runManualEmployeeHibpAudit } from "../../src/human-vault/web/employee-hibp-audit.mjs";
// @ts-expect-error Exercise the encrypted owner policy and scoped login records.
import { createKey, sealBreachMonitoring, sealLogin } from "../../src/human-vault/web/crypto.mjs";
// @ts-expect-error Exercise the encrypted Employee login record.
import { sealWork } from "../../src/human-vault/web/employee-crypto.mjs";
// @ts-expect-error Keep the opt-in and opt-out policy in its real encrypted form.
import { defaultBreachMonitoring, setBreachMonitoringChoice } from "../../src/human-vault/web/breach-monitoring.mjs";

const breach = { Name: "Example", Title: "Example Service", Domain: "example.test",
  BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
  ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"],
  IsVerified: true, IsFabricated: false, IsSensitive: false, IsRetired: false,
  IsSpamList: false, IsMalware: false, IsStealerLog: false };
const login = { title: "Synthetic login", website: "https://example.test/login",
  username: "synthetic@example.test", password: "synthetic-secret", attachment: null };

function snapshotCache() {
  const data = new Map<string, Response>();
  return { open: async () => ({
    match: async (url: string) => data.get(url)?.clone(),
    put: async (url: string, response: Response) => { data.set(url, response.clone()); },
  }) };
}

test("scheduled shared and Employee audits abort a pending source and stop at a changed Personal policy", async t => {
  const { signIn } = await employeeFixture(t);
  const alice = await signIn("alice", "studio");
  const personalId = randomUUID();
  const personalKey = await createKey(personalId, "disposable-monitoring-passphrase");
  await alice.request("/v1/vault", 201, "PUT", { id: personalId,
    salt: personalKey.salt, wrapped: personalKey.wrapped });
  const personalPath = `/v1/vault/${personalId}/breach-monitoring`;
  const enabled = setBreachMonitoringChoice(defaultBreachMonitoring(), true, "daily");
  await alice.request(personalPath, 200, "PUT", { expectedVersion: 0,
    sealed: await sealBreachMonitoring(personalKey.key, personalId, 1, enabled) });

  const sharedId = randomUUID();
  const sharedKey = await createKey(sharedId, "disposable-shared-passphrase");
  const sharedPath = `/v1/shared-vaults/${sharedId}`;
  await alice.request(sharedPath, 201, "PUT", { salt: sharedKey.salt, wrapped: sharedKey.wrapped });
  const shared = { ...await alice.request(sharedPath), key: sharedKey.key };
  const saveShared = async (id: string) => alice.request(`${sharedPath}/items/${id}`, 201, "PUT", {
    expectedVersion: 0, keyGeneration: 1,
    envelope: await sealLogin(sharedKey.key, sharedId, id, 1, login),
  });
  await saveShared(randomUUID());
  const work = await alice.act("unlock");
  const saveEmployee = async (id: string) => alice.act("save", { item: id, generation: 0,
    sealed: await sealWork(work, id, 1, login) });
  await saveEmployee(randomUUID());

  const storage = snapshotCache();
  const origin = "https://openpass.example.test";
  const now = Date.now();
  const fetcher = async () => new Response(JSON.stringify([breach]), {
    headers: { "content-type": "application/json" },
  });
  const refused: string[] = [];
  const sharedApi = (expectRefusal = false) =>
    async (url: string, method = "GET", payload?: Record<string, unknown>) => {
      const protectedWrite = method === "PUT" &&
        (url.endsWith("/breach-monitoring") || url.includes("/incidents/"));
      const status = protectedWrite && expectRefusal ? 409 : 200;
      const result = await alice.request(url, status, method, payload);
      if (status === 409) { refused.push(url); throw new Error("Scheduled shared write refused"); }
      return result;
    };
  const employeeCall = (expectRefusal = false) =>
    async (action: string, details: Record<string, unknown> = {}) => {
      const protectedWrite = action === "coveragewrite" || action === "incidentwrite";
      const status = protectedWrite && expectRefusal ? 409 : 200;
      const result = await alice.act(action, details, status);
      if (status === 409) { refused.push(action); throw new Error("Scheduled Employee write refused"); }
      return result;
    };
  const auditShared = (guard?: number, expectRefusal = false) => runManualSharedHibpAudit({
    api: sharedApi(expectRefusal), current: shared, path: sharedPath,
    active: () => true, recheck: async () => true, storage, origin, now, fetcher,
    expectedMonitoringVersion: guard,
  });
  const auditEmployee = (guard?: number, expectRefusal = false) => runManualEmployeeHibpAudit({
    call: employeeCall(expectRefusal), access: work,
    active: () => true, storage, origin, now, fetcher, expectedMonitoringVersion: guard,
  });
  let sourceFailures = 0;
  const unavailableSource = async () => {
    sourceFailures++;
    throw new Error("source unavailable");
  };
  await assert.rejects(runManualSharedHibpAudit({
    api: sharedApi(), current: shared, path: sharedPath,
    active: () => true, recheck: async () => true, storage: snapshotCache(), origin, now,
    fetcher: unavailableSource, expectedMonitoringVersion: 1,
  }), /source unavailable/);
  await assert.rejects(runManualEmployeeHibpAudit({
    call: employeeCall(), access: work, active: () => true,
    storage: snapshotCache(), origin, now, fetcher: unavailableSource,
    expectedMonitoringVersion: 1,
  }), /source unavailable/);
  assert.equal(sourceFailures, 2);
  assert.equal(await alice.request(`${sharedPath}/breach-monitoring`), null);
  assert.deepEqual(await alice.request(`${sharedPath}/incidents`), []);
  assert.equal((await alice.act("coverage"))?.version ?? 0, 0);
  assert.deepEqual((await alice.act("incidentlist")).cases, []);
  assert.equal((await alice.request(personalPath)).version, 1,
    "an unavailable source cannot claim scheduled completion");

  for (const kind of ["shared", "employee"] as const) {
    const controller = new AbortController();
    let active = true;
    let started!: () => void;
    const requestStarted = new Promise<void>(resolve => { started = resolve; });
    let sourceAborted = false;
    const heldSource = (_url: string, options: RequestInit) => {
      started();
      return new Promise<Response>((_resolve, reject) => {
        options.signal?.addEventListener("abort", () => {
          sourceAborted = true;
          reject(new DOMException("Aborted", "AbortError"));
        }, { once: true });
      });
    };
    const pending = kind === "shared"
      ? runManualSharedHibpAudit({ api: sharedApi(), current: shared, path: sharedPath,
        active: () => active, recheck: async () => true, storage: snapshotCache(), origin, now,
        fetcher: heldSource, signal: controller.signal, expectedMonitoringVersion: 1 })
      : runManualEmployeeHibpAudit({ call: employeeCall(), access: work,
        active: () => active, storage: snapshotCache(), origin, now,
        fetcher: heldSource, signal: controller.signal, expectedMonitoringVersion: 1 });
    await requestStarted;
    active = false;
    controller.abort();
    await assert.rejects(pending, { name: "AbortError" });
    assert.equal(sourceAborted, true, `${kind} public request was cancelled`);
    assert.equal(await alice.request(`${sharedPath}/breach-monitoring`), null);
    assert.deepEqual(await alice.request(`${sharedPath}/incidents`), []);
    assert.equal((await alice.act("coverage"))?.version ?? 0, 0);
    assert.deepEqual((await alice.act("incidentlist")).cases, []);
  }

  assert.equal((await auditShared(1))?.changed, 1);
  assert.equal((await auditEmployee(1))?.changed, 1);
  assert.equal((await alice.request(`${sharedPath}/breach-monitoring`)).version, 2);
  assert.equal((await alice.act("coverage")).version, 1);

  const disabled = setBreachMonitoringChoice(enabled, false, "daily");
  await alice.request(personalPath, 200, "PUT", { expectedVersion: 1,
    sealed: await sealBreachMonitoring(personalKey.key, personalId, 2, disabled) });
  await assert.rejects(auditShared(1, true), /Scheduled shared write refused/);
  await assert.rejects(auditEmployee(1, true), /Scheduled Employee write refused/);
  assert.deepEqual(refused.map(path => path.includes("shared-vaults") ? "shared coverage" : path),
    ["shared coverage", "coveragewrite"]);
  assert.equal((await alice.request(`${sharedPath}/breach-monitoring`)).version, 2);
  assert.equal((await alice.act("coverage")).version, 1);

  await saveShared(randomUUID());
  await saveEmployee(randomUUID());
  await assert.rejects(auditShared(1, true), /Scheduled shared write refused/);
  await assert.rejects(auditEmployee(1, true), /Scheduled Employee write refused/);
  assert.equal(refused.length, 4);
  assert.match(refused[2]!, /\/breach-monitoring$/,
    "the scheduled hold is refused before any shared incident write");
  assert.equal(refused[3], "incidentwrite");
  assert.equal((await alice.request(`${sharedPath}/incidents`)).length, 1);
  assert.equal((await alice.act("incidentlist")).cases.length, 1);

  assert.equal((await auditShared())?.changed, 1, "explicit shared review survives opt-out");
  assert.equal((await auditEmployee())?.changed, 1, "explicit Employee review survives opt-out");

  await alice.request(personalPath, 200, "PUT", { expectedVersion: 2,
    sealed: await sealBreachMonitoring(personalKey.key, personalId, 3, enabled) });
  await saveShared(randomUUID());
  let optedOutDuringFetch = false;
  await assert.rejects(runManualSharedHibpAudit({
    api: sharedApi(true), current: shared, path: sharedPath, expectedMonitoringVersion: 3,
    active: () => true, recheck: async () => true, storage: snapshotCache(), origin,
    now: Date.now(), fetcher: async () => {
      optedOutDuringFetch = true;
      await alice.request(personalPath, 200, "PUT", { expectedVersion: 3,
        sealed: await sealBreachMonitoring(personalKey.key, personalId, 4, disabled) });
      return new Response(JSON.stringify([breach]), { headers: { "content-type": "application/json" } });
    },
  }), /Scheduled shared write refused/);
  assert.equal(optedOutDuringFetch, true);
  assert.match(refused.at(-1)!, /\/breach-monitoring$/,
    "an opt-out during fetch refuses the hold before any case write");
  assert.equal((await alice.request(`${sharedPath}/incidents`)).length, 2,
    "a concurrent opt-out cannot be followed by another scheduled case write");
});
