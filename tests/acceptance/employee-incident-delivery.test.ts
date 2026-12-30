import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { employeeFixture } from "../fixtures/employee.ts";
// @ts-expect-error Exercise the Employee browser sender against disposable protected service state.
import { deliverEmployeeIncidentNotice, readCurrentEmployeeNotice } from "../../src/human-vault/web/employee-incident-delivery.mjs";
// @ts-expect-error Exercise the production company audit and catalog cache.
import { runManualEmployeeHibpAudit } from "../../src/human-vault/web/employee-hibp-audit.mjs";
// @ts-expect-error Use the actual encrypted company notice choice and login records.
import { sealEmployeeNoticeChoice, sealWork } from "../../src/human-vault/web/employee-crypto.mjs";
// @ts-expect-error Use the same per-installation choice as the Employee page.
import { emptyEmployeeNoticeChoice, setEmployeeNoticeTarget } from "../../src/human-vault/web/employee-notice-choice.mjs";
// @ts-expect-error Use the same encrypted account monitoring policy as the scheduled service guard.
import { createKey, sealBreachMonitoring } from "../../src/human-vault/web/crypto.mjs";
// @ts-expect-error Keep the account monitoring decision encrypted in the disposable fixture.
import { defaultBreachMonitoring, setBreachMonitoringChoice } from "../../src/human-vault/web/breach-monitoring.mjs";
// @ts-expect-error Read the exact public cache that was used for the Employee audit.
import { readHibpSnapshot } from "../../src/human-vault/web/hibp-catalog.mjs";

const now = Date.parse("2026-12-29T12:00:00Z");
const origin = "https://openpass.example.test";
const breach = { Name: "Example", Title: "Example Service", Domain: "example.test",
  BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
  ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"],
  IsVerified: true, IsFabricated: false, IsSensitive: false, IsRetired: false,
  IsSpamList: false, IsMalware: false, IsStealerLog: false };
const login = { title: "Synthetic work login", website: "https://example.test/login",
  username: "synthetic@example.test", password: "synthetic-secret", attachment: null };

function snapshotCache() {
  const data = new Map<string, Response>();
  return { open: async () => ({
    match: async (url: string) => data.get(url)?.clone(),
    put: async (url: string, response: Response) => { data.set(url, response.clone()); },
  }) };
}

async function ready(t: Parameters<typeof employeeFixture>[0], duplicate = false) {
  const { signIn } = await employeeFixture(t);
  const alice = await signIn("alice");
  const access = await alice.act("unlock");
  const personalId = randomUUID();
  const personal = await createKey(personalId, "disposable-monitoring-passphrase");
  await alice.request("/v1/vault", 201, "PUT", { id: personalId,
    salt: personal.salt, wrapped: personal.wrapped });
  const policyPath = `/v1/vault/${personalId}/breach-monitoring`;
  const enabled = setBreachMonitoringChoice(defaultBreachMonitoring(), true, "daily");
  await alice.request(policyPath, 200, "PUT", { expectedVersion: 0,
    sealed: await sealBreachMonitoring(personal.key, personalId, 1, enabled) });
  const item = randomUUID();
  await alice.act("save", { item, generation: 0,
    sealed: await sealWork(access, item, 1, login) });
  if (duplicate) {
    const otherItem = randomUUID();
    await alice.act("save", { item: otherItem, generation: 0,
      sealed: await sealWork(access, otherItem, 1, { ...login, title: "Second matching work login" }) });
  }
  const storage = snapshotCache();
  const result = await runManualEmployeeHibpAudit({ call: alice.act, access,
    active: () => true, storage, origin, now,
    fetcher: async () => new Response(JSON.stringify([breach]), {
      headers: { "content-type": "application/json" },
    }),
    expectedMonitoringVersion: 1,
  });
  assert.equal(result?.coverageVersion, 1);
  assert.equal(result?.changed, duplicate ? 2 : 1);
  const target = { id: randomUUID(), channel: "browser" };
  const choice = setEmployeeNoticeTarget(emptyEmployeeNoticeChoice(), target, true);
  await alice.act("noticewrite", { expectedVersion: 0,
    sealed: await sealEmployeeNoticeChoice(access, 1, choice), expectedMonitoringVersion: 1 });
  const readSnapshot = () => readHibpSnapshot(storage, origin);
  const context = { call: alice.act, access, target, active: () => true,
    readSnapshot, now: () => now, browserPermission: () => "granted" };
  return { alice, access, context, item, personal, personalId, policyPath, enabled };
}

test("Employee delivery requires current company coverage and records one OS receipt", async t => {
  const { alice, context } = await ready(t, true);
  const first = await readCurrentEmployeeNotice(context);
  assert.equal(first.state, "current");
  assert.equal(first.candidates.length, 2, "two item-bound cases can share one per-person notice key");
  const calls: string[] = [];
  const browser = async (token: string) => {
    calls.push(token);
    return { state: "accepted", receipt: randomUUID() };
  };
  const send = () => deliverEmployeeIncidentNotice({ ...context,
    policyGate: async () => 1, registration: async () => ({}), browser });
  assert.equal((await send()).state, "delivered");
  assert.equal((await send()).state, "current");
  assert.equal(calls.length, 1, "another open tab cannot send the same case again");
  assert.equal((await alice.act("noticedelivery")).version, 2);
});

test("Employee delivery stops before an OS call when Personal monitoring changes", async t => {
  const { alice, context, policyPath, personal, personalId, enabled } = await ready(t);
  let attempts = 0;
  const send = (policyGate: () => Promise<number | null>) => deliverEmployeeIncidentNotice({
    ...context, policyGate,
    call: async (action: string, details: object = {}) => {
      if (action === "deliverywrite") {
        const refusal = await alice.act(action, details, 409);
        assert.equal(refusal.code, "conflict");
        throw new Error("409");
      }
      return alice.act(action, details);
    }, registration: async () => ({}),
    browser: async () => { attempts++; return { state: "accepted", receipt: randomUUID() }; },
  });
  assert.equal((await send(async () => null)).state, "off");
  assert.equal(await alice.act("noticedelivery"), null);
  const disabled = setBreachMonitoringChoice(enabled, false, "daily");
  await alice.request(policyPath, 200, "PUT", { expectedVersion: 1,
    sealed: await sealBreachMonitoring(personal.key, personalId, 2, disabled) });
  assert.equal((await send(async () => 1)).state, "inactive",
    "the service refuses a claim bound to an out-of-date encrypted policy");
  assert.equal(await alice.act("noticedelivery"), null);
  assert.equal(attempts, 0);
});

test("Employee delivery fails closed on withdrawn permission, a changed item and an interrupted receipt", async t => {
  const { alice, access, context, item } = await ready(t);
  let attempts = 0;
  const tokens: string[] = [];
  const send = (overrides = {}) => deliverEmployeeIncidentNotice({ ...context,
    policyGate: async () => 1, registration: async () => ({}),
    browser: async (token: string) => { attempts++; tokens.push(token); return { state: "unconfirmed" }; },
    ...overrides });
  assert.equal((await send({ browserPermission: () => "denied" })).state, "permission");
  assert.equal(await alice.act("noticedelivery"), null);
  assert.equal((await send()).state, "unconfirmed");
  assert.equal(attempts, 1);
  const claim = await alice.act("noticedelivery");
  assert.equal(claim.version, 1);
  assert.equal((await send()).state, "unconfirmed");
  assert.equal(attempts, 2, "an uncertain receipt retries only its bound target and tag");
  assert.equal(tokens[0], tokens[1]);
  const second = { ...context.target, id: randomUUID() };
  const both = setEmployeeNoticeTarget(
    setEmployeeNoticeTarget(emptyEmployeeNoticeChoice(), context.target, true), second, true);
  await alice.act("noticewrite", { expectedVersion: 1,
    sealed: await sealEmployeeNoticeChoice(access, 2, both), expectedMonitoringVersion: 1 });
  assert.equal((await send({ target: second })).state, "current");
  assert.equal(attempts, 2, "a second installation cannot take over the uncertain claim");
  assert.equal((await alice.act("noticedelivery")).version, 1);
  await alice.act("save", { item, generation: 1,
    sealed: await sealWork(access, item, 2, { ...login, website: "https://changed.test/login" }) });
  assert.equal((await send()).state, "audit-stale");
  assert.equal(attempts, 2, "changed login revision prevents any further OS call");
});

test("Employee sender rechecks consent and source after browser worker preparation", async t => {
  const { alice, access, context } = await ready(t);
  let attempts = 0;
  const send = (registration: () => Promise<object>) => deliverEmployeeIncidentNotice({
    ...context, policyGate: async () => 1, registration,
    browser: async () => { attempts++; return { state: "accepted", receipt: randomUUID() }; },
  });
  const off = setEmployeeNoticeTarget(emptyEmployeeNoticeChoice(), context.target, false);
  assert.equal((await send(async () => {
    await alice.act("noticewrite", { expectedVersion: 1,
      sealed: await sealEmployeeNoticeChoice(access, 2, off), expectedMonitoringVersion: 1 });
    return {};
  })).state, "off");
  assert.equal(attempts, 0);
  assert.equal((await alice.act("noticedelivery")).version, 1,
    "an uncertain claim stays encrypted but cannot send after consent withdrawal");
});

test("Android Employee delivery uses the same per-person claim without a browser worker", async t => {
  const { alice, access, context } = await ready(t);
  const androidTarget = { id: randomUUID(), channel: "android" };
  const choice = setEmployeeNoticeTarget(emptyEmployeeNoticeChoice(), androidTarget, true);
  await alice.act("noticewrite", { expectedVersion: 1,
    sealed: await sealEmployeeNoticeChoice(access, 2, choice), expectedMonitoringVersion: 1 });
  let sends = 0;
  const send = () => deliverEmployeeIncidentNotice({ ...context, target: androidTarget,
    androidPermission: async () => "granted", policyGate: async () => 1,
    registration: async () => { throw new Error("Android must not prepare a browser worker"); },
    android: async (_token: string, { allowed }: { allowed: () => boolean }) => {
      assert.equal(allowed(), true);
      sends++;
      return { state: "accepted", receipt: randomUUID() };
    },
  });
  assert.equal((await send()).state, "delivered");
  assert.equal((await send()).state, "current");
  assert.equal(sends, 1);
});
