import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";

const { parseHibpCatalog } = await import(new URL(
  "../../src/human-vault/web/hibp-catalog.mjs", import.meta.url).href);
const { planHibpAudit } = await import(new URL(
  "../../src/human-vault/web/hibp-audit.mjs", import.meta.url).href);
const { defaultBreachMonitoring, setBreachAlertTarget } = await import(new URL(
  "../../src/human-vault/web/breach-monitoring.mjs", import.meta.url).href);
const { claimExternalAlertDelivery, recordExternalAlertDelivery } = await import(new URL(
  "../../src/human-vault/web/incident-response.mjs", import.meta.url).href);
const { deliverOwnerIncidentNotice } = await import(new URL(
  "../../src/human-vault/web/incident-delivery.mjs", import.meta.url).href);

const time = Date.parse("2026-12-29T12:00:00.000Z");
const vaultId = randomUUID();
const target = { id: randomUUID(), channel: "browser" };
const entry = { id: randomUUID(), version: 1,
  summary: { type: "login", website: "https://example.test/login" } };
const snapshot = parseHibpCatalog(JSON.stringify([{
  Name: "Example", Title: "Example Service", Domain: "example.test",
  BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
  ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"],
  IsVerified: true, IsFabricated: false, IsSensitive: false, IsRetired: false,
  IsSpamList: false, IsMalware: false, IsStealerLog: false,
}]), time);

function fixture(channel = "browser") {
  const destination = { ...target, channel };
  let policy = setBreachAlertTarget({ ...defaultBreachMonitoring(), enabled: true },
    destination, true);
  let record = planHibpAudit(snapshot, [entry], [], vaultId, time,
    { queueExternal: true }).changes[0].record;
  let version = 1;
  let sends = 0;
  let claims = 0;
  let receipts = 0;
  let active = true;
  const row = () => ({ id: "incident-1", version, record });
  const options = {
    api: () => { throw new Error("Network was not injected"); },
    key: {}, vaultId, target: destination, active: () => active,
    now: () => time, readScope: async () => [entry],
    readSnapshot: async () => snapshot,
    readPolicy: async () => ({ version: 1, policy }),
    readHistory: async () => [row()],
    claim: async (_api: unknown, _key: unknown, _vault: string, current: ReturnType<typeof row>,
      delivery: { key: string; token: string; target: string }):
      Promise<ReturnType<typeof row> | undefined> => {
      assert.equal(current.version, version);
      record = claimExternalAlertDelivery(record, delivery.key, delivery.token, delivery.target);
      version++;
      claims++;
      return row();
    },
    save: async (_api: unknown, _key: unknown, _vault: string, current: ReturnType<typeof row>,
      delivery: { key: string; token: string; target: string; receipt: string; at: string }) => {
      assert.equal(current.version, version);
      record = recordExternalAlertDelivery(record, delivery.key, delivery.token, delivery.target,
        delivery.receipt, delivery.at);
      version++;
      receipts++;
      return row();
    },
    registration: async () => ({ showNotification: async () => { sends++; } }),
    browser: async (_token: string, { allowed }: { allowed: () => boolean }) => {
      assert.equal(allowed(), true);
      sends++;
      return { state: "accepted", receipt: "receipt_123" };
    },
    android: async (_token: string, { allowed }: { allowed: () => boolean }) => {
      assert.equal(allowed(), true);
      sends++;
      return { state: "accepted", receipt: "receipt_123" };
    },
  };
  return { options, destination,
    get policy() { return policy; }, set policy(value) { policy = value; },
    get record() { return record; }, get sends() { return sends; },
    get claims() { return claims; }, get receipts() { return receipts; },
    set active(value: boolean) { active = value; },
  };
}

test("owner notice is claimed before one generic browser send and cannot repeat", async () => {
  const state = fixture();
  assert.deepEqual(await deliverOwnerIncidentNotice(state.options), { state: "delivered" });
  assert.equal(state.claims, 1);
  assert.equal(state.sends, 1);
  assert.equal(state.receipts, 1);
  assert.equal(state.record.externalDelivery[0].state, "delivered");
  assert.deepEqual(await deliverOwnerIncidentNotice(state.options), { state: "current" });
  assert.equal(state.sends, 1);
});

test("Android delivery uses the same owner scope and cannot cross into browser", async () => {
  const state = fixture("android");
  assert.deepEqual(await deliverOwnerIncidentNotice(state.options), { state: "delivered" });
  assert.equal(state.record.externalDelivery[0].target, state.destination.id);
  assert.equal(state.sends, 1);
});

test("an interrupted receipt write retries only the claimed target with the same token", async () => {
  const state = fixture();
  const tokens: string[] = [];
  const send = state.options.browser;
  state.options.browser = async (token, options) => {
    tokens.push(token);
    return send(token, options);
  };
  const save = state.options.save;
  let interrupted = true;
  state.options.save = async (...args) => {
    if (interrupted) {
      interrupted = false;
      throw new Error("Receipt reply lost");
    }
    return save(...args);
  };
  await assert.rejects(deliverOwnerIncidentNotice(state.options), /Receipt reply lost/);
  assert.equal(state.record.externalDelivery[0].state, "claimed");
  assert.equal(state.record.externalDelivery[0].target, state.destination.id);
  assert.equal(state.receipts, 0);
  assert.deepEqual(await deliverOwnerIncidentNotice(state.options), { state: "delivered" });
  assert.deepEqual(tokens, [state.record.externalDelivery[0].token,
    state.record.externalDelivery[0].token]);
  assert.equal(state.sends, 2);
  assert.equal(state.receipts, 1);
});

test("consent withdrawal, stale source and changed login scope stop a platform send", async () => {
  const denied = fixture();
  denied.policy = setBreachAlertTarget(denied.policy, denied.destination, false);
  assert.deepEqual(await deliverOwnerIncidentNotice(denied.options), { state: "off" });
  assert.equal(denied.claims, 0);

  const stale = fixture();
  stale.options.readSnapshot = async () => null;
  assert.deepEqual(await deliverOwnerIncidentNotice(stale.options), { state: "source-stale" });
  assert.equal(stale.claims, 0);

  const changed = fixture();
  changed.options.readScope = async () => [];
  assert.deepEqual(await deliverOwnerIncidentNotice(changed.options), { state: "audit-stale" });
  assert.equal(changed.claims, 0);

  const revokedAfterClaim = fixture();
  const originalClaim = revokedAfterClaim.options.claim;
  revokedAfterClaim.options.claim = async (...args: Parameters<typeof originalClaim>) => {
    const claimed = await originalClaim(...args);
    revokedAfterClaim.policy = setBreachAlertTarget(revokedAfterClaim.policy,
      revokedAfterClaim.destination, false);
    return claimed;
  };
  assert.deepEqual(await deliverOwnerIncidentNotice(revokedAfterClaim.options), { state: "off" });
  assert.equal(revokedAfterClaim.claims, 1);
  assert.equal(revokedAfterClaim.sends, 0);

  const revokedDuringWorker = fixture();
  revokedDuringWorker.options.registration = async () => {
    revokedDuringWorker.policy = setBreachAlertTarget(revokedDuringWorker.policy,
      revokedDuringWorker.destination, false);
    return { showNotification: async () => { throw new Error("No send permitted"); } };
  };
  assert.deepEqual(await deliverOwnerIncidentNotice(revokedDuringWorker.options), { state: "off" });
  assert.equal(revokedDuringWorker.claims, 1);
  assert.equal(revokedDuringWorker.sends, 0);
});

test("a lost claim reply or lock never authorizes the OS call", async () => {
  const lost = fixture();
  lost.options.claim = async () => undefined;
  assert.deepEqual(await deliverOwnerIncidentNotice(lost.options), { state: "inactive" });
  assert.equal(lost.sends, 0);

  const locked = fixture();
  const originalClaim = locked.options.claim;
  locked.options.claim = async (...args: Parameters<typeof originalClaim>) => {
    const claimed = await originalClaim(...args);
    locked.active = false;
    return claimed;
  };
  assert.deepEqual(await deliverOwnerIncidentNotice(locked.options), { state: "inactive" });
  assert.equal(locked.sends, 0);
});
