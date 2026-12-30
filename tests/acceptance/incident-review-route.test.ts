import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";

const route = await import(new URL("../../src/human-vault/web/incident-review-route.mjs",
  import.meta.url).href);
const { parseHibpCatalog } = await import(new URL(
  "../../src/human-vault/web/hibp-catalog.mjs", import.meta.url).href);
const { planHibpAudit } = await import(new URL(
  "../../src/human-vault/web/hibp-audit.mjs", import.meta.url).href);
const { defaultBreachMonitoring, setBreachAlertTarget } = await import(new URL(
  "../../src/human-vault/web/breach-monitoring.mjs", import.meta.url).href);
const { claimExternalAlertDelivery, recordExternalAlertDelivery, holdIncidentSource } =
  await import(new URL("../../src/human-vault/web/incident-response.mjs", import.meta.url).href);

const time = Date.parse("2026-12-29T12:00:00.000Z");
const vaultId = randomUUID();
const target = { id: randomUUID(), channel: "browser" };
const entry = { id: randomUUID(), version: 1,
  summary: { type: "login", website: "https://example.test/login" } };
const catalog = [{ Name: "Example", Title: "Example Service", Domain: "example.test",
  BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
  ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"],
  IsVerified: true, IsFabricated: false, IsSensitive: false, IsRetired: false,
  IsSpamList: false, IsMalware: false, IsStealerLog: false }];

function fixture(notificationTarget = target) {
  const snapshot = parseHibpCatalog(JSON.stringify(catalog), time);
  const policy = setBreachAlertTarget({ ...defaultBreachMonitoring(), enabled: true },
    notificationTarget, true);
  let record = planHibpAudit(snapshot, [entry], [], vaultId, time,
    { queueExternal: true }).changes[0].record;
  const delivery = record.externalDelivery[0];
  record = claimExternalAlertDelivery(record, delivery.key, delivery.token, notificationTarget.id);
  record = recordExternalAlertDelivery(record, delivery.key, delivery.token, notificationTarget.id,
    "receipt_123", new Date(time).toISOString());
  return { policy, target: notificationTarget, permission: "granted", snapshot, entries: [entry],
    history: [{ record }], vaultId, now: time };
}

test("generic notice route keeps only a short-lived tab hint", () => {
  const values = new Map<string, string>();
  const storage = { setItem(key: string, value: string) { values.set(key, value); },
    getItem(key: string) { return values.get(key) ?? null; },
    removeItem(key: string) { values.delete(key); } };
  let cleaned = "";
  assert.equal(route.captureIncidentReviewHint({
    location: { href: "https://vault.example.test/?security=review#top" },
    history: { replaceState(_state: unknown, _title: string, url: string) { cleaned = url; } },
    storage, now: () => time,
  }), true);
  assert.equal(cleaned, "/#top");
  assert.equal(route.incidentReviewHintPending({ storage, now: () => time + 1000 }), true);
  assert.equal(route.incidentReviewHintPending({ storage, now: () => time + 11 * 60_000 }), false);
  assert.equal(values.size, 0);
  assert.equal(route.captureIncidentReviewHint({
    location: { href: "https://vault.example.test/?security=review" },
    history: { replaceState() {} }, storage, now: () => time,
  }), true);
  route.clearIncidentReviewHint({ storage });
  assert.equal(route.incidentReviewHintPending({ storage, now: () => time }), false);
});

test("post-unlock routing requires current consent, source, scope and delivered history", () => {
  const current = fixture();
  assert.equal(route.canOpenIncidentReview(current), true);
  assert.equal(route.canOpenIncidentReview({ ...current, permission: "denied" }), false);
  assert.equal(route.canOpenIncidentReview({ ...current,
    policy: setBreachAlertTarget(current.policy, target, false) }), false);
  assert.equal(route.canOpenIncidentReview({ ...current, target: { ...target, id: randomUUID() } }), false);
  assert.equal(route.canOpenIncidentReview({ ...current, entries: [] }), false);
  const noCurrentMatch = planHibpAudit(current.snapshot, [],
    [current.history[0]!.record], vaultId, time).changes[0].record;
  assert.equal(noCurrentMatch.matches.length, 0);
  assert.equal(route.canOpenIncidentReview({ ...current, entries: [],
    history: [{ record: noCurrentMatch }] }), false,
  "an earlier delivered alert cannot reopen a case after saved-site scope is removed");
  assert.equal(route.canOpenIncidentReview({ ...current, now: time + 49 * 60 * 60_000 }), false);
  assert.equal(route.canOpenIncidentReview({ ...current, history: [{ record:
    holdIncidentSource(current.history[0]!.record, "retired", new Date(time).toISOString()) }] }), false);
  const corrected = parseHibpCatalog(JSON.stringify([{ ...catalog[0],
    ModifiedDate: "2025-04-04T11:22:33Z" }]), time);
  assert.equal(route.canOpenIncidentReview({ ...current, snapshot: corrected }), false);
});

test("Android review uses the same current consent and delivered-scope gate", () => {
  const current = fixture({ id: randomUUID(), channel: "android" });
  assert.equal(route.canOpenIncidentReview(current), true);
  assert.equal(route.canOpenIncidentReview({ ...current, permission: "denied" }), false);
  assert.equal(route.canOpenIncidentReview({ ...current, target: target }), false);
  assert.equal(route.canOpenIncidentReview({ ...current, entries: [] }), false);
  assert.equal(route.canOpenIncidentReview({ ...current, history: [] }), false);
});
