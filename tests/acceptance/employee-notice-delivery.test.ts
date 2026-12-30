import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
// @ts-expect-error Exercise the browser reducer on the same company cases as the service.
import { employeeIncidentVault } from "../../src/human-vault/web/employee-crypto.mjs";
// @ts-expect-error The case reducer is shared by Personal and Employee.
import { holdIncidentSource, reconcileValidatedIncident } from "../../src/human-vault/web/incident-response.mjs";
import { claimEmployeeDelivery, checkEmployeeDeliveryLedger, employeeDeliveryKey,
  emptyEmployeeDeliveryLedger, recordEmployeeDelivery } from
  "../../src/human-vault/web/employee-notice-delivery.mjs";

const report = { source: "synthetic-source", notice: "notice-1", revision: 1,
  reportedOn: "2026-12-01", host: "example.test", state: "active", types: ["credentials"] };
const finding = (item: string) => reconcileValidatedIncident(null,
  employeeIncidentVault("company-scope", item), report,
  [{ itemId: item, itemVersion: 1, origin: "https://example.test",
    relationship: "affected" }]).record;

test("an Employee delivery key coordinates same-site cases without sharing a person's claim", () => {
  const key = employeeDeliveryKey(finding("first-item"), "example.test");
  assert.equal(key, employeeDeliveryKey(finding("second-item"), "example.test"));
  const target = randomUUID();
  const token = randomUUID();
  const first = claimEmployeeDelivery(emptyEmployeeDeliveryLedger(), key, token, target);
  assert.equal(claimEmployeeDelivery(first, key, token, target), first,
    "an uncertain send may retry only on the original installation");
  assert.throws(() => claimEmployeeDelivery(first, key, randomUUID(), randomUUID()), /another claim/);
  const otherPerson = claimEmployeeDelivery(emptyEmployeeDeliveryLedger(), key,
    randomUUID(), randomUUID());
  assert.equal(otherPerson.entries.length, 1,
    "the first person's claim cannot suppress another person's notice");
  const receipt = randomUUID();
  const deliveredAt = "2026-12-30T12:00:00.000Z";
  const delivered = recordEmployeeDelivery(first, key, token, target, receipt, deliveredAt);
  assert.equal(delivered.entries[0]?.state, "delivered");
  assert.equal(recordEmployeeDelivery(delivered, key, token, target, receipt, deliveredAt), delivered);
  assert.throws(() => claimEmployeeDelivery(delivered, key, token, target), /another claim/);
  assert.throws(() => recordEmployeeDelivery(first, key, token, randomUUID(),
    randomUUID(), "2026-12-30T12:00:00.000Z"), /not claimed/);
});

test("Employee delivery rejects source holds, noncurrent sites and malformed receipts", () => {
  const current = finding("first-item");
  assert.throws(() => employeeDeliveryKey(current, "other.example.test"), /current affected site/);
  assert.throws(() => employeeDeliveryKey(holdIncidentSource(current, "unverified",
    "2026-12-30T12:00:00.000Z"), "example.test"), /current affected site/);
  const key = employeeDeliveryKey(current, "example.test");
  const token = randomUUID();
  const target = randomUUID();
  const claimed = claimEmployeeDelivery(emptyEmployeeDeliveryLedger(), key, token, target);
  assert.throws(() => recordEmployeeDelivery(claimed, key, token, target, "not a receipt",
    "2026-12-30T12:00:00.000Z"), /receipt/);
  assert.throws(() => checkEmployeeDeliveryLedger({ format: 1,
    entries: [claimed.entries[0], claimed.entries[0]] }), /entry/);
});
