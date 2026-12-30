import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";

const monitoring = await import(new URL("../../src/human-vault/web/breach-monitoring.mjs", import.meta.url).href);
const vaultCrypto = await import(new URL("../../src/human-vault/web/crypto.mjs", import.meta.url).href);
const client = await import(new URL("../../src/human-vault/web/breach-monitoring-client.mjs", import.meta.url).href);
const at = Date.parse("2026-12-29T12:00:00.000Z");
const fetchedAt = "2026-12-29T11:00:00.000Z";

test("breach monitoring remains off by default and validates encrypted policy input", () => {
  const policy = monitoring.defaultBreachMonitoring();
  assert.deepEqual(policy, { enabled: false, auditSchedule: "manual", externalAlerts: false,
    alertTargets: [], lastAudit: null, lastCompleteAt: null });
  assert.equal(monitoring.fullBreachAuditDue(policy, at), false);
  assert.throws(() => monitoring.checkBreachMonitoring({ ...policy, sites: ["private.example"] }));
  assert.throws(() => monitoring.checkBreachMonitoring({ ...policy, auditSchedule: "hourly" }));
  assert.equal(monitoring.checkBreachMonitoring({ ...policy, auditInProgress: true }).auditInProgress, true);
  assert.throws(() => monitoring.checkBreachMonitoring({ ...policy, auditInProgress: "yes" }));
  assert.throws(() => monitoring.checkBreachMonitoring({ ...policy, lastCompleteAt: fetchedAt }));
});

test("encrypted opt-in binds each browser or Android installation and legacy policy fails closed", () => {
  const browser = { id: "11111111-1111-4111-8111-111111111111", channel: "browser" };
  const android = { id: "22222222-2222-4222-8222-222222222222", channel: "android" };
  const anotherBrowser = { id: "33333333-3333-4333-8333-333333333333", channel: "browser" };
  const base = { ...monitoring.defaultBreachMonitoring(), enabled: true };
  assert.throws(() => monitoring.setBreachAlertTarget(monitoring.defaultBreachMonitoring(),
    browser, true));
  const browserOnly = monitoring.setBreachAlertTarget(base, browser, true);
  assert.equal(monitoring.breachAlertAllowed(browserOnly, browser), true);
  assert.equal(monitoring.breachAlertAllowed(browserOnly, android), false);
  assert.equal(monitoring.breachAlertAllowed(browserOnly, anotherBrowser), false);
  const both = monitoring.setBreachAlertTarget(browserOnly, android, true);
  assert.equal(monitoring.breachAlertAllowed(both, android), true);
  assert.equal(monitoring.breachAlertAllowed({ ...both, enabled: false }, android), false);
  const rescheduled = monitoring.setBreachMonitoringChoice(both, true, "weekly");
  assert.equal(monitoring.breachAlertAllowed(rescheduled, android), true);
  const stopped = monitoring.setBreachMonitoringChoice(rescheduled, false, "weekly");
  assert.deepEqual(stopped.alertTargets, []);
  assert.equal(stopped.externalAlerts, false);
  assert.equal(monitoring.breachAlertAllowed(monitoring.setBreachMonitoringChoice(stopped,
    true, "weekly"), android), false, "restarting checks needs fresh device consent");
  assert.equal(monitoring.breachAlertAllowed(monitoring.setBreachAlertTarget(both, browser, false), browser), false);
  assert.deepEqual(monitoring.setBreachAlertTarget(
    monitoring.setBreachAlertTarget(both, browser, false), android, false).alertTargets, []);
  const old = { enabled: true, auditSchedule: "daily", externalAlerts: false,
    lastAudit: null, lastCompleteAt: null };
  assert.equal(monitoring.breachAlertAllowed(old, browser), false);
  assert.equal(monitoring.breachAlertAllowed(monitoring.setBreachAlertTarget(old, browser, true), browser), true);
  assert.throws(() => monitoring.checkBreachMonitoring({ ...old, externalAlerts: true }));
  assert.throws(() => monitoring.checkBreachMonitoring({ ...both, alertTargets: [browser, browser] }));
  assert.throws(() => monitoring.checkBreachMonitoring({ ...both,
    alertTargets: [{ ...android, channel: "email" }] }));
  assert.throws(() => monitoring.setBreachAlertTarget(base, { ...browser, id: "private-site" }, true));
});

test("full audit scheduling retains the last complete result and retries incomplete coverage", () => {
  const policy = { ...monitoring.defaultBreachMonitoring(), enabled: true, auditSchedule: "weekly" };
  assert.equal(monitoring.fullBreachAuditDue(policy, at), true);
  const completed = monitoring.recordBreachAudit(policy, { covered: 4, skipped: 0, held: 0,
    coveredDomains: ["example.test", "other.test"], fetchedAt }, at);
  assert.equal(completed.lastCompleteAt, new Date(at).toISOString());
  assert.deepEqual(completed.lastAudit.coveredDomains, ["example.test", "other.test"]);
  assert.throws(() => monitoring.recordBreachAudit(policy, { covered: 2, skipped: 0, held: 0,
    coveredDomains: ["example.test", "example.test"], fetchedAt }, at));
  assert.equal(monitoring.fullBreachAuditDue(completed, at + 86_400_000), false);
  assert.equal(monitoring.fullBreachAuditDue(completed, at + 7 * 86_400_000), true);
  assert.equal(monitoring.fullBreachAuditDue(completed, at - 1), true,
    "a clock rollback must not postpone a completed audit indefinitely");
  const partial = monitoring.recordBreachAudit(completed, {
    covered: 3, skipped: 1, held: 0, coveredDomains: ["later.test"], fetchedAt,
  }, at + 7 * 86_400_000);
  assert.equal(partial.lastAudit.complete, false);
  assert.equal(partial.lastCompleteAt, completed.lastCompleteAt);
  assert.deepEqual(partial.lastCompleteAudit, completed.lastAudit);
  assert.match(monitoring.describeBreachCoverage(partial),
    /Covered domains in the latest audit: later\.test\. Last complete covered domains: example\.test, other\.test\./);
  const anotherPartial = monitoring.recordBreachAudit(partial, {
    covered: 2, skipped: 1, held: 0, coveredDomains: ["newer.test"], fetchedAt,
  }, at + 7 * 86_400_000 + 60 * 60_000);
  assert.deepEqual(anotherPartial.lastCompleteAudit, completed.lastAudit);
  const recovered = monitoring.recordBreachAudit(anotherPartial, {
    covered: 1, skipped: 0, held: 0, coveredDomains: ["recovered.test"], fetchedAt,
  }, at + 7 * 86_400_000 + 2 * 60 * 60_000);
  assert.equal(recovered.lastCompleteAudit, null);
  assert.equal(recovered.lastCompleteAt, recovered.lastAudit.at);
  assert.throws(() => monitoring.checkBreachMonitoring({ ...partial,
    lastCompleteAudit: { ...completed.lastAudit, at: partial.lastAudit.at } }));
  assert.match(monitoring.describeBreachAuditFailure(partial, "source"),
    /Audit incomplete\. No new result was saved\. Last complete Personal audit: 2026-12-29T12:00:00\.000Z\. The public catalog could not be refreshed or validated/);
  assert.match(monitoring.describeBreachAuditFailure(partial, "access"),
    /Vault access or a saved login changed\. Refresh access and retry/);
  assert.throws(() => monitoring.describeBreachAuditFailure(partial, "all-clear"));
  assert.equal(monitoring.fullBreachAuditDue(partial, at + 7 * 86_400_000 + 59 * 60_000), false);
  assert.equal(monitoring.fullBreachAuditDue(partial, at + 7 * 86_400_000 + 60 * 60_000), true);
  assert.equal(monitoring.fullBreachAuditDue(partial, at + 7 * 86_400_000 - 1), true,
    "a clock rollback must not postpone incomplete coverage indefinitely");
  assert.equal(monitoring.fullBreachAuditDue({ ...partial, enabled: false }, at + 8 * 86_400_000), false);
  assert.throws(() => monitoring.checkBreachMonitoring({ ...partial,
    lastAudit: { ...partial.lastAudit, complete: true } }));
});

test("legacy incomplete audit does not claim coverage for an older complete timestamp", () => {
  const legacy = monitoring.recordBreachAudit(monitoring.defaultBreachMonitoring(), {
    covered: 1, skipped: 0, held: 0, fetchedAt,
  }, at);
  const previous = { ...legacy, lastAudit: { ...legacy.lastAudit, coveredDomains: undefined } };
  delete previous.lastAudit.coveredDomains;
  const partial = monitoring.recordBreachAudit(previous, {
    covered: 1, skipped: 1, held: 0, coveredDomains: ["later.test"], fetchedAt,
  }, at + 60_000);
  assert.match(monitoring.describeBreachCoverage(partial),
    /Last complete covered domains: not recorded by this audit version/);
});

test("daily catalog refresh is independent of the full-audit schedule", () => {
  const policy = { ...monitoring.defaultBreachMonitoring(), enabled: true, auditSchedule: "weekly" };
  assert.equal(monitoring.breachCatalogRefreshDue(policy, null, at), true);
  assert.equal(monitoring.breachCatalogRefreshDue(policy, fetchedAt, at), false);
  assert.equal(monitoring.breachCatalogRefreshDue(policy, fetchedAt, Date.parse(fetchedAt) + 86_400_000), true);
  assert.equal(monitoring.fullBreachAuditDue(policy, at), true);
  assert.equal(monitoring.breachCatalogRefreshDue({ ...policy, enabled: false }, null, at), false);
  assert.throws(() => monitoring.breachCatalogRefreshDue(policy, "not-a-date", at));
  assert.equal(monitoring.breachCatalogRefreshDue(policy, "2026-12-30T00:00:00.000Z", at), true);
});

test("encrypted monitoring settings bind to their vault and version", async () => {
  const vault = randomUUID();
  const { key } = await vaultCrypto.createKey(vault, "breach-monitoring-test-passphrase-1");
  const { key: otherKey } = await vaultCrypto.createKey(vault, "breach-monitoring-test-passphrase-2");
  const policy = monitoring.setBreachAlertTarget({ ...monitoring.defaultBreachMonitoring(),
    enabled: true, auditSchedule: "daily" },
    { id: "11111111-1111-4111-8111-111111111111", channel: "browser" }, true);
  const sealed = await vaultCrypto.sealBreachMonitoring(key, vault, 1, policy);
  assert.equal(JSON.stringify(sealed).includes("auditSchedule"), false);
  assert.equal(JSON.stringify(sealed).includes("11111111-1111"), false);
  assert.deepEqual(await vaultCrypto.openBreachMonitoring(key, vault, 1, sealed), policy);
  await assert.rejects(vaultCrypto.openBreachMonitoring(key, randomUUID(), 1, sealed));
  await assert.rejects(vaultCrypto.openBreachMonitoring(key, vault, 2, sealed));
  await assert.rejects(vaultCrypto.openBreachMonitoring(otherKey, vault, 1, sealed));
  const rekeyed = await vaultCrypto.rekeyBreachMonitoring(key, otherKey, vault, 1, sealed);
  assert.deepEqual(await vaultCrypto.openBreachMonitoring(otherKey, vault, 1, rekeyed), policy);
  await assert.rejects(vaultCrypto.openBreachMonitoring(key, vault, 1, rekeyed));
});

test("a complete 100-domain Personal audit fits the bounded encrypted policy", async () => {
  const vault = randomUUID();
  const { key } = await vaultCrypto.createKey(vault, "breach-monitoring-100-domains-passphrase");
  const coveredDomains = Array.from({ length: 100 }, (_, index) =>
    `d${String(index).padStart(3, "0")}${"a".repeat(56)}.${"b".repeat(60)}.${"c".repeat(60)}.${"d".repeat(60)}.test`);
  const policy = monitoring.recordBreachAudit(monitoring.defaultBreachMonitoring(), {
    covered: 100, skipped: 0, held: 0, coveredDomains, fetchedAt,
  }, at);
  const sealed = await vaultCrypto.sealBreachMonitoring(key, vault, 1, policy);
  assert.ok(Buffer.from(sealed.data, "base64url").length < 32_768);
  assert.ok(Buffer.byteLength(JSON.stringify({ expectedVersion: 0, sealed })) < 49_152);
  assert.equal(JSON.stringify(sealed).includes(coveredDomains[0]!), false);
  assert.deepEqual((await vaultCrypto.openBreachMonitoring(key, vault, 1, sealed)).lastAudit.coveredDomains,
    coveredDomains);
  const partialDomains = coveredDomains.map(domain => "e" + domain.slice(1));
  const partial = monitoring.recordBreachAudit(policy, {
    covered: 100, skipped: 1, held: 0, coveredDomains: partialDomains, fetchedAt,
  }, at + 60_000);
  const retained = await vaultCrypto.sealBreachMonitoring(key, vault, 2, partial);
  assert.ok(Buffer.from(retained.data, "base64url").length < 81_920);
  assert.ok(Buffer.byteLength(JSON.stringify({ expectedVersion: 1, sealed: retained })) < 98_304);
  const reopened = await vaultCrypto.openBreachMonitoring(key, vault, 2, retained);
  assert.deepEqual(reopened.lastAudit.coveredDomains, partialDomains);
  assert.deepEqual(reopened.lastCompleteAudit.coveredDomains, coveredDomains);
});

test("owner client persists ciphertext with a compare-and-swap version and honors cancellation", async () => {
  const vault = randomUUID();
  const { key } = await vaultCrypto.createKey(vault, "breach-monitoring-client-test-passphrase");
  const address = "/v1/vault/" + vault + "/breach-monitoring";
  let stored: { version: number; sealed: unknown } | undefined;
  const requests: Array<{ method: string; payload: { expectedVersion: number; sealed: unknown } }> = [];
  const api = async (path: string, options?: { method: string; payload: { expectedVersion: number; sealed: unknown } }) => {
    assert.equal(path, address);
    if (!options) return stored ?? null;
    requests.push(options);
    assert.equal(options.method, "PUT");
    assert.equal(options.payload.expectedVersion, stored?.version ?? 0);
    stored = { version: (stored?.version ?? 0) + 1, sealed: options.payload.sealed };
    return { version: stored.version };
  };
  let active = true;
  const current = await client.readOwnerBreachMonitoring(api, key, vault, () => active);
  assert.equal(current.version, 0);
  assert.equal(current.policy.enabled, false);
  const policy = { ...current.policy, enabled: true, auditSchedule: "daily" };
  const saved = await client.saveOwnerBreachMonitoring(api, key, vault, current, policy, () => active);
  assert.equal(saved.version, 1);
  assert.equal(JSON.stringify(requests[0]).includes("daily"), false);
  assert.deepEqual(await client.readOwnerBreachMonitoring(api, key, vault, () => active), saved);
  active = false;
  assert.equal(await client.readOwnerBreachMonitoring(api, key, vault, () => active), undefined);
  assert.equal(await client.saveOwnerBreachMonitoring(api, key, vault, saved,
    { ...policy, enabled: false }, () => active), undefined);
  assert.equal(requests.length, 1);
});
