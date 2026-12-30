import { breachAlertAllowed } from "./breach-monitoring.mjs";
import { readOwnerBreachMonitoring } from "./breach-monitoring-client.mjs";
import { currentHibpSnapshot, readHibpSnapshot } from "./hibp-catalog.mjs";
import { planHibpAudit } from "./hibp-audit.mjs";
import { claimOwnerExternalDelivery, readOwnerIncidentHistory,
  saveOwnerExternalDelivery } from "./incident-history-client.mjs";
import { pendingExternalAlerts, retryableExternalAlerts } from "./incident-response.mjs";
import { browserIncidentRegistration, showAndroidIncidentNotice,
  showBrowserIncidentNotice } from "./incident-notifications.mjs";

async function chooseDelivery(history, vaultId, target, select) {
  for (const row of history) {
    for (const retry of retryableExternalAlerts(row.record, vaultId, target.id)) {
      if (await select(row, retry)) return { row, ...retry };
    }
  }
  for (const row of history) {
    for (const pending of pendingExternalAlerts(row.record, vaultId)) {
      if (await select(row, pending)) return { row, ...pending };
    }
  }
  return null;
}

// No background worker opens the vault. The owner must be signed in and
// unlocked. Before each platform send, re-read encrypted consent and history,
// authorized login scope, and the validated full catalog. A changed source or
// scope is reconciled by the next audit, never sent from stale evidence.
export async function deliverOwnerIncidentNotice({ api, key, vaultId, target, active,
  readScope, readPolicy = readOwnerBreachMonitoring,
  readHistory = readOwnerIncidentHistory, readSnapshot = readHibpSnapshot,
  claim = claimOwnerExternalDelivery, save = saveOwnerExternalDelivery,
  registration = browserIncidentRegistration,
  browser = showBrowserIncidentNotice, android = showAndroidIncidentNotice,
  authorize = async () => true, select = async () => true,
  now = () => Date.now() }) {
  if (!active()) return { state: "inactive" };
  if (!key || !vaultId || !target || typeof readScope !== "function") {
    throw new TypeError("Invalid incident delivery scope");
  }
  const consent = await readPolicy(api, key, vaultId, active);
  if (!active() || !consent) return { state: "inactive" };
  if (!breachAlertAllowed(consent.policy, target)) return { state: "off" };
  const snapshot = await readSnapshot();
  if (!active()) return { state: "inactive" };
  if (!snapshot || !currentHibpSnapshot(snapshot, now())) return { state: "source-stale" };
  const scope = await readScope(active);
  if (!active() || !scope) return { state: "inactive" };
  const history = await readHistory(api, key, vaultId, active);
  if (!active() || !history) return { state: "inactive" };
  if (planHibpAudit(snapshot, scope, history.map(row => row.record), vaultId, now()).changes.length) {
    return { state: "audit-stale" };
  }
  const delivery = await chooseDelivery(history, vaultId, target, select);
  if (!delivery) return { state: "current" };
  const intent = { key: delivery.key, token: delivery.token, target: target.id };
  const claimed = await claim(api, key, vaultId, delivery.row, intent, active);
  if (!active() || !claimed) return { state: "inactive" };

  // A claim reply is required even on retry. The second read also catches a
  // revocation or source correction that raced the encrypted CAS write. Resolve
  // a browser worker before those reads so its asynchronous registration
  // cannot leave a stale policy or login scope immediately before the OS call.
  const worker = target.channel === "browser" ? await registration() : null;
  if (!active()) return { state: "inactive" };
  const latestPolicy = await readPolicy(api, key, vaultId, active);
  if (!active() || !latestPolicy) return { state: "inactive" };
  if (!breachAlertAllowed(latestPolicy.policy, target)) return { state: "off" };
  const latestSnapshot = await readSnapshot();
  if (!active()) return { state: "inactive" };
  if (!latestSnapshot || !currentHibpSnapshot(latestSnapshot, now())) {
    return { state: "source-stale" };
  }
  const latestScope = await readScope(active);
  if (!active() || !latestScope) return { state: "inactive" };
  const latestHistory = await readHistory(api, key, vaultId, active);
  if (!active() || !latestHistory) return { state: "inactive" };
  if (planHibpAudit(latestSnapshot, latestScope,
    latestHistory.map(row => row.record), vaultId, now()).changes.length) {
    return { state: "audit-stale" };
  }
  const latestRow = latestHistory.find(row => row.id === claimed.id);
  if (!latestRow || !retryableExternalAlerts(latestRow.record, vaultId, target.id)
    .some(entry => entry.key === intent.key && entry.token === intent.token)) {
    return { state: "superseded" };
  }
  const allowed = () => active() && breachAlertAllowed(latestPolicy.policy, target);
  let result;
  if (target.channel === "browser") {
    if (!await authorize(active, latestRow, intent) || !allowed()) return { state: "inactive" };
    result = await browser(intent.token, { registration: worker, active, allowed });
  } else if (target.channel === "android") {
    if (!await authorize(active, latestRow, intent) || !allowed()) return { state: "inactive" };
    result = await android(intent.token, { active, allowed });
  } else throw new TypeError("Unsupported incident notice channel");
  if (!active() || result?.state !== "accepted") return result ?? { state: "unconfirmed" };
  const receipt = { ...intent, receipt: result.receipt, at: new Date(now()).toISOString() };
  const saved = await save(api, key, vaultId, latestRow, receipt, active);
  return active() && saved ? { state: "delivered" } : { state: "unconfirmed" };
}
