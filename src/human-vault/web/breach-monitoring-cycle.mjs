import { breachCatalogRefreshDue, checkBreachMonitoring, fullBreachAuditDue,
  recordBreachAudit } from "./breach-monitoring.mjs";
import { saveOwnerBreachMonitoring } from "./breach-monitoring-client.mjs";
import { fetchHibpCatalog, readHibpSnapshot, replaceHibpSnapshot } from "./hibp-catalog.mjs";
import { runManualHibpAudit } from "./hibp-audit-client.mjs";

// This is an owner-unlocked cycle, not a background service. The caller must
// recheck its session and unlock epoch, abort on lock, and invoke it only after
// explicit opt-in. No external notifications are sent from this path.
export async function runOptedInBreachCycle({ api, key, vaultId, entries, current, active, recheck,
  fetcher = fetch, storage = caches, origin = location.origin, now = Date.now(), signal,
  newId = () => crypto.randomUUID() }) {
  if (!active()) return;
  if (!current || !Number.isSafeInteger(current.version) || current.version < 0 ||
      !key || !vaultId || !Array.isArray(entries) || typeof recheck !== "function") {
    throw new TypeError("Invalid monitoring scope");
  }
  const policy = checkBreachMonitoring(current.policy);
  if (!policy.enabled) return { state: "off" };
  let snapshot = await readHibpSnapshot(storage, origin);
  if (!active()) return;
  const refreshDue = breachCatalogRefreshDue(policy, snapshot?.fetchedAt ?? null, now);
  const auditDue = fullBreachAuditDue(policy, now);
  if (!refreshDue && !auditDue) return { state: "current", fetchedAt: snapshot.fetchedAt };
  if (refreshDue) {
    snapshot = await fetchHibpCatalog(fetcher, now, signal);
    if (!active()) return;
    await replaceHibpSnapshot(snapshot, storage, origin);
    if (!active()) return;
  }
  const result = await runManualHibpAudit({ api, key, vaultId, entries, active, recheck,
    fetcher, storage, origin, now, signal, newId, queueExternal: policy.externalAlerts });
  if (!active() || !result) return;
  if (!auditDue) return { state: result.skipped || result.held ? "incomplete" : "matched",
    result, refreshDue, auditDue };
  const nextPolicy = recordBreachAudit(policy, result, now);
  const saved = await saveOwnerBreachMonitoring(api, key, vaultId, current, nextPolicy, active, entries);
  if (!active() || !saved) return;
  return { state: result.skipped || result.held ? "incomplete" : "complete",
    result, refreshDue, auditDue, current: saved };
}
