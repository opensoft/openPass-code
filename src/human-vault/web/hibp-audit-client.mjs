import { sealIncidentRecord } from "./crypto.mjs";
import { fetchHibpCatalog, readHibpSnapshot, replaceHibpSnapshot,
  currentHibpSnapshot } from "./hibp-catalog.mjs";
import { compareHibpAuditDomains, eligibleHibpAuditDomain, planHibpAudit } from "./hibp-audit.mjs";
import { readOwnerIncidentHistory } from "./incident-history-client.mjs";

const incidentPath = (vaultId, id) => "/v1/vault/" + vaultId + "/incidents/" + id;

function samePersonalScope(before, after) {
  if (!Array.isArray(after) || before.length !== after.length) return false;
  const latest = new Map(after.map(row => [row.id, row]));
  return latest.size === after.length && before.every(row => {
    const current = latest.get(row.id);
    return current && current.version === row.version &&
      Boolean(current.archived) === Boolean(row.archived) &&
      current.summary?.type === row.summary?.type &&
      current.summary?.website === row.summary?.website;
  });
}

function coveredScope(entries) {
  let covered = 0;
  let skipped = 0;
  const domains = new Set();
  for (const entry of entries) {
    if (entry?.archived || entry?.summary?.type !== "login") continue;
    try {
      const domain = eligibleHibpAuditDomain(entry.summary);
      if (!domain ||
          typeof entry.id !== "string" || !entry.id ||
          !Number.isSafeInteger(entry.version) || entry.version < 1) {
        skipped++;
      } else {
        covered++;
        domains.add(domain);
      }
    } catch { skipped++; }
  }
  return { covered, skipped, coveredDomains: [...domains].sort(compareHibpAuditDomains) };
}

// A manual audit is explicit user intent, not an opt-in to background monitoring.
// Each case is sealed before a caller may offer a notification. A partial write
// or lost reply is retried by rereading the encrypted history and replanning.
export async function runManualHibpAudit({ api, key, vaultId, entries, active, recheck,
  fetcher = fetch, storage = caches, origin = location.origin, now = Date.now(), signal,
  newId = () => crypto.randomUUID(), queueExternal = false }) {
  if (!active()) return;
  if (!Array.isArray(entries) || !vaultId || !key || typeof recheck !== "function") {
    throw new TypeError("Invalid audit scope");
  }
  const checkScope = async () => {
    const latest = await recheck();
    if (!active()) return false;
    if (!samePersonalScope(entries, latest)) {
      throw new TypeError("Personal login scope changed during audit");
    }
    return true;
  };
  let snapshot = await readHibpSnapshot(storage, origin);
  if (!active()) return;
  if (!snapshot || !currentHibpSnapshot(snapshot, now)) {
    snapshot = await fetchHibpCatalog(fetcher, now, signal);
    if (!active()) return;
    await replaceHibpSnapshot(snapshot, storage, origin);
    if (!active()) return;
  }
  const history = await readOwnerIncidentHistory(api, key, vaultId, active);
  if (!active() || !history) return;
  if (!await checkScope()) return;
  const plan = planHibpAudit(snapshot, entries, history.map(row => row.record), vaultId, now,
    { queueExternal });
  const previous = new Map(history.map(row => [row.record.identity, row]));
  let changed = 0;
  for (const { record } of plan.changes) {
    if (!active()) return;
    const prior = previous.get(record.identity);
    const id = prior?.id ?? newId();
    const expectedVersion = prior?.version ?? 0;
    const sealed = await sealIncidentRecord(key, vaultId, id, expectedVersion + 1, record);
    if (!active()) return;
    const result = await api(incidentPath(vaultId, id), {
      method: "PUT", payload: { expectedVersion, sealed },
    });
    if (!active()) return;
    if (result?.version !== expectedVersion + 1) throw new TypeError("Incident write changed");
    changed++;
  }
  if (!await checkScope()) return;
  return { ...coveredScope(entries), changed, held: plan.held.length,
    total: history.length + plan.changes.filter(({ record }) => !previous.has(record.identity)).length,
    fetchedAt: snapshot.fetchedAt, source: snapshot.source };
}
