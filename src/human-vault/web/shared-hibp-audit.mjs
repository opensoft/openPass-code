import { openBreachMonitoring, openItemSummary, sealBreachMonitoring, sealIncidentRecord } from "./crypto.mjs";
import { defaultBreachMonitoring, recordBreachAudit, setBreachAlertTarget,
  setBreachMonitoringChoice } from "./breach-monitoring.mjs";
import { fetchHibpCatalog, readHibpSnapshot, replaceHibpSnapshot,
  currentHibpSnapshot } from "./hibp-catalog.mjs";
import { coveredHibpAuditDomains, eligibleHibpAuditDomain, planHibpAudit } from "./hibp-audit.mjs";
import { readSharedIncidentHistory } from "./scoped-incident-history.mjs";

const writable = current => ["owner", "manager", "editor"].includes(current.role) &&
  !current.rotationRequired;
const sameItems = (before, after) => before.length === after.length && before.every(item => {
  const latest = after.find(row => row.id === item.id);
  return latest?.version === item.version;
});
const eligible = item => Boolean(eligibleHibpAuditDomain(item.summary));

// Only the unlocked, writable vault selected by the user can run this check.
// The catalog request carries no saved site, account, password or vault ID.
export async function runManualSharedHibpAudit({ api, current, path, active, recheck,
  fetcher = fetch, storage = caches, origin = location.origin, now = Date.now(), signal,
  newId = () => crypto.randomUUID(), expectedMonitoringVersion }) {
  if (expectedMonitoringVersion !== undefined &&
      (!Number.isSafeInteger(expectedMonitoringVersion) || expectedMonitoringVersion < 1 ||
        expectedMonitoringVersion >= 1_000_000)) throw new TypeError("Invalid scheduled monitoring policy");
  if (!active() || !writable(current) || typeof api !== "function" ||
      typeof recheck !== "function" || !current?.id || !current?.key ||
      !["/v1/shared-vaults/", "/v1/household-vaults/"].some(prefix => path.startsWith(prefix))) return;
  if (!await recheck(current) || !active() || !writable(current)) return;
  const access = { role: current.role, keyGeneration: current.keyGeneration,
    rotationEpoch: current.rotationEpoch, audienceVersion: current.audience?.version };
  const sameAccess = () => current.role === access.role &&
    current.keyGeneration === access.keyGeneration &&
    current.rotationEpoch === access.rotationEpoch &&
    current.audience?.version === access.audienceVersion;
  const checkAccess = async () => {
    if (!active()) return false;
    const allowed = await recheck(current);
    if (!active()) return false;
    if (!allowed || !writable(current) || !sameAccess()) {
      throw new TypeError("Shared login access changed during audit");
    }
    return true;
  };
  const rows = await api(path + "/items");
  if (!active()) return;
  if (!Array.isArray(rows) || rows.length > 128) throw new TypeError("Invalid shared login scope");
  const items = [];
  for (const row of rows) {
    if (!row || typeof row.id !== "string" || !Number.isSafeInteger(row.version) || row.version < 1) {
      throw new TypeError("Invalid shared login revision");
    }
    const summary = await openItemSummary(current.key, current.id, row.id, row);
    if (!active()) return;
    items.push({ ...row, summary });
  }
  let snapshot = await readHibpSnapshot(storage, origin);
  if (!active()) return;
  if (!snapshot || !currentHibpSnapshot(snapshot, now)) {
    snapshot = await fetchHibpCatalog(fetcher, now, signal);
    if (!active()) return;
    await replaceHibpSnapshot(snapshot, storage, origin);
    if (!active()) return;
  }
  const history = await readSharedIncidentHistory(api, current.key, current.id, path, active);
  if (!active() || !history || !await checkAccess()) return;
  const latest = await api(path + "/items");
  if (!active()) return;
  if (!Array.isArray(latest) || !sameItems(items, latest)) {
    throw new TypeError("Shared login access changed during audit");
  }

  // Reserve the complete scoped inventory before changing any item-bound
  // case. A sender refuses this encrypted hold, so it cannot choose from a
  // partial multi-item audit. An interrupted audit leaves delivery paused
  // until a later full run replaces the hold.
  const inventory = items.map(({ id, version }) => ({ id, version }))
    .sort((a, b) => a.id.localeCompare(b.id));
  const priorCoverage = await api(path + "/breach-monitoring");
  if (!active() || !await checkAccess()) return;
  const priorPolicy = priorCoverage
    ? await openBreachMonitoring(current.key, current.id,
      priorCoverage.version, priorCoverage.sealed)
    : defaultBreachMonitoring();
  const startedVersion = (priorCoverage?.version ?? 0) + 1;
  const startedPolicy = { ...priorPolicy, auditInProgress: true };
  const started = await api(path + "/breach-monitoring", "PUT", {
    expectedVersion: startedVersion - 1, keyGeneration: current.keyGeneration,
    ...(expectedMonitoringVersion !== undefined && { expectedMonitoringVersion }),
    ...(current.family && { audienceVersion: current.audience.version }),
    inventory, sealed: await sealBreachMonitoring(current.key, current.id,
      startedVersion, startedPolicy),
  });
  if (!active()) return;
  if (started?.version !== startedVersion) throw new TypeError("Shared audit hold changed");

  let changed = 0;
  let held = 0;
  let total = 0;
  const plans = [];
  for (const item of items) {
    const prior = history.filter(row => row.item === item.id);
    const entry = { id: item.id, version: item.version, summary: item.summary };
    const plan = planHibpAudit(snapshot, [entry], prior.map(row => row.record), current.id, now,
      { queueExternal: startedPolicy.externalAlerts });
    const byIdentity = new Map(prior.map(row => [row.record.identity, row]));
    plans.push({ item, plan, byIdentity });
    held += plan.held.length;
    total += prior.length + plan.changes.filter(({ record }) => !byIdentity.has(record.identity)).length;
  }
  if (plans.reduce((count, { plan }) => count + plan.changes.length, 0) > 128) {
    throw new TypeError("Too many shared incident changes");
  }
  for (const { item, plan, byIdentity } of plans) {
    for (const { record } of plan.changes) {
      if (!await checkAccess()) return;
      const previous = byIdentity.get(record.identity);
      const id = previous?.id ?? newId();
      const expectedVersion = previous?.version ?? 0;
      const sealed = await sealIncidentRecord(current.key, current.id, id, expectedVersion + 1, record);
      if (!active()) return;
      const payload = { item: item.id, expectedVersion, expectedItemVersion: item.version,
        keyGeneration: current.keyGeneration, sealed,
        ...(expectedMonitoringVersion !== undefined && { expectedMonitoringVersion }),
        ...(current.family && { audienceVersion: current.audience.version }) };
      const saved = await api(path + "/incidents/" + id, "PUT", payload);
      if (!active()) return;
      if (saved?.version !== expectedVersion + 1) throw new TypeError("Shared incident write changed");
      changed++;
    }
  }
  if (!await checkAccess()) return;
  const completed = await api(path + "/items");
  if (!active()) return;
  if (!Array.isArray(completed) || !sameItems(items, completed)) {
    throw new TypeError("Shared login access changed during audit");
  }
  const result = { covered: items.filter(eligible).length, skipped: items.filter(item => !eligible(item)).length,
    changed, held, total, coveredDomains: coveredHibpAuditDomains(items),
    fetchedAt: snapshot.fetchedAt, source: snapshot.source };
  const auditAt = Math.max(now, (startedPolicy.lastAudit ? Date.parse(startedPolicy.lastAudit.at) + 1 : 0));
  const next = { ...recordBreachAudit(startedPolicy, result, auditAt), auditInProgress: false };
  const sealed = await sealBreachMonitoring(current.key, current.id, startedVersion + 1, next);
  if (!active() || !await checkAccess()) return;
  const saved = await api(path + "/breach-monitoring", "PUT", {
    expectedVersion: startedVersion, keyGeneration: current.keyGeneration,
    ...(expectedMonitoringVersion !== undefined && { expectedMonitoringVersion }),
    ...(current.family && { audienceVersion: current.audience.version }),
    inventory,
    sealed,
  });
  if (!active()) return;
  if (saved?.version !== startedVersion + 1) throw new TypeError("Shared breach coverage write changed");
  return { ...result, coverageVersion: saved.version };
}

export async function readSharedBreachCoverage(api, current, path) {
  const coverage = await api(path + "/breach-monitoring");
  return { version: coverage?.version ?? 0, policy: coverage
    ? await openBreachMonitoring(current.key, current.id, coverage.version, coverage.sealed)
    : defaultBreachMonitoring() };
}

// A custodian's explicit installation choice is a settings-only write. It
// deliberately carries no inventory proof, so the service clears the current
// coverage head and a full audit is required before any notice may be sent.
export async function saveSharedIncidentNoticeChoice({ api, current, path, active,
  recheck, target, allowed }) {
  const custodian = () => ["owner", "manager"].includes(current?.role) &&
    !current.rotationRequired;
  if (typeof api !== "function" || typeof active !== "function" ||
      typeof recheck !== "function" || !current?.id || !current?.key ||
      path !== `/v1/${current.family ? "household" : "shared"}-vaults/${encodeURIComponent(current.id)}` ||
      !custodian() || typeof allowed !== "boolean") return;
  if (!active() || !await recheck(current) || !active() || !custodian()) return;
  const { version, policy } = await readSharedBreachCoverage(api, current, path);
  if (!active() || !await recheck(current) || !active() || !custodian()) return;
  const enabled = allowed && !policy.enabled
    ? setBreachMonitoringChoice(policy, true, policy.auditSchedule) : policy;
  const next = setBreachAlertTarget(enabled, target, allowed);
  if (JSON.stringify(next) === JSON.stringify(policy)) return { version, policy };
  const sealed = await sealBreachMonitoring(current.key, current.id, version + 1, next);
  if (!active() || !await recheck(current) || !active() || !custodian()) return;
  const saved = await api(path + "/breach-monitoring", "PUT", {
    expectedVersion: version, keyGeneration: current.keyGeneration,
    ...(current.family && { audienceVersion: current.audience.version }), sealed,
  });
  if (!active() || saved?.version !== version + 1) return;
  return { version: saved.version, policy: next };
}
