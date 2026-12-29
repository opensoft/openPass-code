import { openEmployeeCoverage, openWork, sealEmployeeCoverage, sealWorkIncident,
  employeeIncidentVault } from "./employee-crypto.mjs";
import { emptyEmployeeCoverage, recordEmployeeCoverage } from "./employee-breach-coverage.mjs";
import { fetchHibpCatalog, readHibpSnapshot, replaceHibpSnapshot,
  currentHibpSnapshot } from "./hibp-catalog.mjs";
import { coveredHibpAuditDomains, eligibleHibpAuditDomain, planHibpAudit } from "./hibp-audit.mjs";
import { readEmployeeIncidentHistory } from "./scoped-incident-history.mjs";

const writable = item => ["editor", "custodian"].includes(item.role);
const sameInventory = (before, after) => Array.isArray(after) &&
  before.length === after.length && before.every(item => {
    const latest = after.find(row => row.id === item.id);
    return latest && item.revision === latest.revision &&
      item.generation === latest.generation && item.role === latest.role &&
      item.rotate === latest.rotate &&
      JSON.stringify(item.audience) === JSON.stringify(latest.audience);
  });

function covered(entry) {
  return Boolean(eligibleHibpAuditDomain(entry.summary));
}

// This is an explicit, foreground check of one currently unlocked company.
// The full public catalog is fetched without a site, account or password.
// Each incident stays bound to its affected item and company recovery key.
export async function runManualEmployeeHibpAudit({ call, access, active,
  fetcher = fetch, storage = caches, origin = location.origin, now = Date.now(), signal,
  newId = () => crypto.randomUUID(), expectedMonitoringVersion }) {
  if (expectedMonitoringVersion !== undefined &&
      (!Number.isSafeInteger(expectedMonitoringVersion) || expectedMonitoringVersion < 1 ||
        expectedMonitoringVersion >= 1_000_000)) throw new TypeError("Invalid scheduled monitoring policy");
  if (!active()) return;
  if (typeof call !== "function" || !access?.scope || !access?.kid || !access?.spki ||
      !access?.principal || typeof newId !== "function") throw new TypeError("Invalid Employee audit scope");
  const scope = await call("coveragescope");
  if (!active()) return;
  if (!/^[A-Za-z0-9_-]{43}$/.test(scope?.digest)) throw new TypeError("Invalid Employee coverage scope");
  const { items } = await call("list");
  if (!active()) return;
  if (!Array.isArray(items) || items.length > 128) throw new TypeError("Invalid Employee item scope");
  const selected = items.filter(writable);

  const entries = [];
  for (const item of selected) {
    if (typeof item.id !== "string" || !Number.isSafeInteger(item.revision) || item.revision < 1 ||
        !Number.isSafeInteger(item.generation) || item.generation < 1) {
      throw new TypeError("Invalid Employee login revision");
    }
    const result = await call("read", { item: item.id, generation: item.generation, revision: item.revision });
    if (!active()) return;
    const value = await openWork(access.scope, item.id, item.revision, result.sealed, result.key);
    if (!active()) return;
    entries.push({ item, entry: { id: item.id, version: item.revision,
      summary: { type: "login", website: value.website } } });
  }

  let snapshot = await readHibpSnapshot(storage, origin);
  if (!active()) return;
  if (!snapshot || !currentHibpSnapshot(snapshot, now)) {
    snapshot = await fetchHibpCatalog(fetcher, now, signal);
    if (!active()) return;
    await replaceHibpSnapshot(snapshot, storage, origin);
    if (!active()) return;
  }
  const history = await readEmployeeIncidentHistory(call, access.scope, active);
  if (!active() || !history) return;
  const latest = await call("list");
  if (!active()) return;
  if (!sameInventory(items, latest?.items)) {
    throw new TypeError("Employee login access changed during audit");
  }

  let changed = 0;
  let held = 0;
  let total = 0;
  let plannedChanges = 0;
  const planned = [];
  for (const { item, entry } of entries) {
    if (!active()) return;
    const vaultId = employeeIncidentVault(access.scope, item.id);
    const prior = history.filter(row => row.item === item.id);
    const plan = planHibpAudit(snapshot, [entry], prior.map(row => row.record), vaultId, now);
    const byIdentity = new Map(prior.map(row => [row.record.identity, row]));
    planned.push({ item, plan, byIdentity });
    plannedChanges += plan.changes.length;
    if (plannedChanges > 128) {
      throw new TypeError("Too many Employee incident changes");
    }
    held += plan.held.length;
    total += prior.length + plan.changes.filter(({ record }) => !byIdentity.has(record.identity)).length;
  }
  for (const { item, plan, byIdentity } of planned) {
    for (const { record } of plan.changes) {
      if (!active()) return;
      const previous = byIdentity.get(record.identity);
      const id = previous?.id ?? newId();
      const expectedVersion = previous?.version ?? 0;
      const sealed = await sealWorkIncident(access, item.id, id, expectedVersion + 1, record);
      if (!active()) return;
      const result = await call("incidentwrite", { item: item.id, generation: item.generation,
        case: id, expectedVersion, expectedItemRevision: item.revision,
        audience: item.audience, sealed,
        ...(expectedMonitoringVersion !== undefined && { expectedMonitoringVersion }) });
      if (!active()) return;
      if (result?.version !== expectedVersion + 1) throw new TypeError("Employee incident write changed");
      changed++;
    }
  }
  const completed = await call("list");
  if (!active()) return;
  if (!sameInventory(items, completed?.items)) {
    throw new TypeError("Employee login access changed during audit");
  }
  const result = { covered: entries.filter(({ entry }) => covered(entry)).length,
    skipped: items.length - entries.filter(({ entry }) => covered(entry)).length,
    changed, held, total, coveredDomains: coveredHibpAuditDomains(entries.map(({ entry }) => entry)),
    fetchedAt: snapshot.fetchedAt, source: snapshot.source };
  const freshScope = await call("coveragescope");
  if (!active()) return;
  if (freshScope?.digest !== scope.digest) throw new TypeError("Employee login access changed during audit");
  const coverage = await call("coverage");
  if (!active()) return;
  const prior = coverage && !coverage.stale
    ? await openEmployeeCoverage(access.scope, access.principal, coverage.version,
      coverage.digest, coverage.sealed, coverage.key)
    : emptyEmployeeCoverage();
  const next = recordEmployeeCoverage(prior, result, now);
  const expectedVersion = coverage?.version ?? 0;
  const sealed = await sealEmployeeCoverage(access, expectedVersion + 1, scope.digest, next);
  if (!active()) return;
  const saved = await call("coveragewrite", { expectedVersion, inventoryDigest: scope.digest, sealed,
    ...(expectedMonitoringVersion !== undefined && { expectedMonitoringVersion }) });
  if (!active()) return;
  if (saved?.version !== expectedVersion + 1) throw new TypeError("Employee coverage write changed");
  return { ...result, coverageVersion: saved.version };
}

export async function readEmployeeBreachCoverage(call, access) {
  const row = await call("coverage");
  if (!row || row.stale) return { stale: Boolean(row?.stale), version: row?.version ?? 0,
    coverage: emptyEmployeeCoverage() };
  return { stale: false, version: row.version,
    coverage: await openEmployeeCoverage(access.scope, access.principal,
    row.version, row.digest, row.sealed, row.key) };
}
