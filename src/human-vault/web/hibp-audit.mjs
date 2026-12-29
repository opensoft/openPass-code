import { currentHibpSnapshot, hibpIncidentReport } from "./hibp-catalog.mjs";
import { checkIncidentRecord, holdIncidentSource, matchActiveIncidentLogins,
  reconcileValidatedIncident } from
  "./incident-response.mjs";

export function eligibleHibpAuditDomain(summary) {
  if (summary?.type !== "login") return null;
  try {
    const site = new URL(summary.website);
    return site.protocol === "https:" && !site.username && !site.password &&
      site.hostname.length <= 253 && /^[a-z0-9.-]+$/.test(site.hostname)
      ? site.hostname : null;
  } catch { return null; }
}

export function compareHibpAuditDomains(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

export function coveredHibpAuditDomains(entries) {
  return [...new Set(entries.flatMap(entry => {
    const domain = !entry?.archived && eligibleHibpAuditDomain(entry?.summary);
    return domain ? [domain] : [];
  }))].sort(compareHibpAuditDomains);
}

// Inventory is navigation metadata only. It contains no login, domain or
// incident details, and it cannot assert that an unopened scope was audited.
export function inventoryHibpAuditScopes(directory, personalId = null) {
  if (!directory || typeof directory !== "object" ||
      !Array.isArray(directory.businesses) || !Array.isArray(directory.shared) ||
      (directory.household !== undefined &&
        !Array.isArray(directory.household?.vaults))) {
    throw new TypeError("Invalid audit scope directory");
  }
  const scopes = [];
  const seen = new Set();
  const add = (kind, id) => {
    if (typeof id !== "string" || !id || id.length > 256) {
      throw new TypeError("Invalid audit scope identifier");
    }
    const key = kind === "employee" ? `employee:${id}` :
      kind === "personal" ? `personal:${id}` : `shared:${id}`;
    if (seen.has(key)) return;
    seen.add(key);
    scopes.push({ kind, id });
  };
  if (personalId !== null) add("personal", personalId);
  for (const vault of directory.household?.vaults ?? []) add("family", vault?.id);
  for (const business of directory.businesses) {
    if (!business || typeof business.id !== "string" || !business.id ||
        business.id.length > 256 || !Array.isArray(business.vaults) ||
        (business.employee !== undefined && typeof business.employee !== "boolean")) {
      throw new TypeError("Invalid business audit directory");
    }
    if (business.employee === true) add("employee", business.id);
    for (const vault of business.vaults) add("shared", vault?.id);
  }
  for (const vault of directory.shared) add("shared", vault?.id);
  return scopes;
}

// Describe only the selected scope. A partial check never becomes an all-clear,
// and a zero-update result must not hide cases already in encrypted history.
export function scopedHibpAuditStatus(result, scope) {
  if (!["company", "vault"].includes(scope) || !result ||
      !["covered", "skipped", "held", "changed", "total"].every(field =>
        Number.isSafeInteger(result[field]) && result[field] >= 0)) {
    throw new TypeError("Invalid scoped audit result");
  }
  if (!result.fetchedAt) return result.skipped
    ? `Audit incomplete. No eligible writable logins were checked in this ${scope}; ` +
      `${result.skipped} skipped. Review access before retrying.`
    : `No saved logins are available to check in this ${scope}.`;
  if (typeof result.fetchedAt !== "string" || !Number.isFinite(Date.parse(result.fetchedAt))) {
    throw new TypeError("Invalid scoped catalog time");
  }
  const domains = result.coveredDomains;
  if (domains !== undefined && (!Array.isArray(domains) || domains.length > result.covered ||
      domains.length > 128 || domains.some((domain, index) =>
        typeof domain !== "string" || eligibleHibpAuditDomain({ type: "login", website: `https://${domain}` }) !== domain ||
        (index > 0 && domains[index - 1] >= domain)))) {
    throw new TypeError("Invalid scoped audit domains");
  }
  const complete = result.skipped === 0 && result.held === 0;
  const opening = complete ? "Full audit complete." : "Audit incomplete. No all-clear is available.";
  const detail = complete && result.total === 0
    ? "No matching reports in this checked scope."
    : `Review this ${scope}'s incident history for details.`;
  return `${opening} Checked ${result.covered} eligible ${result.covered === 1 ? "login" : "logins"} in this ${scope}; ` +
    `${result.skipped} skipped and ${result.held} source check${result.held === 1 ? "" : "s"} held. ` +
    `${result.changed} encrypted incident updates saved. Catalog fetched ${result.fetchedAt}. ` +
    `Covered domains: ${domains === undefined ? "not recorded" : domains.join(", ") || "none"}. ${detail}`;
}

// Plan against authorized, unlocked login summaries and an already validated
// local snapshot. The caller persists each encrypted change before sending its
// generic alert; this function never contacts HIBP or reads a password.
export function planHibpAudit(snapshot, entries, history, vaultId, now = Date.now(),
  { queueExternal = false, newToken = () => crypto.randomUUID() } = {}) {
  if (!currentHibpSnapshot(snapshot, now)) throw new TypeError("HIBP catalog needs a fresh full refresh");
  if (!Array.isArray(entries) || !Array.isArray(history) ||
      typeof vaultId !== "string" || !vaultId) throw new TypeError("Invalid HIBP audit scope");
  const prior = new Map();
  for (const record of history) {
    checkIncidentRecord(record, vaultId);
    if (record.report.source !== snapshot.source) continue;
    if (prior.has(record.identity)) throw new TypeError("Duplicate incident history identity");
    prior.set(record.identity, record);
  }
  const changes = [];
  const held = [];
  const eligibleHosts = new Set(coveredHibpAuditDomains(entries));
  for (const notice of snapshot.notices) {
    const identity = JSON.stringify([vaultId, snapshot.source, notice.name]);
    const previous = prior.get(identity) ?? null;
    prior.delete(identity);
    if (notice.held) {
      if (previous) {
        const record = holdIncidentSource(previous, notice.held, snapshot.fetchedAt, notice.revision);
        if (record !== previous) changes.push({ record, alertKeys: [] });
      }
      if (previous || eligibleHosts.has(notice.host)) held.push({ identity, reason: notice.held });
      continue;
    }
    const report = hibpIncidentReport(notice);
    const { matches } = matchActiveIncidentLogins(entries, report);
    if (!matches.length && !previous) continue;
    const result = reconcileValidatedIncident(previous, vaultId, report, matches,
      { queueExternal, newToken, observedAt: snapshot.fetchedAt });
    if (result.record !== previous) changes.push(result);
    if (result.record.sourceHold) held.push({ identity, reason: result.record.sourceHold.reason });
  }
  for (const [identity, previous] of prior) {
    const record = holdIncidentSource(previous, "missing-from-full-catalog", snapshot.fetchedAt);
    if (record !== previous) changes.push({ record, alertKeys: [] });
    held.push({ identity, reason: "missing-from-full-catalog" });
  }
  if (changes.length > 128) throw new TypeError("Too many incident records for Personal");
  return { changes, held };
}
