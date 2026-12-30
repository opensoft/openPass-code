const schedules = new Set(["manual", "daily", "weekly"]);
const fields = new Set(["enabled", "auditSchedule", "externalAlerts", "alertTargets", "lastAudit", "lastCompleteAt", "lastCompleteAudit", "auditInProgress"]);
const targetFields = new Set(["id", "channel"]);
const targetChannels = new Set(["browser", "android"]);
const targetPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const auditFields = new Set(["at", "catalogAt", "covered", "skipped", "held", "complete", "coveredDomains"]);

function validCoveredDomains(domains, covered) {
  return Array.isArray(domains) && domains.length <= covered && domains.length <= 100 &&
    domains.every((domain, index) => {
      if (typeof domain !== "string" || domain.length > 253 ||
          !/^[a-z0-9.-]+$/.test(domain) ||
          (index > 0 && domains[index - 1] >= domain)) return false;
      try { return new URL(`https://${domain}`).hostname === domain; }
      catch { return false; }
    });
}

function timestamp(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) return false;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === value;
}

function count(value) {
  return Number.isSafeInteger(value) && value >= 0 && value <= 100_000;
}

function validAudit(audit) {
  return audit && typeof audit === "object" && !Array.isArray(audit) &&
    [auditFields.size, auditFields.size - 1].includes(Object.keys(audit).length) &&
    Object.keys(audit).every(field => auditFields.has(field)) &&
    timestamp(audit.at) && timestamp(audit.catalogAt) &&
    Date.parse(audit.catalogAt) <= Date.parse(audit.at) &&
    count(audit.covered) && count(audit.skipped) && count(audit.held) &&
    (audit.coveredDomains === undefined || validCoveredDomains(audit.coveredDomains, audit.covered)) &&
    typeof audit.complete === "boolean" &&
    audit.complete === (audit.skipped === 0 && audit.held === 0);
}

export function defaultBreachMonitoring() {
  return { enabled: false, auditSchedule: "manual", externalAlerts: false, alertTargets: [],
    lastAudit: null, lastCompleteAt: null };
}

function validTarget(target) {
  return target && typeof target === "object" && !Array.isArray(target) &&
    Object.keys(target).length === targetFields.size &&
    Object.keys(target).every(field => targetFields.has(field)) &&
    typeof target.id === "string" && targetPattern.test(target.id) &&
    targetChannels.has(target.channel);
}

// All settings, including scope counts and audit times, are encrypted before
// leaving the owner client. Only a version and ciphertext reach the service.
export function checkBreachMonitoring(policy) {
  if (!policy || typeof policy !== "object" || Array.isArray(policy) ||
      Object.keys(policy).length < 5 || Object.keys(policy).length > fields.size ||
      Object.keys(policy).some(field => !fields.has(field)) ||
      typeof policy.enabled !== "boolean" || !schedules.has(policy.auditSchedule) ||
      typeof policy.externalAlerts !== "boolean" ||
      (policy.auditInProgress !== undefined && typeof policy.auditInProgress !== "boolean") ||
      (policy.alertTargets === undefined ? policy.externalAlerts :
        !Array.isArray(policy.alertTargets) || policy.alertTargets.length > 8 ||
        policy.alertTargets.some(target => !validTarget(target)) ||
        new Set(policy.alertTargets.map(target => target.id)).size !== policy.alertTargets.length ||
        policy.externalAlerts !== (policy.alertTargets.length > 0)) ||
      (policy.lastCompleteAt !== null && !timestamp(policy.lastCompleteAt))) {
    throw new TypeError("Invalid breach monitoring settings");
  }
  const audit = policy.lastAudit;
  if (audit === null) {
    if (policy.lastCompleteAt !== null || policy.lastCompleteAudit != null) {
      throw new TypeError("Missing last complete audit");
    }
    return policy;
  }
  const retained = policy.lastCompleteAudit;
  if (!validAudit(audit) ||
      (policy.lastCompleteAt !== null && Date.parse(policy.lastCompleteAt) > Date.parse(audit.at)) ||
      (audit.complete && policy.lastCompleteAt !== audit.at) ||
      (retained != null && (!validAudit(retained) || !retained.complete || audit.complete ||
        retained.at !== policy.lastCompleteAt || Date.parse(retained.at) >= Date.parse(audit.at)))) {
    throw new TypeError("Invalid breach audit status");
  }
  return policy;
}

// The encrypted owner setting authorizes only these specific installations.
// Browser permission or an Android OS grant alone cannot enable another device.
export function setBreachAlertTarget(policy, target, allowed) {
  checkBreachMonitoring(policy);
  if (!validTarget(target) || typeof allowed !== "boolean" ||
      (allowed && !policy.enabled)) {
    throw new TypeError("Invalid breach alert target");
  }
  const prior = policy.alertTargets ?? [];
  const targets = prior.filter(entry => entry.id !== target.id);
  if (allowed) targets.push({ id: target.id, channel: target.channel });
  return checkBreachMonitoring({ ...policy, alertTargets: targets,
    externalAlerts: targets.length > 0 });
}

export function setBreachMonitoringChoice(policy, enabled, auditSchedule) {
  checkBreachMonitoring(policy);
  const next = { ...policy, enabled, auditSchedule };
  if (enabled === false) {
    next.alertTargets = [];
    next.externalAlerts = false;
  }
  return checkBreachMonitoring(next);
}

export function breachAlertAllowed(policy, target) {
  checkBreachMonitoring(policy);
  if (!validTarget(target)) return false;
  return policy.enabled && policy.externalAlerts &&
    (policy.alertTargets ?? []).some(entry =>
      entry.id === target.id && entry.channel === target.channel);
}

export function recordBreachAudit(policy, outcome, at = Date.now()) {
  checkBreachMonitoring(policy);
  if (!outcome || !count(outcome.covered) || !count(outcome.skipped) || !count(outcome.held) ||
      (outcome.coveredDomains !== undefined &&
        !validCoveredDomains(outcome.coveredDomains, outcome.covered)) ||
      !timestamp(outcome.fetchedAt) || !Number.isSafeInteger(at) || at <= 0 ||
      Date.parse(outcome.fetchedAt) > at) throw new TypeError("Invalid breach audit outcome");
  const complete = outcome.skipped === 0 && outcome.held === 0;
  const audit = { at: new Date(at).toISOString(), catalogAt: outcome.fetchedAt,
    covered: outcome.covered, skipped: outcome.skipped, held: outcome.held, complete,
    ...(outcome.coveredDomains === undefined ? {} : { coveredDomains: [...outcome.coveredDomains] }) };
  const previousComplete = policy.lastAudit?.complete ? policy.lastAudit : policy.lastCompleteAudit;
  return checkBreachMonitoring({ ...policy, lastAudit: audit,
    lastCompleteAt: complete ? audit.at : policy.lastCompleteAt,
    ...(complete ? { lastCompleteAudit: null } :
      previousComplete ? { lastCompleteAudit: previousComplete } : {}) });
}

export function describeBreachCoverage(policy) {
  checkBreachMonitoring(policy);
  const audit = policy.lastAudit;
  if (!audit) return "No full Personal audit recorded. Automatic monitoring is " +
    (policy.enabled ? "on." : "off.");
  const latest = "Latest Personal audit " + (audit.complete ? "complete" : "incomplete") +
    " at " + audit.at + ". " + audit.covered + " eligible logins checked, " + audit.skipped +
    " skipped, " + audit.held + " source notices held. Catalog fetched " + audit.catalogAt +
    ". Last complete audit: " + (policy.lastCompleteAt ?? "none") + ". Automatic monitoring is " +
    (policy.enabled ? "on." : "off.") + " Covered domains in the latest audit: " +
    (audit.coveredDomains === undefined ? "not recorded by this audit version" :
      audit.coveredDomains.join(", ") || "none") + ".";
  if (audit.complete || !policy.lastCompleteAt) return latest;
  const previous = policy.lastCompleteAudit;
  return latest + " Last complete covered domains: " +
    (previous?.coveredDomains === undefined ? "not recorded by this audit version" :
      previous.coveredDomains.join(", ") || "none") + ".";
}

// A failed source refresh or vault recheck is not an audit result. Keep the
// encrypted last-complete timestamp visible without presenting an all-clear.
export function describeBreachAuditFailure(policy, reason) {
  checkBreachMonitoring(policy);
  if (!["source", "access"].includes(reason)) throw new TypeError("Invalid audit failure reason");
  const why = reason === "source"
    ? "The public catalog could not be refreshed or validated. Check the connection and retry while unlocked."
    : "Vault access or a saved login changed. Refresh access and retry while unlocked.";
  return `Audit incomplete. No new result was saved. Last complete Personal audit: ` +
    `${policy.lastCompleteAt ?? "none"}. ${why}`;
}

// A due result never authorizes a network request by itself. The caller must
// recheck current owner access and unlock, then opt-in, before scheduling work.
export function fullBreachAuditDue(policy, now = Date.now()) {
  checkBreachMonitoring(policy);
  if (!Number.isSafeInteger(now) || now <= 0 || !policy.enabled ||
      policy.auditSchedule === "manual") return false;
  const interval = policy.auditSchedule === "daily" ? 86_400_000 : 7 * 86_400_000;
  const last = policy.lastAudit && Date.parse(policy.lastAudit.at);
  // A partial audit needs a bounded catch-up rather than waiting for the next
  // weekly slot. A clock rollback cannot defer an audit until the old clock
  // catches up. The caller still checks current access, unlock and catalog.
  const retry = policy.lastAudit?.complete ? interval : 3_600_000;
  const age = now - last;
  return !last || age < 0 || age >= retry;
}

// Refresh the public catalog once a day after explicit opt-in. Its cadence is
// separate from the owner's choice of full-audit frequency.
export function breachCatalogRefreshDue(policy, fetchedAt, now = Date.now()) {
  checkBreachMonitoring(policy);
  if (!Number.isSafeInteger(now) || now <= 0 || !policy.enabled) return false;
  if (fetchedAt === null) return true;
  if (!timestamp(fetchedAt)) throw new TypeError("Invalid catalog refresh time");
  const age = now - Date.parse(fetchedAt);
  // A browser clock that moved back cannot make a future-dated snapshot
  // current. Replace it with a fresh validated catalog when authorized.
  return age < 0 || age >= 86_400_000;
}
