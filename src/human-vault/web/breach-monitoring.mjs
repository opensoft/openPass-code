const schedules = new Set(["manual", "daily", "weekly"]);
const fields = new Set(["enabled", "auditSchedule", "externalAlerts", "lastAudit", "lastCompleteAt"]);
const auditFields = new Set(["at", "catalogAt", "covered", "skipped", "held", "complete"]);

function timestamp(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) return false;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === value;
}

function count(value) {
  return Number.isSafeInteger(value) && value >= 0 && value <= 100_000;
}

export function defaultBreachMonitoring() {
  return { enabled: false, auditSchedule: "manual", externalAlerts: false,
    lastAudit: null, lastCompleteAt: null };
}

// All settings, including scope counts and audit times, are encrypted before
// leaving the owner client. Only a version and ciphertext reach the service.
export function checkBreachMonitoring(policy) {
  if (!policy || typeof policy !== "object" || Array.isArray(policy) ||
      Object.keys(policy).length !== fields.size ||
      Object.keys(policy).some(field => !fields.has(field)) ||
      typeof policy.enabled !== "boolean" || !schedules.has(policy.auditSchedule) ||
      typeof policy.externalAlerts !== "boolean" ||
      (policy.lastCompleteAt !== null && !timestamp(policy.lastCompleteAt))) {
    throw new TypeError("Invalid breach monitoring settings");
  }
  const audit = policy.lastAudit;
  if (audit === null) {
    if (policy.lastCompleteAt !== null) throw new TypeError("Missing last complete audit");
    return policy;
  }
  if (!audit || typeof audit !== "object" || Array.isArray(audit) ||
      Object.keys(audit).length !== auditFields.size ||
      Object.keys(audit).some(field => !auditFields.has(field)) ||
      !timestamp(audit.at) || !timestamp(audit.catalogAt) ||
      Date.parse(audit.catalogAt) > Date.parse(audit.at) ||
      !count(audit.covered) || !count(audit.skipped) || !count(audit.held) ||
      typeof audit.complete !== "boolean" ||
      audit.complete !== (audit.skipped === 0 && audit.held === 0) ||
      (policy.lastCompleteAt !== null && Date.parse(policy.lastCompleteAt) > Date.parse(audit.at)) ||
      (audit.complete && policy.lastCompleteAt !== audit.at)) {
    throw new TypeError("Invalid breach audit status");
  }
  return policy;
}

export function recordBreachAudit(policy, outcome, at = Date.now()) {
  checkBreachMonitoring(policy);
  if (!outcome || !count(outcome.covered) || !count(outcome.skipped) || !count(outcome.held) ||
      !timestamp(outcome.fetchedAt) || !Number.isSafeInteger(at) || at <= 0 ||
      Date.parse(outcome.fetchedAt) > at) throw new TypeError("Invalid breach audit outcome");
  const complete = outcome.skipped === 0 && outcome.held === 0;
  const audit = { at: new Date(at).toISOString(), catalogAt: outcome.fetchedAt,
    covered: outcome.covered, skipped: outcome.skipped, held: outcome.held, complete };
  return checkBreachMonitoring({ ...policy, lastAudit: audit,
    lastCompleteAt: complete ? audit.at : policy.lastCompleteAt });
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
  // weekly slot. The caller still checks current access, unlock and catalog.
  const retry = policy.lastAudit?.complete ? interval : 3_600_000;
  return !last || now - last >= retry;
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
