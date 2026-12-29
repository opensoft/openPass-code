const maxItems = 1000;
const auditFields = new Set(["at", "catalogAt", "covered", "skipped", "held", "complete", "coveredDomains"]);

const timestamp = value => typeof value === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value) &&
  Number.isFinite(Date.parse(value)) && new Date(Date.parse(value)).toISOString() === value;
const count = value => Number.isSafeInteger(value) && value >= 0 && value <= maxItems;
const heldCount = value => Number.isSafeInteger(value) && value >= 0 && value <= 10_000_000;
const validDomain = value => typeof value === "string" && value.length <= 253 &&
  /^[a-z0-9.-]+$/.test(value) && (() => {
    try { return new URL(`https://${value}`).hostname === value; } catch { return false; }
  })();

function checkAudit(audit) {
  if (!audit || typeof audit !== "object" || Array.isArray(audit) ||
      Object.keys(audit).length !== auditFields.size ||
      Object.keys(audit).some(field => !auditFields.has(field)) ||
      !timestamp(audit.at) || !timestamp(audit.catalogAt) ||
      Date.parse(audit.catalogAt) > Date.parse(audit.at) ||
      !count(audit.covered) || !count(audit.skipped) || !heldCount(audit.held) ||
      audit.covered + audit.skipped > maxItems ||
      audit.complete !== (audit.skipped === 0 && audit.held === 0) ||
      !Array.isArray(audit.coveredDomains) || audit.coveredDomains.length > audit.covered ||
      audit.coveredDomains.some((domain, index) => !validDomain(domain) ||
        index > 0 && audit.coveredDomains[index - 1] >= domain)) {
    throw new TypeError("Invalid Employee breach audit");
  }
  return audit;
}

export function checkEmployeeCoverage(value) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).length !== 3 || value.format !== 1 ||
      !Object.hasOwn(value, "lastAudit") || !Object.hasOwn(value, "lastCompleteAudit") ||
      value.lastAudit !== null && !checkAudit(value.lastAudit) ||
      value.lastCompleteAudit !== null &&
        (!checkAudit(value.lastCompleteAudit) || !value.lastCompleteAudit.complete) ||
      value.lastAudit === null && value.lastCompleteAudit !== null ||
      value.lastAudit?.complete && value.lastCompleteAudit !== null ||
      value.lastCompleteAudit &&
        Date.parse(value.lastCompleteAudit.at) >= Date.parse(value.lastAudit.at)) {
    throw new TypeError("Invalid Employee breach coverage");
  }
  return value;
}

export const emptyEmployeeCoverage = () => ({ format: 1, lastAudit: null, lastCompleteAudit: null });

export function recordEmployeeCoverage(prior, outcome, at = Date.now()) {
  checkEmployeeCoverage(prior);
  if (!outcome || !timestamp(outcome.fetchedAt) || !count(outcome.covered) ||
      !count(outcome.skipped) || !heldCount(outcome.held) ||
      !Array.isArray(outcome.coveredDomains) || !Number.isSafeInteger(at) || at <= 0) {
    throw new TypeError("Invalid Employee audit outcome");
  }
  const time = Math.max(at, prior.lastAudit ? Date.parse(prior.lastAudit.at) + 1 : 0);
  const audit = checkAudit({ at: new Date(time).toISOString(), catalogAt: outcome.fetchedAt,
    covered: outcome.covered, skipped: outcome.skipped, held: outcome.held,
    complete: outcome.skipped === 0 && outcome.held === 0,
    coveredDomains: [...outcome.coveredDomains] });
  return checkEmployeeCoverage({ format: 1, lastAudit: audit,
    lastCompleteAudit: audit.complete ? null :
      prior.lastAudit?.complete ? prior.lastAudit : prior.lastCompleteAudit });
}


