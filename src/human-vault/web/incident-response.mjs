import { isCalendarDate } from "./item-types.mjs";

const reportStates = new Set(["active", "retracted"]);
const reportedTypes = new Set(["credentials", "sessions", "factors", "recovery-codes",
  "payment", "identity", "api", "agent"]);
const actionStates = new Set(["outstanding", "pending", "owner-reported", "verified", "inapplicable"]);
const externalActions = new Set(["review-sessions", "replace-factors", "replace-recovery-codes",
  "review-activity", "contact-payment-provider", "review-identity", "rotate-api-access",
  "review-agent-grants"]);
const genericNotice = "openPass has a security notice to review.";
const hostPattern = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const alphabetical = (a, b) => a.localeCompare(b);
const perAccountActions = [["credentials", "change-password"], ["sessions", "review-sessions"],
  ["factors", "replace-factors"], ["recovery-codes", "replace-recovery-codes"]];
const providerActions = [["payment", "contact-payment-provider"], ["identity", "review-identity"],
  ["api", "rotate-api-access"], ["agent", "review-agent-grants"]];
const matchFields = new Set(["itemId", "itemVersion", "origin", "relationship"]);
const recordFields = new Set(["identity", "vaultId", "revision", "signature", "scope", "report",
  "matches", "actions", "history", "inbox", "alertedKeys", "plannedAlertKeys",
  "externalDelivery", "sourceHold", "sourceEvents", "sourceTimelineIncomplete"]);
const reportFields = new Set(["source", "notice", "revision", "reportedOn", "host", "state",
  "types", "coveredHosts"]);
const actionFields = new Set(["id", "kind", "itemId", "itemVersion", "origin", "binding",
  "applicable", "state", "evidence", "reason", "guided"]);
const guidedFields = new Set(["id", "account", "stage", "reportRevision", "startedAt"]);
const guidedStages = new Set(["site-handoff", "outcome-uncertain", "site-accepted"]);
const inboxFields = new Set(["read", "dismissed", "reminderOn", "updated"]);
const sourceHoldFields = new Set(["reason", "observedAt", "revision"]);
const sourceHoldReasons = new Set(["unmatched-domain", "unverified", "fabricated", "sensitive",
  "retired", "spam-list", "malware", "stealer-log", "missing-from-full-catalog"]);
const sourceEventFields = new Set(["kind", "revision", "observedAt", "host", "state",
  "types", "reason"]);
const sourceEventKinds = new Set(["reported", "corrected", "retracted", "held", "restored"]);
const maxSourceEvents = 16;
const deliveryFields = new Set(["key", "token", "state", "target", "deliveredAt", "receipt"]);
const deliveryStates = new Set(["pending", "claimed", "delivered", "superseded"]);
const opaqueToken = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const opaqueReceipt = /^[A-Za-z0-9_-]{8,128}$/;
const actionKinds = new Set(["review-activity", ...perAccountActions.map(([, kind]) => kind),
  ...providerActions.map(([, kind]) => kind)]);

function onlyFields(value, fields) {
  return value && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).every(field => fields.has(field));
}

function label(value) {
  return typeof value === "string" && value.length > 0 && value.length <= 128 &&
    !/[\u0000-\u001f\u007f]/u.test(value);
}

function timestamp(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) {
    return false;
  }
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === value;
}

function sourceEvent(report, kind, observedAt, reason = null, revision = report.revision) {
  return { kind, revision, observedAt, host: report.host, state: report.state,
    types: [...report.types], reason };
}

function appendSourceEvent(previous, event) {
  const existing = previous?.sourceEvents ?? [];
  const next = [...existing, event];
  return { sourceEvents: next.slice(-maxSourceEvents),
    sourceTimelineIncomplete: Boolean(previous && !previous.sourceEvents) ||
      Boolean(previous?.sourceTimelineIncomplete) || next.length > maxSourceEvents };
}

function validSourceEvent(event) {
  return onlyFields(event, sourceEventFields) &&
    Object.keys(event).length === sourceEventFields.size &&
    sourceEventKinds.has(event.kind) &&
    (event.revision === null || (Number.isSafeInteger(event.revision) && event.revision > 0)) &&
    timestamp(event.observedAt) && typeof event.host === "string" && event.host.length <= 253 &&
    hostPattern.test(event.host) && reportStates.has(event.state) &&
    Array.isArray(event.types) && event.types.every(type => reportedTypes.has(type)) &&
    new Set(event.types).size === event.types.length &&
    (event.reason === null || sourceHoldReasons.has(event.reason)) &&
    (event.kind === "held" ? event.reason !== null : event.reason === null);
}

function validReport(report) {
  if (!report || !label(report.source) || !label(report.notice) || !label(report.host) ||
      report.host.length > 253 || !hostPattern.test(report.host) ||
      !Number.isSafeInteger(report.revision) || report.revision < 1 ||
      !isCalendarDate(report.reportedOn) || !reportStates.has(report.state) ||
      !Array.isArray(report.types) || report.types.some(type => !reportedTypes.has(type)) ||
      new Set(report.types).size !== report.types.length ||
      (report.coveredHosts !== undefined && (!Array.isArray(report.coveredHosts) ||
        report.coveredHosts.some(host => typeof host !== "string" || host.length > 253 ||
          !hostPattern.test(host)) ||
        new Set(report.coveredHosts).size !== report.coveredHosts.length)) ||
      (report.state === "active" && report.types.length === 0)) {
    throw new TypeError("Invalid validated incident report");
  }
}

function exactHttpsOrigin(value) {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.origin === value && !url.username && !url.password;
  } catch { return false; }
}

// Use only active login summaries from the currently authorized, unlocked
// vault. A suffix or another subdomain is not evidence that a site was affected.
export function matchActiveIncidentLogins(entries, report) {
  validReport(report);
  if (!Array.isArray(entries)) throw new TypeError("Invalid saved-login scope");
  if (report.state === "retracted") return { matches: [], skipped: [] };
  const covered = new Set([report.host, ...(report.coveredHosts ?? [])]);
  const matches = [];
  const skipped = [];
  for (const entry of entries) {
    if (entry?.archived || entry?.summary?.type !== "login") continue;
    let site;
    try {
      site = new URL(entry.summary.website);
    } catch { /* A free-form saved website is not a verifiable site match. */ }
    if (!site || site.protocol !== "https:" || site.username || site.password ||
        !label(entry.id) || !Number.isSafeInteger(entry.version) || entry.version < 1) {
      skipped.push({ itemId: entry.id, reason: "No eligible HTTPS site" });
    } else if (covered.has(site.hostname)) {
      matches.push({ itemId: entry.id, itemVersion: entry.version, origin: site.origin,
        relationship: "affected" });
    }
  }
  validMatches(report, matches);
  return { matches, skipped };
}

function validMatches(report, matches) {
  if (!Array.isArray(matches)) throw new TypeError("Invalid incident matches");
  const seen = new Set();
  if (report.state === "retracted" && matches.length) throw new TypeError("Retracted notice has no matches");
  if (matches.some(match => match?.relationship === "reused") &&
      !matches.some(match => match?.relationship === "affected")) {
    throw new TypeError("A reused login needs an affected account context");
  }
  const covered = new Set([report.host, ...(report.coveredHosts ?? [])]);
  for (const match of matches) {
    if (!match || !label(match.itemId) || !exactHttpsOrigin(match.origin) ||
        !Number.isSafeInteger(match.itemVersion) ||
        match.itemVersion < 1 || !["affected", "reused"].includes(match.relationship) ||
        Object.keys(match).some(field => !matchFields.has(field)) ||
        (match.relationship === "affected" && !covered.has(new URL(match.origin).hostname)) ||
        seen.has(match.itemId)) throw new TypeError("Ambiguous incident match");
    seen.add(match.itemId);
  }
}

function action(kind, match, host) {
  const itemId = match?.itemId ?? null;
  const itemVersion = match?.itemVersion ?? null;
  const origin = match?.origin ?? null;
  return { id: JSON.stringify([kind, itemId]), kind, itemId, itemVersion, origin,
    binding: JSON.stringify([kind, itemId, itemVersion, origin ?? host]), applicable: true,
    state: "outstanding", evidence: null, reason: null };
}

function recommendedActions(report, matches) {
  if (report.state === "retracted" ||
      !matches.some(match => match.relationship === "affected")) return [];
  const types = new Set(report.types);
  const result = [];
  for (const match of matches) {
    for (const [type, kind] of perAccountActions) {
      if (types.has(type) && (match.relationship === "affected" || type === "credentials")) {
        result.push(action(kind, match, report.host));
      }
    }
    if (match.relationship === "affected") result.push(action("review-activity", match, report.host));
  }
  for (const [type, kind] of providerActions) {
    if (types.has(type)) result.push(action(kind, null, report.host));
  }
  return result;
}

function reportSignature(report) {
  return JSON.stringify([report.source, report.notice, report.host, report.reportedOn,
    report.state, [...report.types].sort(alphabetical), [...(report.coveredHosts ?? [])].sort(alphabetical)]);
}

function scopeSignature(matches) {
  return JSON.stringify(matches.map(match =>
    [match.itemId, match.itemVersion, match.relationship, match.origin])
    .sort((a, b) => a[0].localeCompare(b[0])));
}

function affectedSites(matches) {
  return new Set(matches.filter(match => match.relationship === "affected")
    .map(match => new URL(match.origin).hostname));
}

function alertKeyParts(key, identity, maximumRevision) {
  if (typeof key !== "string" || key.length > 512) return null;
  let parts;
  try { parts = JSON.parse(key); } catch { return null; }
  if (!Array.isArray(parts) || parts.length !== 3 || parts[0] !== identity ||
      !Number.isSafeInteger(parts[1]) || parts[1] < 1 || parts[1] > maximumRevision ||
      typeof parts[2] !== "string" || !hostPattern.test(parts[2]) ||
      key !== JSON.stringify(parts)) return null;
  return parts;
}

function plannedAlertKeys(record) {
  return record?.plannedAlertKeys ?? record?.alertedKeys;
}

function supersedePending(deliveries, eligible) {
  return (deliveries ?? []).map(entry => ["pending", "claimed"].includes(entry.state) && !eligible.has(entry.key) ?
    { ...entry, state: "superseded" } : { ...entry });
}

function queueCurrentExternalAlerts(record, newToken) {
  if (record.sourceHold || record.report.state !== "active") return record;
  const existing = new Set((record.externalDelivery ?? []).map(entry => entry.key));
  const currentSites = affectedSites(record.matches);
  const additions = plannedAlertKeys(record).filter(key => {
    const parts = alertKeyParts(key, record.identity, record.revision);
    return parts?.[1] === record.revision && currentSites.has(parts[2]) && !existing.has(key);
  }).map(key => ({ key, token: newToken(), state: "pending",
    deliveredAt: null, receipt: null }));
  if (additions.length === 0) return record;
  return checkIncidentRecord({ ...record,
    externalDelivery: [...(record.externalDelivery ?? []), ...additions] }, record.vaultId);
}

// An owner may choose device notices after an earlier manual audit. This
// detects only current, eligible keys that still need a durable pending entry;
// old revisions and source-held cases never force a catch-up audit.
export function hasUnqueuedExternalAlerts(record) {
  checkIncidentRecord(record, record?.vaultId);
  if (record.sourceHold || record.report.state !== "active") return false;
  const existing = new Set((record.externalDelivery ?? []).map(entry => entry.key));
  const sites = affectedSites(record.matches);
  return plannedAlertKeys(record).some(key => {
    const parts = alertKeyParts(key, record.identity, record.revision);
    return parts?.[1] === record.revision && sites.has(parts[2]) && !existing.has(key);
  });
}

function validActionForStorage(step, applicable) {
  return onlyFields(step, actionFields) && step.applicable === applicable &&
    actionKinds.has(step.kind) && actionStates.has(step.state) &&
    (step.itemId === null || label(step.itemId)) &&
    (step.itemVersion === null || Number.isSafeInteger(step.itemVersion) && step.itemVersion > 0) &&
    (step.origin === null || exactHttpsOrigin(step.origin)) &&
    step.id === JSON.stringify([step.kind, step.itemId]) &&
    typeof step.binding === "string" && step.binding.length <= 512 &&
    [null, "owner-confirmed", "site-and-vault-confirmed", "site-unchanged-confirmed",
      "owner-confirmed-site-and-vault"].includes(step.evidence) &&
    (step.reason === null || typeof step.reason === "string" && step.reason.length <= 300) &&
    (step.guided === undefined || (step.kind === "change-password" &&
      step.state === "pending" && step.evidence === null && step.reason === null &&
      onlyFields(step.guided, guidedFields) &&
      Object.keys(step.guided).length === guidedFields.size &&
      opaqueToken.test(step.guided.id) && guidedStages.has(step.guided.stage) &&
      typeof step.guided.account === "string" &&
      step.guided.account.trim().length > 0 && step.guided.account.length <= 512 &&
      !/[\u0000-\u001f\u007f]/u.test(step.guided.account) &&
      Number.isSafeInteger(step.guided.reportRevision) &&
      step.guided.reportRevision > 0 && timestamp(step.guided.startedAt)));
}

// Check the bounded, password-free state shape before it enters encrypted history.
// Source trust and site outcomes still belong to their separate callers.
export function checkIncidentRecord(record, vaultId) {
  const planned = plannedAlertKeys(record);
  if (!onlyFields(record, recordFields) || record.vaultId !== vaultId ||
      !onlyFields(record.report, reportFields) || !Array.isArray(record.matches) ||
      !Array.isArray(record.actions) || !Array.isArray(record.history) ||
      !Array.isArray(planned) ||
      (record.plannedAlertKeys !== undefined && record.alertedKeys !== undefined) ||
      !onlyFields(record.inbox, inboxFields)) {
    throw new TypeError("Invalid incident history record");
  }
  validReport(record.report);
  validMatches(record.report, record.matches);
  if (record.identity !== JSON.stringify([vaultId, record.report.source, record.report.notice]) ||
      record.revision !== record.report.revision ||
      record.signature !== reportSignature(record.report) || record.scope !== scopeSignature(record.matches) ||
      record.actions.some(step => !validActionForStorage(step, true)) ||
      record.history.some(step => !validActionForStorage(step, false)) ||
      typeof record.inbox.read !== "boolean" || typeof record.inbox.dismissed !== "boolean" ||
      typeof record.inbox.updated !== "boolean" ||
      (record.inbox.reminderOn !== null && !isCalendarDate(record.inbox.reminderOn)) ||
      planned.length > 128 || new Set(planned).size !== planned.length ||
      planned.some(key => !alertKeyParts(key, record.identity, record.revision))) {
    throw new TypeError("Invalid incident history record");
  }
  if (record.sourceHold !== undefined && record.sourceHold !== null &&
      (!onlyFields(record.sourceHold, sourceHoldFields) ||
        Object.keys(record.sourceHold).length !== sourceHoldFields.size ||
        !sourceHoldReasons.has(record.sourceHold.reason) ||
        !timestamp(record.sourceHold.observedAt) ||
        (record.sourceHold.revision !== null &&
          (!Number.isSafeInteger(record.sourceHold.revision) || record.sourceHold.revision < 1)))) {
    throw new TypeError("Invalid incident source hold");
  }
  if (record.sourceEvents !== undefined &&
      (!Array.isArray(record.sourceEvents) || record.sourceEvents.length < 1 ||
        record.sourceEvents.length > maxSourceEvents ||
        record.sourceEvents.some(event => !validSourceEvent(event)) ||
        typeof record.sourceTimelineIncomplete !== "boolean")) {
    throw new TypeError("Invalid incident source timeline");
  }
  if (record.sourceEvents === undefined && record.sourceTimelineIncomplete !== undefined) {
    throw new TypeError("Invalid incident source timeline");
  }
  if (record.externalDelivery !== undefined) {
    const deliveries = record.externalDelivery;
    const currentSites = affectedSites(record.matches);
    if (!Array.isArray(deliveries) || deliveries.length > 128 ||
        new Set(deliveries.map(entry => entry?.key)).size !== deliveries.length ||
        deliveries.some(entry => {
          const parts = alertKeyParts(entry?.key, record.identity, record.revision);
          return !onlyFields(entry, deliveryFields) ||
            ![deliveryFields.size, deliveryFields.size - 1].includes(Object.keys(entry).length) || !parts ||
            !planned.includes(entry.key) || typeof entry.token !== "string" ||
            !opaqueToken.test(entry.token) ||
            !deliveryStates.has(entry.state) ||
            (entry.target !== undefined && (typeof entry.target !== "string" ||
              !opaqueToken.test(entry.target))) ||
            (entry.state === "pending" && entry.target !== undefined) ||
            (entry.state === "claimed" && !entry.target) ||
            (entry.state === "delivered" ?
              !timestamp(entry.deliveredAt) || typeof entry.receipt !== "string" ||
              !opaqueReceipt.test(entry.receipt) :
              entry.deliveredAt !== null || entry.receipt !== null) ||
            (["pending", "claimed"].includes(entry.state) &&
              (record.sourceHold || record.report.state !== "active" ||
              parts[1] !== record.revision || !currentSites.has(parts[2])));
        })) throw new TypeError("Invalid incident alert delivery");
  }
  return record;
}

// A previously matched notice can lose source eligibility without proving that
// the original breach was false. Preserve the encrypted case and owner actions,
// but mark its source for review and stop treating it as a current finding.
export function holdIncidentSource(previous, reason, observedAt, revision = null) {
  checkIncidentRecord(previous, previous?.vaultId);
  if (!sourceHoldReasons.has(reason) || !timestamp(observedAt) ||
      (revision !== null && (!Number.isSafeInteger(revision) || revision < 1))) {
    throw new TypeError("Invalid incident source hold");
  }
  const prior = previous.sourceHold;
  if (Number.isSafeInteger(prior?.revision) && revision !== null &&
      revision < prior.revision) return previous;
  if (prior?.reason === reason && prior?.revision === revision) return previous;
  return { ...previous, sourceHold: { reason, observedAt, revision },
    ...appendSourceEvent(previous, sourceEvent(previous.report, "held", observedAt, reason, revision)),
    externalDelivery: supersedePending(previous.externalDelivery, new Set()),
    inbox: { ...previous.inbox, updated: true } };
}

// The caller must validate the source and match only authorized, active items
// before calling this reducer. It neither contacts a source nor starts a change.
export function reconcileValidatedIncident(previous, vaultId, report, matches,
  { queueExternal = false, newToken = () => crypto.randomUUID(),
    observedAt = new Date().toISOString() } = {}) {
  if (!label(vaultId)) throw new TypeError("Invalid incident vault");
  if (typeof queueExternal !== "boolean" || typeof newToken !== "function") {
    throw new TypeError("Invalid incident alert policy");
  }
  validReport(report);
  if (!timestamp(observedAt)) throw new TypeError("Invalid incident observation time");
  validMatches(report, matches);
  const identity = JSON.stringify([vaultId, report.source, report.notice]);
  if (previous && (previous.identity !== identity || previous.vaultId !== vaultId)) {
    throw new TypeError("Incident belongs to another scope");
  }
  if (previous) checkIncidentRecord(previous, vaultId);
  if (Number.isSafeInteger(previous?.sourceHold?.revision) &&
      report.revision <= previous.sourceHold.revision) {
    return { record: previous, alertKeys: [] };
  }
  const signature = reportSignature(report);
  const scope = scopeSignature(matches);
  if (previous && report.revision < previous.revision) return { record: previous, alertKeys: [] };
  if (previous && report.revision === previous.revision) {
    if (signature !== previous.signature) throw new TypeError("Incident revision changed in place");
    if (scope === previous.scope && !previous.sourceHold) return {
      record: queueExternal ? queueCurrentExternalAlerts(previous, newToken) : previous,
      alertKeys: [],
    };
  }
  const material = previous?.signature !== signature;
  const prior = new Map(previous?.actions.map(step => [step.id, step]) ?? []);
  const history = [...(previous?.history ?? [])];
  const current = recommendedActions(report, matches).map(step => {
    const saved = prior.get(step.id);
    prior.delete(step.id);
    if (saved?.binding === step.binding) return { ...saved, applicable: true };
    if (saved) history.push({ ...saved, applicable: false });
    return step;
  });
  history.push(...[...prior.values()].map(step => ({ ...step, applicable: false })));
  const record = {
    identity, vaultId, revision: report.revision, signature, scope,
    report: { source: report.source, notice: report.notice, revision: report.revision, host: report.host,
      reportedOn: report.reportedOn, state: report.state, types: [...report.types],
      coveredHosts: [...(report.coveredHosts ?? [])] },
    matches: matches.map(match => ({ ...match })), actions: current, history,
    sourceHold: null,
    ...(material || previous?.sourceHold || !previous ? appendSourceEvent(previous,
      sourceEvent(report, previous?.sourceHold ? "restored" : !previous ? "reported" :
        report.state === "retracted" ? "retracted" : "corrected", observedAt)) :
      { sourceEvents: previous.sourceEvents, sourceTimelineIncomplete: previous.sourceTimelineIncomplete }),
    inbox: previous ? { ...previous.inbox,
      updated: material || Boolean(previous.sourceHold) || previous.inbox.updated } :
      { read: false, dismissed: false, reminderOn: null, updated: false },
  };
  const currentSites = affectedSites(matches);
  const previousSites = affectedSites(previous?.matches ?? []);
  const candidates = material ? new Set([...currentSites, ...previousSites]) :
    new Set([...currentSites].filter(site => !previousSites.has(site)));
  const planned = new Set(plannedAlertKeys(previous) ?? []);
  const alertKeys = [...candidates].sort(alphabetical).map(site => JSON.stringify([identity, report.revision, site]))
    .filter(key => !planned.has(key));
  for (const candidate of alertKeys) planned.add(candidate);
  record.plannedAlertKeys = [...planned];
  const currentKeys = new Set([...currentSites].map(site =>
    JSON.stringify([identity, report.revision, site])));
  record.externalDelivery = supersedePending(previous?.externalDelivery, currentKeys);
  const queued = queueExternal ? queueCurrentExternalAlerts(record, newToken) : record;
  checkIncidentRecord(queued, vaultId);
  return { record: queued, alertKeys };
}

// A sender must durably claim one opaque target before calling an OS adapter.
// A second device cannot take over an uncertain send: the first device retries
// with the same token and replacement tag. This claim is encrypted and saved
// with a version check before a notification is attempted.
export function claimExternalAlertDelivery(record, key, token, target) {
  checkIncidentRecord(record, record?.vaultId);
  if (typeof target !== "string" || !opaqueToken.test(target)) {
    throw new TypeError("Invalid external alert target");
  }
  const entry = record.externalDelivery?.find(candidate => candidate.key === key);
  if (!entry || entry.token !== token || entry.state === "superseded" ||
      entry.state === "delivered") throw new TypeError("External alert is not claimable");
  if (entry.state === "claimed") {
    if (entry.target !== target) throw new TypeError("External alert belongs to another target");
    return record;
  }
  const next = { ...record, externalDelivery: record.externalDelivery.map(candidate =>
    candidate.key === key ? { ...candidate, state: "claimed", target } : { ...candidate }) };
  return checkIncidentRecord(next, record.vaultId);
}

// A planned key, pending intent or target claim is never proof of delivery.
// The sender must recheck owner consent, current access and unlock before use.
export function recordExternalAlertDelivery(record, key, token, target, receipt, at) {
  checkIncidentRecord(record, record?.vaultId);
  if (typeof target !== "string" || !opaqueToken.test(target) ||
      typeof receipt !== "string" || !opaqueReceipt.test(receipt) || !timestamp(at)) {
    throw new TypeError("Invalid external alert receipt");
  }
  const entry = record.externalDelivery?.find(candidate => candidate.key === key);
  if (!entry || entry.token !== token || entry.target !== target ||
      !["claimed", "delivered"].includes(entry.state)) {
    throw new TypeError("External alert is not claimed by this target");
  }
  if (entry.state === "delivered") {
    if (entry.receipt !== receipt) throw new TypeError("Conflicting external alert receipt");
    return record;
  }
  const next = { ...record, externalDelivery: record.externalDelivery.map(candidate =>
    candidate.key === key ? { ...candidate, state: "delivered", deliveredAt: at, receipt } :
      { ...candidate }) };
  return checkIncidentRecord(next, record.vaultId);
}

export function pendingExternalAlerts(record, vaultId) {
  checkIncidentRecord(record, vaultId);
  return (record.externalDelivery ?? []).filter(entry => entry.state === "pending")
    .map(entry => ({ key: entry.key, token: entry.token }));
}

export function retryableExternalAlerts(record, vaultId, target) {
  checkIncidentRecord(record, vaultId);
  if (typeof target !== "string" || !opaqueToken.test(target)) {
    throw new TypeError("Invalid external alert target");
  }
  return (record.externalDelivery ?? [])
    .filter(entry => entry.state === "claimed" && entry.target === target)
    .map(entry => ({ key: entry.key, token: entry.token }));
}

export function changeIncidentInbox(record, decision) {
  if (!record?.inbox || !decision || typeof decision.kind !== "string") {
    throw new TypeError("Invalid incident decision");
  }
  const inbox = { ...record.inbox };
  switch (decision.kind) {
    case "read": inbox.read = true; inbox.updated = false; break;
    case "dismiss": inbox.read = true; inbox.dismissed = true; break;
    case "reopen": inbox.dismissed = false; break;
    case "remind":
      if (!isCalendarDate(decision.on)) throw new TypeError("Invalid reminder date");
      inbox.reminderOn = decision.on;
      break;
    case "clear-reminder": inbox.reminderOn = null; break;
    default: throw new TypeError("Unknown incident decision");
  }
  return { ...record, inbox };
}

export function bindIncidentPasswordChange(record, vaultId, id, entry) {
  checkIncidentRecord(record, vaultId);
  const step = record.actions.find(candidate => candidate.id === id &&
    candidate.applicable && candidate.kind === "change-password");
  if (!step || record.sourceHold || record.report.state !== "active" ||
      entry?.id !== step.itemId || entry?.version !== step.itemVersion ||
      entry?.archived || entry?.summary?.type !== "login") {
    throw new TypeError("Incident password step or saved login changed");
  }
  let site;
  try { site = new URL(entry.summary.website); }
  catch { throw new TypeError("Saved login has no bound HTTPS site"); }
  const account = entry.summary.username;
  if (site.protocol !== "https:" || site.origin !== step.origin ||
      site.username || site.password || typeof account !== "string" ||
      !account.trim() || account.length > 512 || /[\u0000-\u001f\u007f]/u.test(account)) {
    throw new TypeError("Saved login site or account is not bound");
  }
  return Object.freeze({ incident: record.identity, reportRevision: record.report.revision, stepId: id, vaultId,
    itemId: step.itemId, itemVersion: step.itemVersion,
    origin: step.origin, account });
}

// A guided change never submits to the website. Save the bound target before
// opening its clean HTTPS origin, so an interrupted owner visit remains pending.
export function beginGuidedIncidentPasswordChange(record, vaultId, id, entry, operationId, at) {
  const binding = bindIncidentPasswordChange(record, vaultId, id, entry);
  const step = record.actions.find(candidate => candidate.id === id);
  if (step.state !== "outstanding" || step.guided || !opaqueToken.test(operationId) ||
      !timestamp(at)) throw new TypeError("Guided password change cannot start");
  const guided = { id: operationId, account: binding.account, stage: "site-handoff",
    reportRevision: binding.reportRevision, startedAt: at };
  const actions = record.actions.map(candidate => candidate.id === id
    ? { ...candidate, state: "pending", evidence: null, guided } : candidate);
  return checkIncidentRecord({ ...record, actions }, vaultId);
}

function currentGuidedStep(record, vaultId, id) {
  checkIncidentRecord(record, vaultId);
  const step = record.actions.find(candidate => candidate.id === id &&
    candidate.applicable && candidate.kind === "change-password");
  if (!step?.guided || step.state !== "pending" || record.sourceHold ||
      record.report.state !== "active") {
    throw new TypeError("Guided password change is no longer current");
  }
  return step;
}

// The owner makes the website decision. An uncertain submission remains
// pending and is never replayed by openPass. "Accepted" is an owner report,
// not independent proof that the relying site changed its password.
export function advanceGuidedIncidentPasswordChange(record, vaultId, id, decision, entry) {
  const step = currentGuidedStep(record, vaultId, id);
  const binding = bindIncidentPasswordChange(record, vaultId, id, entry);
  if (binding.account !== step.guided.account) {
    throw new TypeError("Guided password target or report changed");
  }
  let replacement;
  if (decision === "unchanged") {
    const { guided, ...rest } = step;
    replacement = { ...rest, state: "outstanding", evidence: "site-unchanged-confirmed" };
  } else if (decision === "uncertain" && step.guided.stage === "site-handoff") {
    replacement = { ...step, guided: { ...step.guided, stage: "outcome-uncertain" } };
  } else if (decision === "accepted" &&
             ["site-handoff", "outcome-uncertain"].includes(step.guided.stage)) {
    replacement = { ...step, guided: { ...step.guided, stage: "site-accepted" } };
  } else {
    throw new TypeError("Guided password decision is stale or repeated");
  }
  const actions = record.actions.map(candidate => candidate.id === id ? replacement : candidate);
  return checkIncidentRecord({ ...record, actions }, vaultId);
}

// Credit only the one login after the owner confirms site acceptance, then
// separately saves and checks the same account at exactly the next revision.
// The result remains owner-reported; qualified adapters use the verified path.
export function completeGuidedIncidentPasswordChange(record, vaultId, id, entry) {
  const step = currentGuidedStep(record, vaultId, id);
  const match = record.matches.find(candidate => candidate.itemId === step.itemId);
  if (step.guided.stage !== "site-accepted" ||
      !match || match.itemVersion !== step.itemVersion || match.origin !== step.origin ||
      entry?.id !== step.itemId || entry?.version !== step.itemVersion + 1 ||
      entry.archived || entry.trashed || entry.summary?.type !== "login" ||
      entry.summary.username !== step.guided.account) {
    throw new TypeError("Guided saved login or incident changed");
  }
  let site;
  try { site = new URL(entry.summary.website); }
  catch { throw new TypeError("Guided saved login site changed"); }
  if (site.protocol !== "https:" || site.origin !== step.origin ||
      site.username || site.password) {
    throw new TypeError("Guided saved login site changed");
  }
  const matches = record.matches.map(candidate => candidate.itemId === step.itemId
    ? { ...candidate, itemVersion: entry.version } : candidate);
  const next = reconcileValidatedIncident(record, vaultId, record.report, matches).record;
  const prior = new Map(record.actions.filter(candidate => candidate.itemId === step.itemId &&
    candidate.kind !== "change-password").map(candidate => [candidate.id, candidate]));
  const actions = next.actions.map(candidate => {
    if (candidate.id === id) return { ...candidate, state: "owner-reported",
      evidence: "owner-confirmed-site-and-vault" };
    const independent = prior.get(candidate.id);
    return independent?.itemVersion === step.itemVersion &&
      independent.origin === step.origin && candidate.origin === step.origin
      ? { ...candidate, state: independent.state, evidence: independent.evidence,
        reason: independent.reason } : candidate;
  });
  return checkIncidentRecord({ ...next, actions }, vaultId);
}
// Only the qualified upgrade executor may supply an "updated" outcome. A
// pending or uncertain site result never reaches this reducer. Reconcile just
// the changed login revision before crediting its own password step; a
// reuse-linked login keeps its separate action.
export function confirmIncidentPasswordOutcome(record, binding, outcome, entry) {
  checkIncidentRecord(record, binding?.vaultId);
  const step = record.actions.find(candidate => candidate.id === binding?.stepId &&
    candidate.applicable && candidate.kind === "change-password");
  const match = record.matches.find(candidate => candidate.itemId === binding?.itemId);
  if (!step || !match || step.guided || record.sourceHold || record.report.state !== "active" ||
      record.identity !== binding.incident || record.report.revision !== binding.reportRevision ||
      step.itemId !== binding.itemId || step.itemVersion !== binding.itemVersion ||
      step.origin !== binding.origin || match.itemVersion !== binding.itemVersion ||
      match.origin !== binding.origin || !["outstanding", "pending"].includes(step.state) ||
      outcome?.status !== "updated" || outcome.item !== binding.itemId ||
      outcome.previousVersion !== binding.itemVersion ||
      outcome.version !== binding.itemVersion + 1 ||
      outcome.vaultId !== binding.vaultId || outcome.origin !== binding.origin ||
      outcome.account !== binding.account ||
      entry?.id !== binding.itemId || entry.version !== outcome.version ||
      entry.archived || entry.summary?.type !== "login" ||
      entry.summary.username !== binding.account) {
    throw new TypeError("Verified site outcome or saved login changed scope");
  }
  let site;
  try { site = new URL(entry.summary.website); }
  catch { throw new TypeError("Saved login site changed after upgrade"); }
  if (site.protocol !== "https:" || site.origin !== binding.origin ||
      site.username || site.password) {
    throw new TypeError("Saved login site changed after upgrade");
  }
  const matches = record.matches.map(candidate => candidate.itemId === binding.itemId
    ? { ...candidate, itemVersion: outcome.version } : candidate);
  const next = reconcileValidatedIncident(record, binding.vaultId, record.report, matches).record;
  const prior = new Map(record.actions.filter(candidate => candidate.itemId === binding.itemId &&
    candidate.kind !== "change-password").map(candidate => [candidate.id, candidate]));
  const actions = next.actions.map(candidate => {
    const independent = prior.get(candidate.id);
    return independent?.itemVersion === binding.itemVersion &&
      independent.origin === binding.origin && candidate.origin === binding.origin
      ? { ...candidate, state: independent.state, evidence: independent.evidence,
        reason: independent.reason } : candidate;
  });
  return changeIncidentAction({ ...next, actions }, binding.stepId,
    { state: "verified", evidence: "site-and-vault-confirmed", itemVersion: outcome.version });
}
// The caller must verify a site outcome and the saved item revision before
// recording a verified password action. This reducer does not contact a site.
export function changeIncidentAction(record, id, update) {
  const step = record?.actions?.find(candidate => candidate.id === id && candidate.applicable);
  if (!step || !update || !actionStates.has(update.state)) {
    throw new TypeError("Invalid incident action");
  }
  if (step.guided) {
    throw new TypeError("Resolve the pending guided website outcome first");
  }
  if (update.state === "owner-reported" && !externalActions.has(step.kind)) {
    throw new TypeError("A password change needs site and saved-item verification");
  }
  if (update.state === "owner-reported" && update.evidence !== "owner-confirmed") {
    throw new TypeError("External action needs an owner confirmation");
  }
  if (update.state === "verified" &&
      (update.evidence !== "site-and-vault-confirmed" || step.kind !== "change-password" ||
        update.itemVersion !== step.itemVersion)) {
    throw new TypeError("Verified password change needs the current item revision");
  }
  if (update.state === "inapplicable" &&
      (typeof update.reason !== "string" || update.reason.trim().length < 8 ||
        update.reason.length > 300)) throw new TypeError("Explain why the action is inapplicable");
  const retryAfterPending = step.state === "pending" &&
    ["outstanding", "inapplicable"].includes(update.state);
  if (retryAfterPending &&
      (update.evidence !== "site-unchanged-confirmed" || update.itemVersion !== step.itemVersion)) {
    throw new TypeError("Pending action needs a checked unchanged site and current item revision");
  }
  const evidence = ["verified", "owner-reported"].includes(update.state) || retryAfterPending
    ? update.evidence : null;
  const reason = update.state === "inapplicable" ? update.reason.trim() : null;
  if (["owner-reported", "verified", "inapplicable"].includes(step.state)) {
    if (update.state !== step.state || evidence !== step.evidence || reason !== step.reason) {
      throw new TypeError("Resolved incident action needs a new scope to reopen");
    }
    return record;
  }
  const actions = record.actions.map(candidate => candidate.id === id ? {
    ...candidate, state: update.state, evidence, reason,
  } : candidate);
  return { ...record, actions };
}

function incidentStatus(record, current, outstanding, resolved) {
  if (record.sourceHold) return "source-on-hold";
  if (record.report.state === "active" &&
      !record.matches.some(match => match.relationship === "affected")) return "no-current-match";
  if (record.inbox.updated) return "updated";
  if (record.inbox.dismissed) return "dismissed";
  if (record.report.state === "retracted") return "retracted";
  if (!outstanding && current.length) return "completed";
  if (record.inbox.reminderOn) return "deferred";
  if (resolved || current.some(step => step.state === "pending")) return "in-progress";
  return "new";
}

export function incidentView(record, vaultId, unlocked) {
  if (!record || record.vaultId !== vaultId) return null;
  if (!unlocked) return { locked: true, notice: genericNotice };
  const current = record.actions.filter(step => step.applicable);
  const outstanding = current.filter(step => ["outstanding", "pending"].includes(step.state)).length;
  const resolved = current.length - outstanding;
  const status = incidentStatus(record, current, outstanding, resolved);
  return { locked: false, status,
    report: { ...record.report, types: [...record.report.types],
      coveredHosts: [...record.report.coveredHosts] },
    matches: record.matches.map(match => ({ ...match })),
    actions: current.map(step => ({ ...step,
      ...(step.guided && { guided: { ...step.guided } }) })), outstanding, resolved,
    retiredActions: record.history.map(step => ({ ...step,
      ...(step.guided && { guided: { ...step.guided } }) })),
    sourceHold: record.sourceHold ? { ...record.sourceHold } : null,
    sourceEvents: record.sourceEvents?.map(event => ({ ...event, types: [...event.types] })) ?? [],
    sourceTimelineIncomplete: record.sourceTimelineIncomplete ?? true,
    inbox: { ...record.inbox } };
}

export function genericIncidentAlert() {
  return genericNotice;
}
