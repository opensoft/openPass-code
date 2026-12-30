import { coveredHibpAuditDomains, planHibpAudit } from "./hibp-audit.mjs";
import { currentHibpSnapshot, readHibpSnapshot } from "./hibp-catalog.mjs";
import { openEmployeeCoverage, openEmployeeNoticeChoice, openEmployeeNoticeDelivery, openWork,
  sealEmployeeNoticeDelivery } from "./employee-crypto.mjs";
import { employeeNoticeAllowed } from "./employee-notice-choice.mjs";
import { claimEmployeeDelivery, employeeDeliveryKey, emptyEmployeeDeliveryLedger,
  recordEmployeeDelivery } from "./employee-notice-delivery.mjs";
import { readEmployeeIncidentHistory } from "./scoped-incident-history.mjs";
import { androidIncidentPermissionStatus, browserIncidentRegistration,
  showAndroidIncidentNotice, showBrowserIncidentNotice } from "./incident-notifications.mjs";

const writer = item => ["editor", "custodian"].includes(item.role) && !item.rotate;
const sameInventory = (before, after) => Array.isArray(after) &&
  JSON.stringify(before) === JSON.stringify(after);
const live = active => typeof active === "function" && active();
const conflict = error => error?.message === "409" || error?.code === 409 ||
  error?.status === 409 || error?.statusCode === 409;

function currentKeys(history, items, snapshot) {
  const byItem = new Map(items.map(item => [item.id, item]));
  const candidates = [];
  for (const row of history) {
    const item = byItem.get(row.item);
    const record = row.record;
    if (!item || !writer(item) || record.report.source !== snapshot.source ||
        record.report.state !== "active" || record.sourceHold) continue;
    for (const match of record.matches) {
      if (match.itemId !== item.id || match.itemVersion !== item.revision ||
          match.relationship !== "affected") continue;
      const site = new URL(match.origin).hostname;
      const caseKey = JSON.stringify([record.identity, record.revision, site]);
      if (!(record.plannedAlertKeys ?? record.alertedKeys).includes(caseKey)) continue;
      candidates.push({ key: employeeDeliveryKey(record, site), item: row.item,
        case: row.id, version: row.version });
    }
  }
  return candidates.sort((a, b) => a.key.localeCompare(b.key) ||
    a.case.localeCompare(b.case));
}

function chooseCandidate(context, target, newToken) {
  const seen = new Set();
  for (const candidate of context.candidates) {
    if (seen.has(candidate.key)) continue;
    seen.add(candidate.key);
    const prior = context.ledger.entries.find(entry => entry.key === candidate.key);
    if (prior?.state === "delivered" || prior?.target !== undefined && prior.target !== target.id) continue;
    return { ...candidate, token: prior?.token ?? newToken() };
  }
  return null;
}

// The caller keeps Employee open and supplies the same current account policy
// version that was checked while Personal monitoring was unlocked. The service
// checks that version again inside each ledger write transaction.
export async function readCurrentEmployeeNotice({ call, access, target, active,
  readSnapshot = readHibpSnapshot, now = () => Date.now(),
  browserPermission = () => globalThis.Notification?.permission,
  androidPermission = androidIncidentPermissionStatus }) {
  if (!live(active)) return { state: "inactive" };
  if (typeof call !== "function" || !access?.scope || !access?.principal ||
      !target?.id || !["browser", "android"].includes(target.channel)) {
    throw new TypeError("Invalid Employee notice scope");
  }
  const choiceRow = await call("noticechoice");
  if (!live(active)) return { state: "inactive" };
  if (!choiceRow) return { state: "off" };
  const choice = await openEmployeeNoticeChoice(access.scope, access.principal,
    choiceRow.version, choiceRow.sealed, choiceRow.key);
  if (!live(active)) return { state: "inactive" };
  if (!employeeNoticeAllowed(choice, target)) return { state: "off" };
  const permission = target.channel === "browser" ? await browserPermission() :
    await androidPermission({ active });
  if (!live(active)) return { state: "inactive" };
  if (permission !== "granted") return { state: "permission" };

  const snapshot = await readSnapshot();
  if (!live(active)) return { state: "inactive" };
  if (!snapshot || !currentHibpSnapshot(snapshot, now())) return { state: "source-stale" };
  const head = await call("coveragehead");
  if (!live(active)) return { state: "inactive" };
  if (!head?.current || !head.writable) return { state: "audit-stale" };
  const coverageRow = await call("coverage");
  if (!live(active)) return { state: "inactive" };
  if (!coverageRow || coverageRow.stale || coverageRow.version !== head.version ||
      coverageRow.digest !== head.digest) return { state: "audit-stale" };
  const coverage = await openEmployeeCoverage(access.scope, access.principal,
    coverageRow.version, coverageRow.digest, coverageRow.sealed, coverageRow.key);
  if (!live(active)) return { state: "inactive" };
  if (!coverage.lastAudit?.complete ||
      coverage.lastAudit.catalogAt !== snapshot.fetchedAt) return { state: "audit-stale" };

  const listed = await call("list");
  if (!live(active)) return { state: "inactive" };
  const items = listed?.items;
  if (!Array.isArray(items) || items.length < 1 || items.length > 128 ||
      !items.every(writer)) return { state: "audit-stale" };
  const entries = [];
  for (const item of items) {
    const row = await call("read", { item: item.id, generation: item.generation,
      revision: item.revision });
    if (!live(active)) return { state: "inactive" };
    const value = await openWork(access.scope, item.id, item.revision, row.sealed, row.key);
    if (!live(active)) return { state: "inactive" };
    entries.push({ id: item.id, version: item.revision,
      summary: { type: "login", website: value.website } });
  }
  const domains = coveredHibpAuditDomains(entries);
  if (coverage.lastAudit.covered !== entries.length ||
      JSON.stringify(coverage.lastAudit.coveredDomains) !== JSON.stringify(domains)) {
    return { state: "audit-stale" };
  }
  const history = await readEmployeeIncidentHistory(call, access.scope, active);
  if (!live(active) || !history) return { state: "inactive" };
  for (const item of items) {
    const entry = entries.find(row => row.id === item.id);
    const prior = history.filter(row => row.item === item.id).map(row => row.record);
    const plan = planHibpAudit(snapshot, [entry], prior,
      JSON.stringify(["employee", access.scope, item.id]), now());
    if (plan.changes.length || plan.held.length) return { state: "audit-stale" };
  }
  const deliveryRow = await call("noticedelivery");
  if (!live(active)) return { state: "inactive" };
  const ledger = deliveryRow ? await openEmployeeNoticeDelivery(access.scope, access.principal,
    deliveryRow.version, deliveryRow.sealed, deliveryRow.key) :
    emptyEmployeeDeliveryLedger();
  const nextHead = await call("coveragehead");
  const nextList = await call("list");
  const nextCases = await call("incidentlist");
  const nextChoice = await call("noticechoice");
  if (!live(active)) return { state: "inactive" };
  if (!nextHead?.current || nextHead.version !== head.version ||
      nextHead.digest !== head.digest || !sameInventory(items, nextList?.items) ||
      !Array.isArray(nextCases?.cases) ||
      JSON.stringify(nextCases.cases.map(row => [row.id, row.item, row.version])
        .sort((a, b) => a[0].localeCompare(b[0]))) !==
        JSON.stringify(history.map(row => [row.id, row.item, row.version])
          .sort((a, b) => a[0].localeCompare(b[0]))) ||
      nextChoice?.version !== choiceRow.version) {
    return { state: "audit-stale" };
  }
  return { state: "current", ledger, version: deliveryRow?.version ?? 0,
    candidates: currentKeys(history, items, snapshot) };
}

// A generic notification URL carries no company or case identity. Only a
// deliberate choice inside the unlocked company may open its current history.
export async function canOpenEmployeeIncidentReview({ call, access, target, active,
  policyGate, readCurrent = readCurrentEmployeeNotice, ...options }) {
  if (!live(active) || typeof policyGate !== "function" || !target?.id) return false;
  const policyVersion = await policyGate();
  if (!live(active) || !Number.isSafeInteger(policyVersion) || policyVersion < 1) return false;
  const current = await readCurrent({ call, access, target, active, ...options });
  if (!live(active) || current?.state !== "current") return false;
  const delivered = current.candidates.some(candidate => current.ledger.entries.some(entry =>
    entry.key === candidate.key && entry.target === target.id && entry.state === "delivered"));
  return delivered && live(active) && await policyGate() === policyVersion && live(active);
}

export async function deliverEmployeeIncidentNotice({ call, access, target, active,
  policyGate, readCurrent = readCurrentEmployeeNotice, newToken = () => crypto.randomUUID(),
  registration = browserIncidentRegistration, browser = showBrowserIncidentNotice,
  android = showAndroidIncidentNotice, now = () => Date.now(), ...contextOptions }) {
  if (!live(active)) return { state: "inactive" };
  if (typeof policyGate !== "function" || typeof call !== "function" ||
      !access?.scope || !access?.principal || !target?.id) {
    throw new TypeError("Employee delivery requires a current account policy gate");
  }
  const policyVersion = await policyGate();
  if (!live(active)) return { state: "inactive" };
  if (!Number.isSafeInteger(policyVersion) || policyVersion < 1) return { state: "off" };
  const first = await readCurrent({ call, access, target, active, now, ...contextOptions });
  if (!live(active) || first.state !== "current") return first;
  const candidate = chooseCandidate(first, target, newToken);
  if (!candidate) return { state: "current" };
  const claimed = claimEmployeeDelivery(first.ledger, candidate.key, candidate.token, target.id);
  if (claimed !== first.ledger) {
    const sealed = await sealEmployeeNoticeDelivery(access, first.version + 1, claimed);
    if (!live(active)) return { state: "inactive" };
    let saved;
    try {
      saved = await call("deliverywrite", { expectedVersion: first.version, sealed,
        expectedMonitoringVersion: policyVersion });
    } catch (error) {
      if (conflict(error)) return { state: "inactive" };
      throw error;
    }
    if (!live(active) || saved?.version !== first.version + 1) return { state: "inactive" };
  }
  const worker = target.channel === "browser" ? await registration() : null;
  if (!live(active)) return { state: "inactive" };
  if (await policyGate() !== policyVersion || !live(active)) return { state: "off" };
  const latest = await readCurrent({ call, access, target, active, now, ...contextOptions });
  if (!live(active) || latest.state !== "current") return latest;
  const selected = chooseCandidate(latest, target, newToken);
  if (!selected || ["key", "token", "item", "case", "version"].some(field =>
    selected[field] !== candidate[field])) return { state: "superseded" };
  const allowed = () => live(active);
  const result = target.channel === "browser"
    ? await browser(candidate.token, { registration: worker, active, allowed })
    : target.channel === "android"
      ? await android(candidate.token, { active, allowed })
      : { state: "unsupported" };
  if (!live(active) || result?.state !== "accepted") return result ?? { state: "unconfirmed" };
  const receipt = recordEmployeeDelivery(latest.ledger, candidate.key, candidate.token,
    target.id, result.receipt, new Date(now()).toISOString());
  const sealed = await sealEmployeeNoticeDelivery(access, latest.version + 1, receipt);
  if (!live(active)) return { state: "unconfirmed" };
  try {
    const saved = await call("deliverywrite", { expectedVersion: latest.version, sealed,
      expectedMonitoringVersion: policyVersion });
    return live(active) && saved?.version === latest.version + 1
      ? { state: "delivered" } : { state: "unconfirmed" };
  } catch (error) {
    if (conflict(error)) return { state: "unconfirmed" };
    throw error;
  }
}
